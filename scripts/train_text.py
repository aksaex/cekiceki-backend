from __future__ import annotations

import argparse
import json
import random
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline

from src.pipelines.text_preprocess import normalize_for_ml

SEED = 42


def _eval_at(y_true: np.ndarray, probs: np.ndarray, thr: float) -> dict[str, float | int]:
    preds = (probs >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    return {
        "threshold": round(float(thr), 3),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "fpr": round(float(fp / max(1, fp + tn)), 4),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def _split_groups_stratified(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    rng = random.Random(SEED)
    tr_g, va_g, te_g = set(), set(), set()

    for lbl in (0, 1):
        groups = sorted(df.loc[df["label"] == lbl, "template_group"].unique().tolist())
        rng.shuffle(groups)
        n = len(groups)
        n_val = max(2, int(round(n * 0.15)))
        n_test = max(2, int(round(n * 0.15)))
        va_g.update(groups[:n_val])
        te_g.update(groups[n_val : n_val + n_test])
        tr_g.update(groups[n_val + n_test :])

    assert tr_g.isdisjoint(va_g) and tr_g.isdisjoint(te_g) and va_g.isdisjoint(te_g)
    return (
        df[df["template_group"].isin(tr_g)].reset_index(drop=True),
        df[df["template_group"].isin(va_g)].reset_index(drop=True),
        df[df["template_group"].isin(te_g)].reset_index(drop=True),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pool", required=True)
    parser.add_argument("--golden", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(args.pool)
    df_gold = pd.read_csv(args.golden)
    df["norm"] = df["text"].astype(str).map(normalize_for_ml)
    df_gold["norm"] = df_gold["text"].astype(str).map(normalize_for_ml)

    df_tr, df_va, df_te = _split_groups_stratified(df)
    print(
        f"Split disjoint template_group -> "
        f"Train: {len(df_tr):,} ({df_tr['template_group'].nunique()}g) | "
        f"Val: {len(df_va):,} ({df_va['template_group'].nunique()}g) | "
        f"Test: {len(df_te):,} ({df_te['template_group'].nunique()}g)"
    )

    pipeline = Pipeline(
        steps=[
            (
                "features",
                FeatureUnion(
                    transformer_list=[
                        (
                            "word",
                            TfidfVectorizer(
                                ngram_range=(1, 2),
                                min_df=2,
                                max_features=12000,
                                sublinear_tf=True,
                                token_pattern=r"(?u)\b[a-z0-9_]{2,}\b",
                            ),
                        ),
                        (
                            "char_wb",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                min_df=3,
                                max_features=18000,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=2.0,
                    max_iter=1000,
                    class_weight="balanced",
                    solver="lbfgs",
                    random_state=SEED,
                ),
            ),
        ]
    )

    t0 = time.perf_counter()
    pipeline.fit(df_tr["norm"], df_tr["label"].to_numpy(dtype=np.int32))
    train_sec = time.perf_counter() - t0

    va_p = pipeline.predict_proba(df_va["norm"])[:, 1]
    te_p = pipeline.predict_proba(df_te["norm"])[:, 1]
    gold_p = pipeline.predict_proba(df_gold["norm"])[:, 1]

    y_va = df_va["label"].to_numpy(dtype=np.int32)
    y_te = df_te["label"].to_numpy(dtype=np.int32)
    y_gold = df_gold["label"].to_numpy(dtype=np.int32)

    # Pilih threshold konservatif pada validation dengan FPR <= 3%.
    best_thr = 0.65
    best_rec = -1.0
    for thr in np.linspace(0.35, 0.90, 56):
        preds = (va_p >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_va, preds, labels=[0, 1]).ravel()
        fpr = fp / max(1, fp + tn)
        rec = tp / max(1, tp + fn)
        if fpr <= 0.03 and rec > best_rec:
            best_rec = rec
            best_thr = float(round(thr, 2))

    # Audit fitur kata teratas (pastikan tidak ada shortcut aneh).
    word_vec = pipeline.named_steps["features"].transformer_list[0][1]
    clf = pipeline.named_steps["clf"]
    word_names = word_vec.get_feature_names_out()
    word_coefs = clf.coef_[0][: len(word_names)]
    top_scam_idx = np.argsort(word_coefs)[-20:][::-1]
    top_benign_idx = np.argsort(word_coefs)[:20]

    # Benchmark latensi CPU end-to-end (normalize + TF-IDF + LR)
    raw_samples = df_gold["text"].astype(str).tolist() * 8
    latencies_ms = []
    for s in raw_samples:
        ts = time.perf_counter()
        _ = pipeline.predict_proba([normalize_for_ml(s)])[0, 1]
        latencies_ms.append((time.perf_counter() - ts) * 1000.0)

    metrics = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "version": "text-tfidf-lr-v0.1.0",
        "data_warning": "Synthetic Indonesian template dataset (100 disjoint groups). Replace/augment with real labeled SMS/WA data in Tahap 5.",
        "train_seconds": round(train_sec, 3),
        "dataset": {
            "train_rows": int(len(df_tr)),
            "val_rows": int(len(df_va)),
            "test_rows": int(len(df_te)),
            "golden_rows": int(len(df_gold)),
            "train_groups": int(df_tr["template_group"].nunique()),
            "val_groups": int(df_va["template_group"].nunique()),
            "test_groups": int(df_te["template_group"].nunique()),
        },
        "test_unseen_groups": {
            "roc_auc": round(float(roc_auc_score(y_te, te_p)), 4),
            "pr_auc": round(float(average_precision_score(y_te, te_p)), 4),
            "brier": round(float(brier_score_loss(y_te, te_p)), 4),
            "at_0_50": _eval_at(y_te, te_p, 0.50),
            "at_selected_fpr3": _eval_at(y_te, te_p, best_thr),
        },
        "golden_eval_external": {
            "roc_auc": round(float(roc_auc_score(y_gold, gold_p)), 4),
            "pr_auc": round(float(average_precision_score(y_gold, gold_p)), 4),
            "brier": round(float(brier_score_loss(y_gold, gold_p)), 4),
            "at_0_50": _eval_at(y_gold, gold_p, 0.50),
            "at_selected_fpr3": _eval_at(y_gold, gold_p, best_thr),
        },
        "latency_cpu_ms": {
            "mean": round(float(np.mean(latencies_ms)), 3),
            "p95": round(float(np.percentile(latencies_ms, 95)), 3),
        },
        "top_20_scam_words": [
            {"term": str(word_names[i]), "coef": round(float(word_coefs[i]), 3)}
            for i in top_scam_idx
        ],
        "top_20_benign_words": [
            {"term": str(word_names[i]), "coef": round(float(word_coefs[i]), 3)}
            for i in top_benign_idx
        ],
    }

    local_model = Path("/content/work/text_tfidf.joblib")
    local_metrics = Path("/content/work/text_metrics.json")
    artifact = {
        "pipeline": pipeline,
        "threshold": best_thr,
        "version": "text-tfidf-lr-v0.1.0",
    }
    joblib.dump(artifact, local_model, compress=3)
    local_metrics.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    shutil.copy2(local_model, out_dir / "text_tfidf.joblib")
    shutil.copy2(local_metrics, out_dir / "text_metrics.json")
    size_mb = (out_dir / "text_tfidf.joblib").stat().st_size / (1024 * 1024)

    print(f"\n=== HASIL MODEL TEKS v0.1.0 (Train={metrics['train_seconds']}s, size={size_mb:.2f} MB) ===")
    print("Unseen Groups Test :", metrics["test_unseen_groups"]["at_0_50"])
    print(f"Unseen @thr={best_thr:.2f}  :", metrics["test_unseen_groups"]["at_selected_fpr3"])
    print("Unseen ROC/PR-AUC  :", metrics["test_unseen_groups"]["roc_auc"], "/", metrics["test_unseen_groups"]["pr_auc"])
    print("Golden Eval @0.50  :", metrics["golden_eval_external"]["at_0_50"])
    print(f"Golden @thr={best_thr:.2f}  :", metrics["golden_eval_external"]["at_selected_fpr3"])
    print("Golden ROC/PR-AUC  :", metrics["golden_eval_external"]["roc_auc"], "/", metrics["golden_eval_external"]["pr_auc"])
    print(f"Latency CPU        : mean={metrics['latency_cpu_ms']['mean']} ms | p95={metrics['latency_cpu_ms']['p95']} ms")
    print("\nTop 10 Scam Words   :", [x["term"] for x in metrics["top_20_scam_words"][:10]])
    print("Top 10 Benign Words :", [x["term"] for x in metrics["top_20_benign_words"][:10]])


if __name__ == "__main__":
    main()
