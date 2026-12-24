from __future__ import annotations

import argparse
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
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
from sklearn.model_selection import GroupShuffleSplit

from src.pipelines.url_features import FEATURE_NAMES, extract_url_features
from src.rules.threat_lookup import canonicalize_url

SEED = 42
MAX_PHISH_PER_REG_DOMAIN = 3
BENIGN_TO_PHISH_RATIO = 4


def _logit(probs: np.ndarray) -> np.ndarray:
    clipped = np.clip(probs, 1e-6, 1.0 - 1e-6)
    return np.log(clipped / (1.0 - clipped)).reshape(-1, 1)


def _eval_at_threshold(y_true: np.ndarray, probs: np.ndarray, thr: float) -> dict[str, float | int]:
    preds = (probs >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    return {
        "threshold": round(float(thr), 3),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def load_clean_dataset(pool_path: Path) -> pd.DataFrame:
    df = pd.read_csv(pool_path)
    phish_rows = []
    benign_rows = []

    for row in df.itertuples(index=False):
        parsed = canonicalize_url(str(row.url))
        if parsed is None or parsed.is_shared:
            continue
        rec = {
            "host": parsed.host,
            "reg_domain": parsed.reg_domain,
            "label": int(row.label),
            "parsed": parsed,
        }
        if rec["label"] == 1:
            phish_rows.append(rec)
        else:
            benign_rows.append(rec)

    # Deduplikasi per host (bukan URL) karena fitur path sudah dihapus.
    df_p = pd.DataFrame(phish_rows).drop_duplicates(subset=["host"])
    df_p = (
        df_p.sample(frac=1.0, random_state=SEED)
        .groupby("reg_domain", sort=False)
        .head(MAX_PHISH_PER_REG_DOMAIN)
        .reset_index(drop=True)
    )

    df_b = pd.DataFrame(benign_rows).drop_duplicates(subset=["reg_domain"])
    phish_domains = set(df_p["reg_domain"])
    df_b = df_b[~df_b["reg_domain"].isin(phish_domains)].reset_index(drop=True)

    target_benign = min(len(df_b), len(df_p) * BENIGN_TO_PHISH_RATIO)
    df_b = df_b.sample(n=target_benign, random_state=SEED).reset_index(drop=True)

    return pd.concat([df_p, df_b], ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pool", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    pool_path = Path(args.pool)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Memuat & membersihkan dataset dari: {pool_path}")
    df = load_clean_dataset(pool_path)
    n_phish = int((df["label"] == 1).sum())
    n_benign = int((df["label"] == 0).sum())
    print(f"Dataset bersih (host-dedup) -> Phish: {n_phish:,} ({df.loc[df['label']==1,'reg_domain'].nunique():,} domain) | Benign: {n_benign:,}")

    t_feat = time.perf_counter()
    X = np.vstack([extract_url_features(p) for p in df["parsed"]]).astype(np.float32)
    y = df["label"].to_numpy(dtype=np.int32)
    groups = df["reg_domain"].to_numpy()
    print(f"Ekstraksi {X.shape[1]} fitur untuk {len(X):,} host selesai dalam {time.perf_counter() - t_feat:.2f}s")

    # 3-way GroupShuffleSplit: 70% train / 15% val / 15% test (ZERO domain overlap)
    gss_test = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
    trainval_idx, test_idx = next(gss_test.split(X, y, groups))

    gss_val = GroupShuffleSplit(n_splits=1, test_size=0.1765, random_state=SEED)
    tr_rel, va_rel = next(gss_val.split(X[trainval_idx], y[trainval_idx], groups[trainval_idx]))
    train_idx = trainval_idx[tr_rel]
    val_idx = trainval_idx[va_rel]

    assert set(groups[train_idx]).isdisjoint(groups[val_idx])
    assert set(groups[train_idx]).isdisjoint(groups[test_idx])
    assert set(groups[val_idx]).isdisjoint(groups[test_idx])

    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]
    print(f"Split (reg_domain disjoint) -> Train: {len(y_train):,} | Val: {len(y_val):,} | Test: {len(y_test):,}")

    t_train = time.perf_counter()
    model = lgb.LGBMClassifier(
        objective="binary",
        n_estimators=600,
        learning_rate=0.05,
        num_leaves=31,
        max_depth=6,
        min_child_samples=30,
        subsample=0.8,
        subsample_freq=1,
        colsample_bytree=0.8,
        reg_alpha=0.5,
        reg_lambda=2.0,
        random_state=SEED,
        n_jobs=-1,
        verbose=-1,
    )
    model.fit(
        X_train,
        y_train,
        eval_set=[(X_val, y_val)],
        eval_metric="binary_logloss",
        callbacks=[lgb.early_stopping(stopping_rounds=40, verbose=False)],
    )
    train_sec = time.perf_counter() - t_train

    booster = model.booster_
    best_iter = int(model.best_iteration_)
    raw_val_p = booster.predict(X_val, num_iteration=best_iter)
    raw_test_p = booster.predict(X_test, num_iteration=best_iter)

    calibrator = LogisticRegression(C=1.0, solver="lbfgs")
    calibrator.fit(_logit(raw_val_p), y_val)
    assert float(calibrator.coef_[0][0]) > 0.0, "Platt calibrator slope tidak positif!"

    val_p = calibrator.predict_proba(_logit(raw_val_p))[:, 1]
    test_p = calibrator.predict_proba(_logit(raw_test_p))[:, 1]

    best_thr = 0.85
    best_rec = -1.0
    for thr in np.linspace(0.20, 0.95, 76):
        preds = (val_p >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, preds, labels=[0, 1]).ravel()
        fpr = fp / max(1, fp + tn)
        rec = tp / max(1, tp + fn)
        if fpr <= 0.03 and rec > best_rec:
            best_rec = rec
            best_thr = float(round(thr, 2))

    # Benchmark latensi single-URL via booster langsung (tanpa warning sklearn).
    sample_parsed = df.iloc[test_idx[:300]]["parsed"].tolist()
    latencies_ms = []
    for p_obj in sample_parsed:
        t0 = time.perf_counter()
        feat = extract_url_features(p_obj).reshape(1, -1)
        rp = booster.predict(feat, num_iteration=best_iter)
        _ = calibrator.predict_proba(_logit(rp))[0, 1]
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    gains = booster.feature_importance(importance_type="gain")
    top_features = sorted(
        [{"feature": name, "gain": round(float(g), 2)} for name, g in zip(FEATURE_NAMES, gains)],
        key=lambda d: d["gain"],
        reverse=True,
    )

    metrics = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "version": "url-lgbm-v0.2.0-hostonly",
        "train_seconds": round(train_sec, 2),
        "best_iteration": best_iter,
        "num_features": len(FEATURE_NAMES),
        "dataset": {
            "phish_rows": n_phish,
            "benign_rows": n_benign,
            "train_rows": int(len(y_train)),
            "val_rows": int(len(y_val)),
            "test_rows": int(len(y_test)),
            "max_phish_per_reg_domain": MAX_PHISH_PER_REG_DOMAIN,
            "benign_to_phish_ratio": BENIGN_TO_PHISH_RATIO,
        },
        "test_roc_auc": round(float(roc_auc_score(y_test, test_p)), 4),
        "test_pr_auc": round(float(average_precision_score(y_test, test_p)), 4),
        "test_brier_calibrated": round(float(brier_score_loss(y_test, test_p)), 4),
        "test_brier_raw": round(float(brier_score_loss(y_test, raw_test_p)), 4),
        "test_at_0_50": _eval_at_threshold(y_test, test_p, 0.50),
        "test_at_selected_fpr3": _eval_at_threshold(y_test, test_p, best_thr),
        "latency_cpu_ms": {
            "mean": round(float(np.mean(latencies_ms)), 3),
            "p95": round(float(np.percentile(latencies_ms, 95)), 3),
        },
        "top_15_features": top_features[:15],
    }

    local_model = Path("/content/work/url_lgbm.joblib")
    local_metrics = Path("/content/work/url_metrics.json")
    artifact = {
        "booster": booster,
        "best_iteration": best_iter,
        "calibrator": calibrator,
        "feature_names": list(FEATURE_NAMES),
        "threshold": best_thr,
        "version": "url-lgbm-v0.2.0-hostonly",
    }
    joblib.dump(artifact, local_model, compress=3)
    local_metrics.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    shutil.copy2(local_model, out_dir / "url_lgbm.joblib")
    shutil.copy2(local_metrics, out_dir / "url_metrics.json")
    size_mb = (out_dir / "url_lgbm.joblib").stat().st_size / (1024 * 1024)

    print("\n=== HASIL HOLDOUT TEST v0.2.0 (HOST-ONLY, ZERO SHORTCUT) ===")
    print(f"Train time   : {metrics['train_seconds']}s | best_iter={best_iter} | model={size_mb:.2f} MB")
    print(f"ROC-AUC      : {metrics['test_roc_auc']} | PR-AUC: {metrics['test_pr_auc']}")
    print(f"Brier Score  : raw={metrics['test_brier_raw']} -> calibrated={metrics['test_brier_calibrated']}")
    print(f"@0.50        : {metrics['test_at_0_50']}")
    print(f"@thr={best_thr:.2f}    : {metrics['test_at_selected_fpr3']}")
    print(f"Latency CPU  : mean={metrics['latency_cpu_ms']['mean']} ms | p95={metrics['latency_cpu_ms']['p95']} ms")
    print("\nTop 15 Feature Importance (gain):")
    for f_item in top_features[:15]:
        print(f"  {f_item['feature']:28s} : {f_item['gain']:10.2f}")


if __name__ == "__main__":
    main()
