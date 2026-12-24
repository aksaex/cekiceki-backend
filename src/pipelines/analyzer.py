from __future__ import annotations

import time
import uuid
from pathlib import Path

import joblib
import numpy as np

from src.core.scoring import HybridScoringEngine, ScoringConfig, Signal
from src.pipelines.image_pipeline import ImagePipeline
from src.pipelines.text_preprocess import normalize_for_ml
from src.pipelines.url_features import extract_url_features
from src.pipelines.video_pipeline import VideoPipeline
from src.privacy.masking import mask_host
from src.rules.text_rules import evaluate_text, extract_urls
from src.rules.threat_lookup import LookupStatus, ThreatLookup, canonicalize_url
from src.rules.url_rules import evaluate_url
from src.schemas.assessment import (
    AssessmentResponse,
    Modality,
    ProcessingMode,
    SignalSource,
)


def _new_request_id() -> str:
    return f"ck_{uuid.uuid4().hex[:20]}"


class CekiCekiAnalyzer:
    """Engine inferensi terpadu CPU-only: URL + Teks + Gambar + Video."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        url_model_path: str | Path,
        text_model_path: str | Path,
        enable_ocr: bool = True,
        enable_asr: bool = True,
        whisper_model_size: str = "tiny",
        scoring_config: ScoringConfig | None = None,
    ) -> None:
        self.lookup = ThreatLookup(db_path)
        self.engine = HybridScoringEngine(scoring_config or ScoringConfig(model_version="cekiceki-mvp-0.3.0"))
        self.image_pipeline = ImagePipeline(enable_ocr=enable_ocr)
        self.video_pipeline = VideoPipeline(
            self.image_pipeline,
            enable_asr=enable_asr,
            whisper_model_size=whisper_model_size,
        )

        url_art = joblib.load(url_model_path)
        self._url_booster = url_art["booster"]
        self._url_iter = int(url_art["best_iteration"])
        self._url_platt = url_art["calibrator"]
        self.url_ml_gate = max(0.55, float(url_art["threshold"]))

        txt_art = joblib.load(text_model_path)
        self._txt_pipe = txt_art["pipeline"]
        self.text_ml_gate = max(0.55, float(txt_art["threshold"]))

    def close(self) -> None:
        self.lookup.close()

    def _predict_url_ml(self, raw_url: str) -> float:
        parsed = canonicalize_url(raw_url)
        if parsed is None:
            return 0.0
        feat = extract_url_features(parsed).reshape(1, -1)
        rp = np.clip(self._url_booster.predict(feat, num_iteration=self._url_iter), 1e-6, 1.0 - 1e-6)
        logit = np.log(rp / (1.0 - rp)).reshape(-1, 1)
        return float(self._url_platt.predict_proba(logit)[0, 1])

    def _predict_text_ml(self, raw_text: str) -> float:
        norm = normalize_for_ml(raw_text)
        if len(norm) < 8:
            return 0.0
        return float(self._txt_pipe.predict_proba([norm])[0, 1])

    def _collect_url_signals(self, raw_url: str) -> tuple[list[Signal], float, bool]:
        parsed = canonicalize_url(raw_url)
        if parsed is None:
            return [], 0.0, False

        signals, cov = evaluate_url(raw_url, self.lookup)
        status = self.lookup.check(parsed).status
        is_allowlisted = (not signals) and (status == LookupStatus.OFFICIAL_ALLOWLIST)
        if is_allowlisted or status in {LookupStatus.THREAT_EXACT, LookupStatus.THREAT_HOST}:
            return signals, cov, False

        ml_p = self._predict_url_ml(raw_url)
        if ml_p >= self.url_ml_gate:
            signals.append(
                Signal(
                    code="URL_ML_LIGHTGBM",
                    modality=Modality.URL,
                    source=SignalSource.ML_FAST,
                    probability=ml_p,
                    weight=0.72,
                    reliability=0.80,
                    message="Pola struktur domain/subdomain menyerupai phishing menurut model ML.",
                    evidence_masked=f"domain: {mask_host(parsed.host)}",
                )
            )
        return signals, cov, True

    def _collect_text_and_embedded_urls(
        self, raw_text: str, *, extra_urls: list[str] | None = None
    ) -> tuple[list[Signal], dict[Modality, float], list[str]]:
        signals: list[Signal] = []
        coverage: dict[Modality, float] = {}
        tiers: list[str] = ["tier_0_rules"]

        clean_text = (raw_text or "").strip()
        if clean_text:
            s_txt, c_txt = evaluate_text(clean_text)
            signals.extend(s_txt)
            coverage[Modality.TEXT] = c_txt

            txt_p = self._predict_text_ml(clean_text)
            tiers.append("tier_1_tfidf")
            if txt_p >= self.text_ml_gate:
                signals.append(
                    Signal(
                        code="TEXT_ML_TFIDF",
                        modality=Modality.TEXT,
                        source=SignalSource.ML_FAST,
                        probability=txt_p,
                        weight=0.78,
                        reliability=0.78,
                        message="Pola bahasa pesan menyerupai modus penipuan di Indonesia.",
                        evidence_masked=None,
                    )
                )

        urls: list[str] = []
        seen_urls: set[str] = set()
        for u in (extract_urls(clean_text) if clean_text else []) + (extra_urls or []):
            key = u.strip().lower()
            if key and key not in seen_urls:
                seen_urls.add(key)
                urls.append(u.strip())

        if urls:
            ran_url_ml = False
            for u in urls[:5]:
                su, _, used_ml = self._collect_url_signals(u)
                signals.extend(su)
                ran_url_ml = ran_url_ml or used_ml
            coverage[Modality.URL] = 1.0
            if ran_url_ml:
                tiers.append("tier_1_lgbm")

        return signals, coverage, tiers

    def analyze_url(self, raw_url: str, *, request_id: str | None = None) -> AssessmentResponse:
        t0 = time.perf_counter()
        signals, cov, used_ml = self._collect_url_signals(raw_url)
        tiers = ["tier_0_rules"] + (["tier_1_lgbm"] if used_ml else [])
        return self.engine.evaluate(
            request_id=request_id or _new_request_id(),
            signals=signals,
            modality_coverage={Modality.URL: cov},
            latency_ms=int((time.perf_counter() - t0) * 1000),
            tiers_executed=tiers,
            processing_mode=ProcessingMode.IN_MEMORY,
        )

    def analyze_text(self, raw_text: str, *, request_id: str | None = None) -> AssessmentResponse:
        t0 = time.perf_counter()
        signals, coverage, tiers = self._collect_text_and_embedded_urls(raw_text)
        return self.engine.evaluate(
            request_id=request_id or _new_request_id(),
            signals=signals,
            modality_coverage=coverage,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            tiers_executed=tiers,
            processing_mode=ProcessingMode.IN_MEMORY,
        )

    def analyze_image(
        self,
        image_bytes: bytes,
        *,
        caption: str | None = None,
        request_id: str | None = None,
    ) -> AssessmentResponse:
        t0 = time.perf_counter()
        ext = self.image_pipeline.extract(image_bytes)

        combined_parts = [p for p in [caption, ext.ocr_text, " ".join(ext.qr_texts)] if p and p.strip()]
        combined_text = "\n".join(combined_parts)

        signals, coverage, tiers = self._collect_text_and_embedded_urls(
            combined_text, extra_urls=ext.qr_urls
        )
        signals.extend(ext.forensic_signals)
        coverage[Modality.IMAGE] = ext.coverage
        tiers = ["image_qr_ocr"] + tiers

        return self.engine.evaluate(
            request_id=request_id or _new_request_id(),
            signals=signals,
            modality_coverage=coverage,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            tiers_executed=tiers,
            processing_mode=ProcessingMode.IN_MEMORY,
        )

    def analyze_video(
        self,
        video_bytes: bytes,
        *,
        caption: str | None = None,
        filename_hint: str = "upload.mp4",
        request_id: str | None = None,
    ) -> AssessmentResponse:
        t0 = time.perf_counter()
        ext = self.video_pipeline.extract(video_bytes, filename_hint=filename_hint)

        combined_parts = [
            p
            for p in [caption, ext.transcript, ext.ocr_text, " ".join(ext.qr_texts)]
            if p and p.strip()
        ]
        combined_text = "\n".join(combined_parts)

        signals, coverage, tiers = self._collect_text_and_embedded_urls(
            combined_text, extra_urls=ext.qr_urls
        )
        signals.extend(ext.forensic_signals)
        coverage[Modality.VIDEO] = ext.coverage

        vid_tiers = ["video_keyframes_ocr"]
        if ext.has_audio:
            vid_tiers.append("video_asr_whisper")

        return self.engine.evaluate(
            request_id=request_id or _new_request_id(),
            signals=signals,
            modality_coverage=coverage,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            tiers_executed=vid_tiers + tiers,
            processing_mode=ProcessingMode.EPHEMERAL_TMPFS,
        )
