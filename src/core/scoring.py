from __future__ import annotations

import math
from dataclasses import dataclass

from src.schemas.assessment import (
    AssessmentResponse,
    ExecutionMeta,
    Modality,
    ModalityScore,
    PrivacyMeta,
    ProcessingMode,
    ReasonItem,
    RiskStatus,
    Severity,
    SignalSource,
)


@dataclass(frozen=True, slots=True)
class Signal:
    """Satu sinyal risiko dari rule, threat intel, model ML, atau forensik."""

    code: str
    modality: Modality
    source: SignalSource
    probability: float
    weight: float
    reliability: float
    message: str
    evidence_masked: str | None = None

    def __post_init__(self) -> None:
        if not (0.0 <= self.probability <= 1.0):
            raise ValueError(f"probability di luar [0,1]: {self.probability}")
        if not (0.0 <= self.weight <= 1.0):
            raise ValueError(f"weight di luar [0,1]: {self.weight}")
        if not (0.0 <= self.reliability <= 1.0):
            raise ValueError(f"reliability di luar [0,1]: {self.reliability}")


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    bahaya_threshold: int = 70
    hati_hati_threshold: int = 35
    weak_rule_cap: float = 0.58
    weak_fusion_discount: float = 0.65
    threat_intel_floor: float = 92.0
    hard_rule_floor: float = 78.0
    corroboration_prob_min: float = 0.60
    corroboration_boost: float = 5.0
    max_reasons: int = 8
    model_version: str = "cekiceki-mvp-0.1.0"


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _noisy_or(values: list[float]) -> float:
    if not values:
        return 0.0
    clamped = [max(0.0, min(1.0, v)) for v in values]
    return 1.0 - math.prod(1.0 - v for v in clamped)


def _deduplicate_by_code(signals: list[Signal]) -> list[Signal]:
    best: dict[str, Signal] = {}
    for sig in signals:
        score = sig.probability * sig.weight
        existing = best.get(sig.code)
        if existing is None or score > (existing.probability * existing.weight):
            best[sig.code] = sig
    return list(best.values())


def _infer_severity(sig: Signal) -> Severity:
    if sig.source == SignalSource.THREAT_INTEL and sig.probability >= 0.90:
        return Severity.CRITICAL
    if sig.source == SignalSource.HARD_RULE and sig.probability >= 0.85:
        return Severity.CRITICAL
    impact = sig.probability * sig.weight
    if impact >= 0.60:
        return Severity.HIGH
    if impact >= 0.30:
        return Severity.MEDIUM
    if sig.probability > 0.0:
        return Severity.LOW
    return Severity.INFO


class HybridScoringEngine:
    """Menggabungkan aturan deterministik + threat intel + ML menjadi skor 0–100."""

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or ScoringConfig()

    def _fuse_subset(self, signals: list[Signal]) -> float:
        strong_terms: list[float] = []
        weak_terms: list[float] = []
        for sig in signals:
            term = sig.probability * sig.weight
            if sig.source == SignalSource.WEAK_RULE:
                weak_terms.append(term)
            else:
                strong_terms.append(term)

        strong_p = _noisy_or(strong_terms)
        weak_capped = min(_noisy_or(weak_terms), self.config.weak_rule_cap)
        if strong_p == 0.0:
            return weak_capped
        return 1.0 - (1.0 - strong_p) * (1.0 - weak_capped * self.config.weak_fusion_discount)

    def _compute_confidence(
        self,
        deduped: list[Signal],
        fused_prob: float,
        modality_coverage: dict[Modality, float],
    ) -> float:
        if modality_coverage:
            avg_coverage = sum(
                max(0.0, min(1.0, c)) for c in modality_coverage.values()
            ) / len(modality_coverage)
        else:
            avg_coverage = 0.0

        if not deduped:
            return round(max(0.15, min(0.75, 0.25 + 0.50 * avg_coverage)), 2)

        top_reliability = max(s.reliability for s in deduped)
        if any(s.source == SignalSource.THREAT_INTEL and s.probability >= 0.90 for s in deduped):
            return round(max(0.92, min(0.99, top_reliability)), 2)

        decisiveness = abs(fused_prob - 0.5) * 2.0
        raw_conf = 0.40 * top_reliability + 0.35 * avg_coverage + 0.25 * decisiveness
        return round(max(0.20, min(0.97, raw_conf)), 2)

    def _build_verdict(self, status: RiskStatus, top_modalities: list[str]) -> str:
        if status == RiskStatus.BAHAYA:
            target = f" pada {' dan '.join(top_modalities)}" if top_modalities else ""
            return f"Terdeteksi indikasi penipuan/phishing tingkat tinggi{target}."
        if status == RiskStatus.HATI_HATI:
            return "Ditemukan beberapa sinyal mencurigakan. Jangan klik tautan atau transfer sebelum verifikasi manual."
        return "Tidak ditemukan sinyal bahaya kuat berdasarkan analisis saat ini."

    def evaluate(
        self,
        *,
        request_id: str,
        signals: list[Signal],
        modality_coverage: dict[Modality, float],
        latency_ms: int,
        tiers_executed: list[str],
        processing_mode: ProcessingMode = ProcessingMode.IN_MEMORY,
    ) -> AssessmentResponse:
        deduped = _deduplicate_by_code(signals)
        base_prob = self._fuse_subset(deduped)
        risk_float = base_prob * 100.0

        reasons: list[ReasonItem] = []
        for sig in deduped:
            if sig.probability <= 0.0:
                continue
            reasons.append(
                ReasonItem(
                    code=sig.code,
                    modality=sig.modality,
                    source=sig.source,
                    severity=_infer_severity(sig),
                    message=sig.message,
                    evidence_masked=sig.evidence_masked,
                )
            )

        if any(s.source == SignalSource.THREAT_INTEL and s.probability >= 0.95 for s in deduped):
            risk_float = max(risk_float, self.config.threat_intel_floor)
        if any(s.source == SignalSource.HARD_RULE and s.probability >= 0.90 for s in deduped):
            risk_float = max(risk_float, self.config.hard_rule_floor)

        strong_modalities = sorted(
            {
                s.modality.value
                for s in deduped
                if s.modality != Modality.CROSS_MODAL
                and s.source != SignalSource.WEAK_RULE
                and s.probability >= self.config.corroboration_prob_min
            }
        )
        if len(strong_modalities) >= 2:
            risk_float = min(100.0, risk_float + self.config.corroboration_boost)
            reasons.append(
                ReasonItem(
                    code="CROSS_MODAL_CORROBORATION",
                    modality=Modality.CROSS_MODAL,
                    source=SignalSource.HARD_RULE,
                    severity=Severity.MEDIUM,
                    message="Lebih dari satu modalitas secara independen menunjukkan risiko tinggi.",
                    evidence_masked=f"{len(strong_modalities)} modalitas: {', '.join(strong_modalities)}",
                )
            )

        risk_score = int(round(max(0.0, min(100.0, risk_float))))
        if risk_score >= self.config.bahaya_threshold:
            status = RiskStatus.BAHAYA
        elif risk_score >= self.config.hati_hati_threshold:
            status = RiskStatus.HATI_HATI
        else:
            status = RiskStatus.AMAN

        signal_impact = {s.code: s.probability * s.weight for s in deduped}
        reasons.sort(
            key=lambda r: (
                _SEVERITY_RANK[r.severity],
                signal_impact.get(r.code, 0.5),
            ),
            reverse=True,
        )
        reasons = reasons[: self.config.max_reasons]

        observed_modalities = sorted(
            set(modality_coverage.keys())
            | {s.modality for s in deduped if s.modality != Modality.CROSS_MODAL},
            key=lambda m: m.value,
        )
        modality_scores: list[ModalityScore] = []
        for mod in observed_modalities:
            mod_signals = [s for s in deduped if s.modality == mod]
            mod_prob = self._fuse_subset(mod_signals)
            mod_risk = int(round(max(0.0, min(100.0, mod_prob * 100.0))))
            if any(
                s.source == SignalSource.THREAT_INTEL and s.probability >= 0.95
                for s in mod_signals
            ):
                mod_risk = max(mod_risk, int(self.config.threat_intel_floor))
            elif any(
                s.source == SignalSource.HARD_RULE and s.probability >= 0.90
                for s in mod_signals
            ):
                mod_risk = max(mod_risk, int(self.config.hard_rule_floor))

            modality_scores.append(
                ModalityScore(
                    modality=mod,
                    risk_score=mod_risk,
                    signal_count=len(mod_signals),
                    coverage=round(max(0.0, min(1.0, modality_coverage.get(mod, 0.0))), 2),
                )
            )

        top_modalities = [
            ms.modality.value for ms in sorted(modality_scores, key=lambda x: x.risk_score, reverse=True)
            if ms.risk_score >= self.config.hati_hati_threshold
        ][:2]

        return AssessmentResponse(
            request_id=request_id,
            status=status,
            risk_score=risk_score,
            confidence=self._compute_confidence(deduped, risk_score / 100.0, modality_coverage),
            verdict_summary=self._build_verdict(status, top_modalities),
            modality_scores=modality_scores,
            reasons=reasons,
            privacy=PrivacyMeta(raw_input_retained=False, processing_mode=processing_mode),
            meta=ExecutionMeta(
                latency_ms=max(0, latency_ms),
                tiers_executed=tiers_executed,
                model_version=self.config.model_version,
            ),
        )
