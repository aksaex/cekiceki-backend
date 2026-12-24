from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import uuid
import wave
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from PIL import Image

from src.core.scoring import Signal
from src.pipelines.image_pipeline import ImagePipeline

MAX_VIDEO_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_PROCESS_SECONDS = 60
MAX_KEYFRAMES = 5


@dataclass(slots=True)
class VideoExtractionResult:
    transcript: str = ""
    ocr_text: str = ""
    qr_urls: list[str] = field(default_factory=list)
    qr_texts: list[str] = field(default_factory=list)
    qris_merchants: list[str] = field(default_factory=list)
    forensic_signals: list[Signal] = field(default_factory=list)
    frames_extracted: int = 0
    has_audio: bool = False
    duration_sec: float = 0.0
    used_tmpfs: bool = False
    coverage: float = 0.0


def _create_ephemeral_dir() -> tuple[Path, bool]:
    """Utamakan /dev/shm (RAM-backed tmpfs Linux) agar file video tidak menyentuh disk."""
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK):
        d = shm / f"cekiceki_tmp_{uuid.uuid4().hex[:16]}"
        d.mkdir(mode=0o700, parents=False, exist_ok=False)
        return d, True
    d = Path(tempfile.mkdtemp(prefix="cekiceki_tmp_"))
    return d, False


def _probe_duration_sec(video_path: Path) -> float:
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return 0.0
    try:
        proc = subprocess.run(
            [
                ffprobe,
                "-v", "error",
                "-show_entries", "format=duration",
                "-of", "default=noprint_wrappers=1:nokey=1",
                str(video_path),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        val = float((proc.stdout or "").strip())
        return val if val > 0 else 0.0
    except Exception:
        return 0.0


def _load_wav_16k_float32(wav_path: Path) -> np.ndarray:
    """Baca WAV PCM16 16kHz mono langsung ke float32 [-1, 1] tanpa lewat PyAV."""
    with wave.open(str(wav_path), "rb") as wf:
        pcm = wf.readframes(wf.getnframes())
    if not pcm:
        return np.zeros(0, dtype=np.float32)
    return np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0


class VideoPipeline:
    """Ekstraktor video ephemeral: maks 5 keyframe (QR+OCR) + audio ASR faster-whisper INT8."""

    def __init__(
        self,
        image_pipeline: ImagePipeline,
        *,
        enable_asr: bool = True,
        whisper_model_size: str = "tiny",
    ) -> None:
        self._image_pipeline = image_pipeline
        self._enable_asr = enable_asr
        self._whisper_model_size = whisper_model_size
        self._whisper = None

    def _get_whisper(self):
        if self._whisper is None and self._enable_asr:
            from faster_whisper import WhisperModel  # type: ignore[import-not-found]

            self._whisper = WhisperModel(
                self._whisper_model_size,
                device="cpu",
                compute_type="int8",
            )
        return self._whisper

    def extract(self, video_bytes: bytes, *, filename_hint: str = "upload.mp4") -> VideoExtractionResult:
        if not video_bytes:
            raise ValueError("Payload video kosong.")
        if len(video_bytes) > MAX_VIDEO_BYTES:
            raise ValueError(f"Ukuran video melebihi batas {MAX_VIDEO_BYTES // (1024 * 1024)} MB.")

        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise RuntimeError("Binary ffmpeg tidak ditemukan di sistem.")

        suffix = Path(filename_hint).suffix.lower()
        if suffix not in {".mp4", ".mov", ".mkv", ".webm", ".avi", ".3gp"}:
            suffix = ".mp4"

        tmp_dir, used_tmpfs = _create_ephemeral_dir()
        try:
            in_path = tmp_dir / f"input{suffix}"
            in_path.write_bytes(video_bytes)

            duration = _probe_duration_sec(in_path)
            effective_dur = min(duration, float(MAX_PROCESS_SECONDS)) if duration > 0 else 15.0
            fps_rate = min(1.0, max(0.08, MAX_KEYFRAMES / max(1.0, effective_dur)))

            # 1. Ekstrak maks 5 keyframe merata sepanjang <= 60 detik pertama
            frame_pattern = str(tmp_dir / "frame_%02d.jpg")
            subprocess.run(
                [
                    ffmpeg, "-y", "-v", "error",
                    "-i", str(in_path),
                    "-t", str(MAX_PROCESS_SECONDS),
                    "-vf", f"fps={fps_rate:.4f},scale='min(1280,iw)':-2",
                    "-frames:v", str(MAX_KEYFRAMES),
                    "-q:v", "3",
                    frame_pattern,
                ],
                capture_output=True,
                timeout=25,
                check=False,
            )

            frame_files = sorted(tmp_dir.glob("frame_*.jpg"))
            out = VideoExtractionResult(
                frames_extracted=len(frame_files),
                duration_sec=round(duration, 2),
                used_tmpfs=used_tmpfs,
            )

            seen_ocr: set[str] = set()
            ocr_chunks: list[str] = []
            seen_qr_urls: set[str] = set()
            seen_qr_texts: set[str] = set()
            seen_merchants: set[str] = set()
            seen_sig_codes: set[str] = set()
            frame_confs: list[float] = []

            prev_thumb: np.ndarray | None = None
            for fpath in frame_files:
                # Lewati QR+OCR pada frame yang identik secara visual (hemat ~2-3s di video statis).
                with Image.open(fpath) as f_img:
                    curr_thumb = np.asarray(
                        f_img.convert("L").resize((96, 54), Image.Resampling.BILINEAR),
                        dtype=np.int16,
                    )
                if prev_thumb is not None and curr_thumb.shape == prev_thumb.shape:
                    diff = np.abs(curr_thumb - prev_thumb)
                    if float(diff.mean()) < 1.0 and int(diff.max()) < 12:
                        continue
                prev_thumb = curr_thumb
                f_res = self._image_pipeline.extract(fpath.read_bytes())
                if f_res.ocr_text:
                    key = " ".join(f_res.ocr_text.lower().split())
                    if key not in seen_ocr:
                        seen_ocr.add(key)
                        ocr_chunks.append(f_res.ocr_text)
                        frame_confs.append(f_res.ocr_confidence)
                for u in f_res.qr_urls:
                    uk = u.lower()
                    if uk not in seen_qr_urls:
                        seen_qr_urls.add(uk)
                        out.qr_urls.append(u)
                for qt in f_res.qr_texts:
                    if qt not in seen_qr_texts:
                        seen_qr_texts.add(qt)
                        out.qr_texts.append(qt)
                for m in f_res.qris_merchants:
                    if m not in seen_merchants:
                        seen_merchants.add(m)
                        out.qris_merchants.append(m)
                for sig in f_res.forensic_signals:
                    if sig.code not in seen_sig_codes:
                        seen_sig_codes.add(sig.code)
                        out.forensic_signals.append(sig)

            out.ocr_text = "\n".join(ocr_chunks).strip()

            # 2. Ekstrak audio mono 16kHz PCM16 WAV & transkripsi Bahasa Indonesia
            wav_path = tmp_dir / "audio.wav"
            subprocess.run(
                [
                    ffmpeg, "-y", "-v", "error",
                    "-i", str(in_path),
                    "-t", str(MAX_PROCESS_SECONDS),
                    "-vn", "-ac", "1", "-ar", "16000",
                    "-c:a", "pcm_s16le",
                    "-f", "wav",
                    str(wav_path),
                ],
                capture_output=True,
                timeout=25,
                check=False,
            )

            if wav_path.exists() and wav_path.stat().st_size > 4096:
                audio_arr = _load_wav_16k_float32(wav_path)
                if audio_arr.size >= 1600:  # >= 0.1 detik audio valid
                    out.has_audio = True
                    whisper = self._get_whisper()
                    if whisper is not None:
                        segments, _ = whisper.transcribe(
                            audio_arr,
                            language="id",
                            beam_size=1,
                            vad_filter=False,
                        )
                        out.transcript = " ".join(
                            seg.text.strip() for seg in segments if seg.text and seg.text.strip()
                        ).strip()

            if out.frames_extracted == 0 and not out.has_audio:
                raise ValueError("File video tidak valid atau gagal dibaca oleh ffmpeg.")

            # Hitung coverage modalitas video secara jujur
            visual_cov = (sum(frame_confs) / len(frame_confs)) if frame_confs else (0.45 if out.frames_extracted else 0.0)
            audio_cov = 0.85 if out.transcript else (0.35 if out.has_audio else 0.0)
            if out.transcript and (ocr_chunks or out.qr_urls):
                out.coverage = round(min(1.0, 0.50 * visual_cov + 0.50 * audio_cov), 3)
            elif out.transcript:
                out.coverage = round(audio_cov, 3)
            elif ocr_chunks or out.qr_urls:
                out.coverage = round(max(0.50, visual_cov), 3)
            else:
                out.coverage = 0.30

            return out
        finally:
            # Auto-wipe paksa: zero retention bahkan jika terjadi exception
            shutil.rmtree(tmp_dir, ignore_errors=True)
