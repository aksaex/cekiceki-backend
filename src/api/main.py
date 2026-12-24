from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from PIL import UnidentifiedImageError
from pydantic import BaseModel, ConfigDict, Field

from src.pipelines.analyzer import CekiCekiAnalyzer
from src.pipelines.image_pipeline import MAX_IMAGE_BYTES
from src.pipelines.video_pipeline import MAX_VIDEO_BYTES
from src.schemas.assessment import AssessmentResponse

_ROOT = Path(__file__).resolve().parents[2]
_STARTED_AT = time.monotonic()


class URLAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(..., min_length=4, max_length=2048)


class TextAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(..., min_length=1, max_length=10000)


class HealthResponse(BaseModel):
    status: str
    model_version: str
    uptime_seconds: int


def _resolve_paths() -> tuple[Path, Path, Path]:
    db_path = Path(os.getenv("CEKICEKI_DB_PATH", str(_ROOT / "data" / "threat_feeds" / "threat_index.db")))
    url_model = Path(os.getenv("CEKICEKI_URL_MODEL", str(_ROOT / "models" / "url" / "url_lgbm.joblib")))
    text_model = Path(os.getenv("CEKICEKI_TEXT_MODEL", str(_ROOT / "models" / "text" / "text_tfidf.joblib")))
    return db_path, url_model, text_model


@asynccontextmanager
async def lifespan(app: FastAPI):
    if getattr(app.state, "analyzer", None) is None:
        db_path, url_model, text_model = _resolve_paths()
        app.state.analyzer = CekiCekiAnalyzer(
            db_path=db_path,
            url_model_path=url_model,
            text_model_path=text_model,
            enable_ocr=os.getenv("CEKICEKI_ENABLE_OCR", "1") == "1",
            enable_asr=os.getenv("CEKICEKI_ENABLE_ASR", "1") == "1",
            whisper_model_size=os.getenv("CEKICEKI_WHISPER_SIZE", "tiny"),
        )
    try:
        yield
    finally:
        analyzer = getattr(app.state, "analyzer", None)
        if analyzer is not None:
            analyzer.close()


def create_app(analyzer: CekiCekiAnalyzer | None = None) -> FastAPI:
    app = FastAPI(
        title="CekiCeki Anti-Scam & Phishing API",
        version="0.3.0",
        description="Deteksi penipuan & phishing multimodal (URL, Teks, Gambar, Video) tanpa penyimpanan payload mentah.",
        lifespan=lifespan,
    )
    if analyzer is not None:
        app.state.analyzer = analyzer

    origins = [o.strip() for o in os.getenv("CEKICEKI_CORS_ORIGINS", "*").split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    def _get_analyzer(request: Request) -> CekiCekiAnalyzer:
        inst = getattr(request.app.state, "analyzer", None)
        if inst is None:
            raise HTTPException(status_code=503, detail="Analyzer belum siap.")
        return inst

    @app.get("/health", response_model=HealthResponse)
    async def health(request: Request) -> HealthResponse:
        inst = _get_analyzer(request)
        return HealthResponse(
            status="ok",
            model_version=inst.engine.config.model_version,
            uptime_seconds=int(time.monotonic() - _STARTED_AT),
        )

    @app.post("/v1/analyze/url", response_model=AssessmentResponse)
    async def analyze_url(payload: URLAnalyzeRequest, request: Request) -> AssessmentResponse:
        inst = _get_analyzer(request)
        return await run_in_threadpool(inst.analyze_url, payload.url)

    @app.post("/v1/analyze/text", response_model=AssessmentResponse)
    async def analyze_text(payload: TextAnalyzeRequest, request: Request) -> AssessmentResponse:
        inst = _get_analyzer(request)
        return await run_in_threadpool(inst.analyze_text, payload.text)

    @app.post("/v1/analyze/image", response_model=AssessmentResponse)
    async def analyze_image(
        request: Request,
        file: UploadFile = File(...),
        caption: str | None = Form(default=None),
    ) -> AssessmentResponse:
        raw = await file.read(MAX_IMAGE_BYTES + 1)
        if not raw:
            raise HTTPException(status_code=400, detail="File gambar kosong.")
        if len(raw) > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=413, detail="Ukuran gambar melebihi batas 10 MB.")
        inst = _get_analyzer(request)
        try:
            return await run_in_threadpool(inst.analyze_image, raw, caption=caption)
        except (ValueError, UnidentifiedImageError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/analyze/video", response_model=AssessmentResponse)
    async def analyze_video(
        request: Request,
        file: UploadFile = File(...),
        caption: str | None = Form(default=None),
    ) -> AssessmentResponse:
        raw = await file.read(MAX_VIDEO_BYTES + 1)
        if not raw:
            raise HTTPException(status_code=400, detail="File video kosong.")
        if len(raw) > MAX_VIDEO_BYTES:
            raise HTTPException(status_code=413, detail="Ukuran video melebihi batas 25 MB.")
        inst = _get_analyzer(request)
        try:
            return await run_in_threadpool(
                inst.analyze_video,
                raw,
                caption=caption,
                filename_hint=file.filename or "upload.mp4",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app


app = create_app()
