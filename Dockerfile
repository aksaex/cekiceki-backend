FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_NO_CACHE_DIR=1 \
    TLDEXTRACT_CACHE=/tmp/tldextract_cache \
    HF_HOME=/tmp/hf_cache \
    CEKICEKI_DB_PATH=/app/data/threat_feeds/threat_index.db \
    CEKICEKI_URL_MODEL=/app/models/url/url_lgbm.joblib \
    CEKICEKI_TEXT_MODEL=/app/models/text/text_tfidf.joblib \
    CEKICEKI_ENABLE_OCR=1 \
    CEKICEKI_ENABLE_ASR=1 \
    CEKICEKI_WHISPER_SIZE=tiny

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    libgomp1 \
    libglib2.0-0 \
    libgl1 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 1000 --shell /bin/bash cekiceki

WORKDIR /app

COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt && python -c "import cv2, tldextract; from rapidocr_onnxruntime import RapidOCR; from faster_whisper import WhisperModel"

COPY --chown=cekiceki:cekiceki src ./src
COPY --chown=cekiceki:cekiceki scripts ./scripts
COPY --chown=cekiceki:cekiceki models ./models
COPY --chown=cekiceki:cekiceki data/threat_feeds/threat_index.db ./data/threat_feeds/threat_index.db

RUN mkdir -p /tmp/tldextract_cache /tmp/hf_cache && chown -R cekiceki:cekiceki /tmp/tldextract_cache /tmp/hf_cache

USER cekiceki

EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os, urllib.request; p = os.getenv('PORT', '7860'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)" || exit 1

# 1 worker menjaga penggunaan RAM stabil (~1.0-1.5 GB) karena RapidOCR & Whisper berada di memori;
# tugas CPU berat dijalankan FastAPI melalui run_in_threadpool.
CMD ["sh", "-c", "exec uvicorn src.api.main:app --host 0.0.0.0 --port ${PORT:-7860} --workers 1"]
