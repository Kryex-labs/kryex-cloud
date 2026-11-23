# Production image for Google Cloud Run (replaces Railway's Railpack build).
# One uvicorn process: the background jobs are threads inside it, so extra
# workers would run them twice. Cloud Run scales by adding instances instead.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv
# A Unicode font for PDFs a chat makes (app/chat/makedocs.py): rupee and other signs, accents, Greek, Cyrillic.
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app

RUN useradd --system --uid 10001 kryex && chown -R kryex /srv
USER kryex

# Cloud Run sets PORT (8080).
CMD exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --timeout-keep-alive 75
