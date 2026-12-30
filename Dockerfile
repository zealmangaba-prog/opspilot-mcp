FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    LLM_PROVIDER=auto \
    EMBEDDING_PROVIDER=auto \
    OPSPILOT_DB_PATH=/app/data/opspilot.db \
    CHROMA_PERSIST_DIR=/app/data/chroma \
    OPSPILOT_CHECKPOINT_PATH=/app/data/opspilot_checkpoints.sqlite

WORKDIR /app

RUN useradd --create-home --shell /bin/bash appuser

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY mcp_server ./mcp_server
COPY agent ./agent
COPY app ./app
COPY static ./static
COPY data/runbooks ./data/runbooks
COPY data/seed_incidents.json ./data/seed_incidents.json

RUN mkdir -p /app/data/chroma && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
