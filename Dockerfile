FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VULNSC4NN315_ROOT=/app \
    PYTHONPATH=/app/backend/src

WORKDIR /app

RUN groupadd --system appuser && useradd --system --gid appuser --create-home appuser

COPY pyproject.toml README.md ./
COPY backend ./backend
COPY config ./config
COPY knowledge_base ./knowledge_base
COPY run.sh ./

RUN pip install --no-cache-dir . \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8315

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8315/api/v1/health')" || exit 1

CMD ["python3", "-m", "vulnsc4nn315"]
