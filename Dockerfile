# LODESTAR - production image (non-root, read-only friendly)
# docker build -t lodestar:2.5.0 .                      -> any cloud (PostgreSQL, S3/Blob/GCS, Foundry, Bedrock, Vertex)
# docker build --build-arg EXTRAS=none -t lodestar .    -> smaller single-host image (SQLite, no model SDKs)
FROM python:3.15-slim AS base
ARG EXTRAS=cloud
LABEL org.opencontainers.image.title="LODESTAR" org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="2.5.0" \
      org.opencontainers.image.source="https://github.com/manabouprj/Lodestar"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LODESTAR_CONFIG=/app/config/lodestar.yaml
WORKDIR /app
RUN groupadd -r -g 10001 lodestar && useradd -r -u 10001 -g lodestar -d /app lodestar
COPY requirements.txt requirements-cloud.txt ./
RUN pip install -r requirements.txt \
 && if [ "$EXTRAS" = "cloud" ]; then pip install -r requirements-cloud.txt; fi
COPY lodestar ./lodestar
COPY config ./config
COPY LICENSE NOTICE ./
RUN mkdir -p /app/data /app/reports /app/dist && chown -R lodestar:lodestar /app/data /app/reports /app/dist
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').read()==b'ok' else 1)"
CMD ["python", "-m", "lodestar", "serve", "--host", "0.0.0.0", "--port", "8080"]
