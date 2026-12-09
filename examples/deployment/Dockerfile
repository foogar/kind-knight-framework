# Adapt paths/module names to your app. Build from your app root:
#   docker build -f deployment/Dockerfile -t myapp .
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DATABASE_PATH=/data/app.db \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir \
      "kind-knight-framework[oauth] @ git+https://github.com/foogar/kind-knight-framework@v0.4.0b1" \
      -e . \
 && mkdir -p /data

VOLUME ["/data"]
EXPOSE 8000

# Liveness probe without extra tools:
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

CMD ["uvicorn", "myapp.main:app", "--host", "0.0.0.0", "--port", "8000"]
