FROM python:3.12-slim

# version de uv figée (builds reproductibles) ; à monter volontairement
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /usr/local/bin/uv

ARG UID=1000
ARG GID=1000
# -o : l'UID/GID de l'hôte peut déjà exister dans l'image (GID 20 « staff » de macOS = « dialout »)
RUN groupadd -o --gid ${GID} wl \
    && useradd -o --uid ${UID} --gid ${GID} --create-home --shell /usr/sbin/nologin wl

WORKDIR /app
# UV_PYTHON_DOWNLOADS=never : on utilise le Python de l'image, jamais un Python téléchargé
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 \
    DATA_DIR=/app/data LOG_DIR=/app/logs WL_OUTPUT_DIR=/out

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY app ./app
RUN mkdir -p /app/data /app/logs /out && chown -R wl:wl /app/data /app/logs /out

USER wl
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

# Un seul worker (planificateur et SQLite). Pas de --proxy-headers : l'application résout
# elle-même l'IP cliente depuis X-Forwarded-For, en ne faisant confiance qu'à TRUSTED_PROXIES.
CMD ["uvicorn", "--factory", "app.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-proxy-headers"]
