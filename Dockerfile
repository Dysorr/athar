# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    ATHAR_ENV=production \
    ATHAR_HOST=0.0.0.0 \
    ATHAR_PORT=8000 \
    ATHAR_DATA_DIR=/app/data \
    ATHAR_DATABASE_PATH=/app/data/athar.sqlite3 \
    ATHAR_COOKIE_SECURE=true

# Install uv from official standalone binary image
COPY --from=ghcr.io/astral-sh/uv:0.6.6 /uv /uvx /usr/local/bin/

# Create a dedicated non-root user and persistent data directory
RUN groupadd --system athar \
    && useradd --system --gid athar --home-dir /app --shell /usr/sbin/nologin athar \
    && mkdir -p /app /app/data/evidence \
    && chown -R athar:athar /app

WORKDIR /app

# Install locked runtime dependencies first for layer caching
COPY --chown=athar:athar pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Copy application source
COPY --chown=athar:athar alembic.ini ./
COPY --chown=athar:athar alembic ./alembic
COPY --chown=athar:athar app ./app
COPY --chown=athar:athar scripts ./scripts

USER athar

# Mount a persistent volume at /app/data so both the SQLite database and
# private evidence files survive container restarts.
VOLUME ["/app/data"]
EXPOSE 8000

# Run migrations on startup, then launch a single-worker Uvicorn server.
# Athar uses SQLite and is intended for single-instance deployment behind an HTTPS reverse proxy.
CMD ["sh", "-c", "uv run --no-sync alembic upgrade head && exec uv run --no-sync uvicorn app.main:app --host ${ATHAR_HOST} --port ${ATHAR_PORT} --workers 1"]
