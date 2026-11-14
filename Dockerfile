# Multi-service Dockerfile for Render native Docker deploy
# Build args select which service to run: api, frontend, worker, beat
ARG SERVICE=api

# ===== BASE =====
FROM python:3.12-slim AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates gcc libpq-dev && rm -rf /var/lib/apt/lists/*

# ===== PYTHON DEPS =====
FROM base AS python-deps
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# ===== NODE DEPS (for frontend) =====
FROM node:20-slim AS node-deps
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm install

# ===== FRONTEND BUILD =====
FROM node-deps AS frontend-build
WORKDIR /app/frontend
COPY frontend/ ./
RUN npm run build

# ===== API SERVICE =====
FROM python-deps AS api
WORKDIR /app
COPY sessionlock/ ./sessionlock/
COPY alembic.ini .
COPY alembic/ ./alembic/
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health/live || exit 1
CMD ["uvicorn", "sessionlock.api:app", "--host", "0.0.0.0", "--port", "8000"]

# ===== WORKER SERVICE =====
FROM python-deps AS worker
WORKDIR /app
COPY sessionlock/ ./sessionlock/
COPY alembic.ini .
COPY alembic/ ./alembic/
CMD ["celery", "-A", "sessionlock.worker", "worker", "--loglevel=info", "--concurrency=4"]

# ===== BEAT SERVICE =====
FROM python-deps AS beat
WORKDIR /app
COPY sessionlock/ ./sessionlock/
COPY alembic.ini .
COPY alembic/ ./alembic/
CMD ["celery", "-A", "sessionlock.worker", "beat", "--loglevel=info"]

# ===== FRONTEND SERVICE =====
FROM node:20-slim AS frontend
WORKDIR /app
COPY --from=frontend-build /app/frontend/.next/standalone ./
COPY --from=frontend-build /app/frontend/.next/static ./.next/static
COPY --from=frontend-build /app/frontend/public ./public
EXPOSE 3000
ENV NODE_ENV=production
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:3000/health || exit 1
CMD ["node", "server.js"]

# ===== FINAL SELECTION =====
FROM ${SERVICE} AS final