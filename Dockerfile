FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend
RUN corepack enable
COPY frontend/package.json frontend/pnpm-lock.yaml* frontend/pnpm-workspace.yaml* ./
RUN pnpm install --frozen-lockfile || pnpm install
COPY frontend/ ./
RUN pnpm build

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECRETGUARD_HOST=0.0.0.0 \
    SECRETGUARD_PORT=8000 \
    SECRETGUARD_DB_URL=sqlite:////data/secretguard.db \
    SECRETGUARD_WORKSPACE_ROOT=/workspace

RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY secretguard/ ./secretguard/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN pip install --no-cache-dir -e . && mkdir -p /data /workspace

EXPOSE 8000
CMD ["secretguard", "dashboard", "--host", "0.0.0.0", "--port", "8000"]
