# syntax=docker/dockerfile:1

# Stage 1: build the React dashboard into static files.
FROM node:20-slim AS dashboard
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: the gateway, serving the API, the MCP endpoint, and the dashboard on port 8080.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTFENCE_HOST=0.0.0.0 \
    AGENTFENCE_PORT=8080
WORKDIR /app
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend/ ./backend/
COPY --from=dashboard /src/frontend/dist ./frontend/dist
WORKDIR /app/backend
RUN mkdir -p data && useradd --system --no-create-home agentfence && chown -R agentfence /app/backend/data
USER agentfence
EXPOSE 8080
CMD ["python", "-m", "app.main"]
