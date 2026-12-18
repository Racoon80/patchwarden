# Patchwarden v2 — plan: PLAN.md, API: docs/API.md
# trivy pinned by digest (0.77.0, 01.12.2026): the trivy images were hijacked once in 2026, never use a moving tag
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134 AS rclone

# web page (React) -> /web/dist
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates tzdata zstd \
    && rm -rf /var/lib/apt/lists/*
COPY app/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=rclone /usr/local/bin/rclone /usr/local/bin/rclone
COPY app/ /app/
COPY --from=web /web/dist /app/www
ENV TZ=Europe/Luxembourg PYTHONUNBUFFERED=1
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/api/auth/config',timeout=5)"
ENTRYPOINT ["python3", "/app/patchwarden.py"]
CMD ["serve"]
