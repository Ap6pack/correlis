# syntax=docker/dockerfile:1

# Correlis API, admin CLI, and projector worker.
#
#   docker build -t correlis .
#   docker run --rm -e CORRELIS_DATABASE_URL=... -e CORRELIS_CREDENTIAL_PEPPER=... \
#     -p 8080:8080 correlis                          # API (default command)
#   docker run --rm ... correlis correlis-admin worker run --attack-scene-version 1
#   docker run --rm ... correlis alembic upgrade head

ARG PYTHON_IMAGE=python:3.13-slim
ARG NODE_IMAGE=node:22-slim

# Investigation web app: built here, served by the API at /app. Node is not in
# the runtime image.
FROM ${NODE_IMAGE} AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -f /run/secrets/pip_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/pip_ca; fi \
    && npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
COPY packages/ packages/
COPY services/api/ services/api/
# Behind a TLS-intercepting proxy, pass its CA bundle as an optional build secret
# (used for both pip and npm):
#   docker build --secret id=pip_ca,src=/path/to/ca-bundle.crt -t correlis .
# The secret is mounted only for this step and is not stored in any image layer.
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -f /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi \
    && python -m venv /opt/correlis \
    && /opt/correlis/bin/pip install \
        ./packages/correlis-schema \
        ./packages/correlis-ontology \
        ./packages/correlis-store \
        ./services/api

FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="correlis" \
      org.opencontainers.image.description="Correlis API, admin CLI, and projector worker" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PATH=/opt/correlis/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CORRELIS_HOST=0.0.0.0 \
    CORRELIS_PORT=8080 \
    CORRELIS_SCENARIO_DIR=/app/scenarios \
    CORRELIS_ALEMBIC_CONFIG=/app/alembic.ini \
    CORRELIS_WEB_DIR=/app/web \
    CORRELIS_EVIDENCE_DIR=/var/lib/correlis/evidence
RUN groupadd --system --gid 10001 correlis \
    && useradd --system --uid 10001 --gid correlis --home-dir /app --shell /usr/sbin/nologin correlis \
    && install -d -o correlis -g correlis -m 0750 /var/lib/correlis/evidence
COPY --from=build /opt/correlis /opt/correlis
WORKDIR /app
COPY --chown=root:root alembic.ini ./
COPY --chown=root:root migrations/ migrations/
COPY --chown=root:root scenarios/ scenarios/
COPY --from=web --chown=root:root /web/dist/ web/
USER correlis:correlis
VOLUME ["/var/lib/correlis/evidence"]
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=6 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('CORRELIS_PORT', '8080')}/health/live\", timeout=4)"]
CMD ["sh", "-c", "exec uvicorn correlis_api.app:app --host \"$CORRELIS_HOST\" --port \"$CORRELIS_PORT\""]
