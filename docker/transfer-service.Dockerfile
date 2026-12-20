# syntax=docker/dockerfile:1
# Multi-stage, non-root, no build tools in the final image.
# Wednesday: pin base images by digest and switch to a distroless/chainguard base (CIS 4.x).

# ---- stage 1: python deps ----
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /venv
COPY src/transfer-service/requirements.txt /tmp/requirements.txt
RUN /venv/bin/pip install --require-virtualenv -r /tmp/requirements.txt

# ---- stage 2: compile the receipt-renderer (vuln + safe) ----
FROM gcc:13-bookworm AS renderer
WORKDIR /build
COPY src/receipt-renderer/receipt.c src/receipt-renderer/Makefile ./
RUN make all

# ---- final image ----
FROM python:3.12-slim
LABEL org.opencontainers.image.title="securepay-transfer-service"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/venv/bin:$PATH"
RUN groupadd --system --gid 10001 app && \
    useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app && \
    rm -rf /var/lib/apt/lists/*
COPY --from=build /venv /venv
# both renderer builds; RENDERER_MODE in the environment selects which one runs
COPY --from=renderer --chown=root:root --chmod=0555 /build/receipt-renderer-vuln /usr/local/bin/receipt-renderer-vuln
COPY --from=renderer --chown=root:root --chmod=0555 /build/receipt-renderer-safe /usr/local/bin/receipt-renderer-safe
WORKDIR /srv
COPY --chown=root:root --chmod=0555 src/transfer-service/app ./app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=2).status==200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
