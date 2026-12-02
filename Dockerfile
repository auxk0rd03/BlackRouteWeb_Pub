# ==============================================================================
# CyberNest Labs: BlackRoute-Web Multi-Stage Hardened Container
# Stage 1a: Rust web_spider (--locked)
# Stage 1b: Go surface_graph
# Stage 2: Minimal hardened Python 3.12 runtime (--require-hashes)
# ==============================================================================

FROM rust:1.85.1-bookworm AS rust-builder

WORKDIR /build/engines/web_spider
COPY engines/web_spider/Cargo.toml engines/web_spider/Cargo.lock ./
COPY engines/web_spider/src ./src
RUN cargo build --release --locked

FROM golang:1.24.1-bookworm AS go-builder

WORKDIR /build/engines/surface_graph
COPY engines/surface_graph/go.mod engines/surface_graph/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /build/bin/surface_graph -ldflags="-s -w" .

FROM python:3.12.9-slim-bookworm AS runtime

LABEL maintainer="CyberNest Labs <labs@cybernest.internal>"
LABEL description="BlackRoute-Web: Web Application Attack Surface & Security Analysis Engine"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    BLACKROUTE_CACHE_DIR=/app/enclave \
    BLACKROUTE_DATA_DIR=/app/data \
    BLACKROUTE_REPORTS_DIR=/app/data/reports \
    BLACKROUTE_AUDIT_DIR=/app/data/audit \
    BLACKROUTE_OUTPUT_DIR=/app/Output

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Install strictly hash-verified Python dependencies from lockfile
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements.lock

# Copy compiled polyglot engine binaries from builder stages
RUN mkdir -p /app/bin
COPY --from=rust-builder /build/engines/web_spider/target/release/web_spider /app/bin/web_spider
COPY --from=go-builder /build/bin/surface_graph /app/bin/surface_graph

# Copy all required application modules, schema, scripts, and SBOMs
COPY app /app/app
COPY routes /app/routes
COPY services /app/services
COPY db /app/db
COPY Sources /app/Sources
COPY scripts /app/scripts
COPY blackroute_web.py /app/blackroute_web.py
COPY zstandard.py /app/zstandard.py
COPY CyberNestLabsLogo.png /app/CyberNestLabsLogo.png
COPY SBOM.cyclonedx.json /app/SBOM.cyclonedx.json
COPY SBOM.spdx.json /app/SBOM.spdx.json
COPY SBOM.manifest.json /app/SBOM.manifest.json

# Create non-root user and assign strict sandbox permissions
RUN useradd -m -u 1000 -s /usr/sbin/nologin cybernest && \
    mkdir -p /app/app/static /app/data /app/data/reports /app/data/audit /app/Output /app/enclave && \
    chown -R cybernest:cybernest /app && \
    chmod 550 /app/bin/* /app/scripts/docker_entrypoint.sh /app/scripts/backup_and_sign.sh /app/scripts/sys_telemetry.sh && \
    chmod 700 /app/data /app/data/reports /app/data/audit /app/Output /app/enclave

USER cybernest

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://127.0.0.1:8000/api/health || exit 1

ENTRYPOINT ["/app/scripts/docker_entrypoint.sh"]
