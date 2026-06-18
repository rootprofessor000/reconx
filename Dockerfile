# ============================================================================
# ReconX — Modular Recon Automation Framework
# ============================================================================
# Build:  docker build -t reconx .
# Run:    docker run --rm -v "$PWD/results:/results" reconx scan example.com -d /results
# ============================================================================

FROM python:3.12-slim AS base

LABEL org.opencontainers.image.title="ReconX" \
      org.opencontainers.image.description="Modular Recon Automation Framework for Penetration Testing & Bug Bounty" \
      org.opencontainers.image.licenses="MIT"

# Avoid interactive prompts and keep Python output unbuffered.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install build/runtime deps first for better layer caching.
COPY pyproject.toml README.md ./
COPY reconx ./reconx

# Install the package (core dependencies only; add [screenshots] for Playwright).
RUN pip install --upgrade pip && pip install .

# Default output directory (mount a volume here to persist reports).
RUN mkdir -p /results
VOLUME ["/results"]

# Drop to a non-root user for safety.
RUN useradd --create-home --uid 10001 recon && chown -R recon:recon /app /results
USER recon

ENTRYPOINT ["reconx"]
CMD ["--help"]
