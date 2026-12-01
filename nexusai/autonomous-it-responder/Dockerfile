# syntax=docker/dockerfile:1.7
FROM python:3.11-slim AS runtime

COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    TIKTOKEN_CACHE_DIR=/opt/tiktoken-cache

WORKDIR /app

# 1) Pinned dependencies only (cached layer while source changes).
#    requirements.lock = `uv pip compile pyproject.toml --python-version 3.11 --python-platform x86_64-unknown-linux-gnu`
COPY pyproject.toml README.md requirements.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --system -r requirements.lock

# 2) Pre-fetch the tokenizer so the container runs fully offline
RUN python -c "import tiktoken; tiktoken.get_encoding('cl100k_base')"

# 3) Application source
COPY src ./src
COPY data ./data
COPY scripts ./scripts
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --system --no-deps .

RUN useradd --create-home --uid 10001 responder \
    && mkdir -p /app/var \
    && chown -R responder:responder /app /opt/tiktoken-cache
USER responder

EXPOSE 8000
CMD ["python", "-m", "responder.main"]
