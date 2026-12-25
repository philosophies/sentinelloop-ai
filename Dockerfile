FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/playwright

# libatomic1: needed by Playwright. git: safety net for bug search. openssh-client: SSH fallback. adb: Android bridge.
RUN apt-get update \
    && apt-get install -y --no-install-recommends adb curl git libatomic1 openssh-client procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md LICENSE config.example.yaml ./
COPY prompts ./prompts
COPY src ./src
RUN pip install --disable-pip-version-check ".[hub,web,device,remote]" pytest \
    && playwright install --with-deps chromium \
    && rm -rf /src /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 sentinelloop \
    && install -d -o sentinelloop -g sentinelloop /data
USER sentinelloop
WORKDIR /data
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD curl -fsS http://127.0.0.1:8787/healthz || exit 1

ENTRYPOINT ["sentinelloop"]
CMD ["hub", "--host", "0.0.0.0"]
