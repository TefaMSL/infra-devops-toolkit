# syntax=docker/dockerfile:1.7
# =============================================================================
# syslog-exporter - multi-stage build
#   Stage 1 (builder): resolve and install Python dependencies into a venv
#   Stage 2 (runtime): slim image, no build tools, non-root user, healthcheck
# Result: ~60 MB image that receives syslog and exposes Prometheus metrics.
# =============================================================================

ARG PYTHON_VERSION=3.12

# ----------------------------------------------------------------- builder
FROM python:${PYTHON_VERSION}-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY syslog-exporter/requirements.txt /tmp/requirements.txt
RUN pip install --upgrade pip \
 && pip install -r /tmp/requirements.txt

COPY syslog-exporter/app.py /opt/app/app.py
RUN python -m py_compile /opt/app/app.py

# ----------------------------------------------------------------- runtime
FROM python:${PYTHON_VERSION}-slim AS runtime

LABEL org.opencontainers.image.title="syslog-exporter" \
      org.opencontainers.image.description="Syslog receiver exposing Prometheus metrics" \
      org.opencontainers.image.source="https://github.com/TefaMSL/infra-devops-toolkit" \
      org.opencontainers.image.licenses="MIT"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SYSLOG_PORT=5514 \
    METRICS_PORT=9105 \
    LOG_DIR=/var/log/syslog-exporter

RUN groupadd --system --gid 10001 syslog \
 && useradd --system --uid 10001 --gid syslog --no-create-home --shell /usr/sbin/nologin syslog \
 && mkdir -p /var/log/syslog-exporter \
 && chown syslog:syslog /var/log/syslog-exporter

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder --chown=syslog:syslog /opt/app /opt/app

USER syslog:syslog
WORKDIR /opt/app

EXPOSE 5514/udp 5514/tcp 9105/tcp
VOLUME ["/var/log/syslog-exporter"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/metrics' % os.environ.get('METRICS_PORT','9105'), timeout=3)" || exit 1

ENTRYPOINT ["python", "/opt/app/app.py"]
