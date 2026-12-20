# syntax=docker/dockerfile:1.7
# ---- етап збирання: встановлення залежностей у віртуальне середовище ----
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
RUN python -m venv /venv
COPY pyproject.toml README.md ./
COPY src ./src
RUN /venv/bin/pip install .

# ---- робочий образ: лише інтерпретатор, venv і непривілейований користувач ----
FROM python:3.12-slim
ENV PATH="/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    UPLOAD_DIR=/app/data/uploads
RUN useradd --create-home --uid 10001 app && mkdir -p /app/data && chown -R app /app
COPY --from=build /venv /venv
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
WORKDIR /app
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import os,sys,urllib.request; u='http://127.0.0.1:%s/healthz' % os.environ.get('PORT','8000'); sys.exit(urllib.request.urlopen(u).status!=200)"
ENTRYPOINT ["entrypoint.sh"]
CMD ["serve"]
