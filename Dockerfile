FROM python:3.11-slim-bookworm

WORKDIR /opt/aegiswol
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGISWOL_CONFIG_PATH=/etc/aegiswol/config.yaml \
    AEGISWOL_SERVER_SECRET_FILE=/var/lib/aegiswol/server_secret

COPY pyproject.toml requirements.lock ./
RUN python -m pip install --no-cache-dir -r requirements.lock
COPY README.md LICENSE ./
COPY aegiswol/ aegiswol/
RUN python -m pip install --no-cache-dir --no-build-isolation --no-deps . \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/aegiswol /etc/aegiswol

USER 10001:10001
VOLUME ["/var/lib/aegiswol"]
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('AEGISWOL_SERVER_PORT', '8080') + '/readyz', timeout=2).close()"]
ENTRYPOINT ["aegiswol"]
CMD ["serve"]
