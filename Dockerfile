FROM python:3.13-slim

# Static analysis tools: 7-Zip, msitools (msiinfo/msiextract), innoextract, cabextract
RUN apt-get update \
 && apt-get install -y --no-install-recommends 7zip msitools innoextract cabextract ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh

# The app runs as packager (uid 10001). The entrypoint starts as root only to hand /data to that user.
RUN useradd --create-home --uid 10001 packager \
 && mkdir -p /data && chown packager:packager /data

ENV DATA_DIR=/data \
    PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8000

# HTTPS on port 8000 with a self-signed certificate in /data/tls that renews itself (TLS=off for plain HTTP)
HEALTHCHECK --interval=30s --timeout=5s CMD python -m app.serve --health || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["python", "-m", "app.serve"]
