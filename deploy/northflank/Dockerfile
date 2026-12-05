# Radar for Northflank: private behind Tailscale, with NO public port.
# Build settings on Northflank: build context "/" and Dockerfile "/deploy/northflank/Dockerfile".
# Attach a persistent volume at /data (database, keys, Tailscale identity all live there).
FROM python:3.12-slim

# Tailscale's own static binaries (the method Tailscale documents for containers)
COPY --from=docker.io/tailscale/tailscale:stable /usr/local/bin/tailscaled /usr/local/bin/tailscaled
COPY --from=docker.io/tailscale/tailscale:stable /usr/local/bin/tailscale /usr/local/bin/tailscale

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    RADAR_DB=/data/radar.db RADAR_KIT_DIR=/data/kits \
    RADAR_HOST=127.0.0.1 RADAR_PORT=5000 COOKIE_SECURE=1

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY radar ./radar
COPY deploy/northflank/start.sh /start.sh
RUN chmod +x /start.sh

# Deliberately no EXPOSE: Radar only listens on 127.0.0.1 and is reached through Tailscale.
CMD ["/start.sh"]
