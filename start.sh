#!/bin/bash
set -e

COMPOSE_FILE="docker-compose.quicktunnel.yml"
ENV_FILE=".env.quick"
TUNNEL_CONTAINER="cloudflared_tunnel"

if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: $ENV_FILE not found. Copy .env.quick.example and fill in values."
  exit 1
fi

# Read display/validation vars safely (line-scoped grep avoids $argon2id breaking things)
DOMAIN=$(grep '^DOMAIN='                  "$ENV_FILE" | cut -d= -f2- | tr -d '[:space:]')
TUNNEL_TOKEN=$(grep '^CLOUDFLARE_TUNNEL_TOKEN=' "$ENV_FILE" | cut -d= -f2- | tr -d '[:space:]')

# Validate the tunnel token is actually set (named tunnel can't run without it)
if [ -z "$TUNNEL_TOKEN" ] || [ "$TUNNEL_TOKEN" = "REPLACE_WITH_TUNNEL_TOKEN" ]; then
  echo "ERROR: CLOUDFLARE_TUNNEL_TOKEN is not set in $ENV_FILE."
  echo "       Ask your DevOps engineer for the tunnel token from the"
  echo "       Cloudflare Zero Trust dashboard (Networks > Tunnels > your tunnel)."
  exit 1
fi

echo "======================================"
echo "  Starting Vaultwarden + Dashboard..."
echo "======================================"

docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" up -d --build

# Give the named tunnel a moment to register its connections with Cloudflare
echo ""
echo "  Waiting for the Cloudflare tunnel to connect..."
TUNNEL_UP=""
for i in $(seq 1 20); do
  if docker logs "$TUNNEL_CONTAINER" 2>&1 | grep -qiE 'Registered tunnel connection|Connection .* registered'; then
    TUNNEL_UP="yes"
    break
  fi
  sleep 2
done

echo ""
echo "======================================"
if [ -n "$TUNNEL_UP" ]; then
  echo "  ✔ Cloudflare tunnel connected."
else
  echo "  ⚠ Tunnel not confirmed yet — check:  docker logs -f $TUNNEL_CONTAINER"
fi
echo ""
echo "  Public domain      : ${DOMAIN:-<set DOMAIN in $ENV_FILE>}"
echo "  Monitor (local)    : http://localhost:5000/monitor/"
echo ""
echo "  Public hostnames/routes are managed by DevOps in the"
echo "  Cloudflare Zero Trust dashboard against this tunnel."
echo "  Tunnel logs        : docker logs -f $TUNNEL_CONTAINER"
echo "======================================"
