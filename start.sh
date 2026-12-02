#!/bin/bash
set -e

if [ ! -f .env.quick ]; then
  echo "ERROR: .env.quick not found. Copy .env.quick.example and fill in values."
  exit 1
fi

export $(grep -v '^#' .env.quick | xargs)

echo "======================================"
echo "  Starting Vaultwarden + Dashboard..."
echo "======================================"

# Build and start all services (vaultwarden, cloudflared, dashboard)
docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick up -d --build

echo "Waiting for Cloudflare tunnel URL..."

TUNNEL_URL=""
for i in $(seq 1 30); do
  TUNNEL_URL=$(docker logs cloudflared_quick 2>&1 | grep -o 'https://[a-zA-Z0-9-]*\.trycloudflare\.com' | head -1)
  if [ -n "$TUNNEL_URL" ]; then
    break
  fi
  sleep 2
done

if [ -z "$TUNNEL_URL" ]; then
  echo "ERROR: Could not get tunnel URL."
  echo "Check: docker logs cloudflared_quick"
  exit 1
fi

echo ""
echo "✔ Tunnel URL : $TUNNEL_URL"
echo ""

# Push new tunnel URL to Cloudflare KV
echo "Updating Cloudflare Worker KV..."
RESULT=$(curl -s -X PUT \
  "https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/storage/kv/namespaces/${CF_KV_NAMESPACE_ID}/values/TUNNEL_URL" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: text/plain" \
  --data "$TUNNEL_URL")

if echo "$RESULT" | grep -q '"success":true'; then
  echo "✔ KV updated — permanent URL is live"
else
  echo "✗ KV update failed: $RESULT"
fi

echo ""
echo "======================================"
echo "  Vault (permanent) : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev"
echo "  Dashboard          : http://localhost:5000"
echo "======================================"
