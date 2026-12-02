#!/bin/bash
set -e

# Load env
if [ -f .env.quick ]; then
  export $(grep -v '^#' .env.quick | xargs)
fi

echo "======================================"
echo "  Starting Vaultwarden + Tunnel..."
echo "======================================"

# Start containers
docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick up -d

echo "Waiting for Cloudflare tunnel URL..."

# Wait and extract the trycloudflare.com URL from logs
TUNNEL_URL=""
for i in $(seq 1 30); do
  TUNNEL_URL=$(docker logs cloudflared_quick 2>&1 | grep -o 'https://[a-zA-Z0-9-]*\.trycloudflare\.com' | head -1)
  if [ -n "$TUNNEL_URL" ]; then
    break
  fi
  sleep 2
done

if [ -z "$TUNNEL_URL" ]; then
  echo "ERROR: Could not get tunnel URL. Check: docker logs cloudflared_quick"
  exit 1
fi

echo ""
echo "✔ Tunnel URL: $TUNNEL_URL"
echo ""

# Push tunnel URL to Cloudflare KV so the Worker picks it up
echo "Updating Cloudflare Worker KV..."
curl -s -X PUT \
  "https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/storage/kv/namespaces/${CF_KV_NAMESPACE_ID}/values/TUNNEL_URL" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: text/plain" \
  --data "$TUNNEL_URL" | grep -q '"success":true' && echo "✔ KV updated successfully" || echo "✗ KV update failed — check your CF_API_TOKEN and CF_KV_NAMESPACE_ID"

echo ""
echo "======================================"
echo "  Your permanent public URL:"
echo "  https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev"
echo "======================================"
echo ""
echo "Team can now access Vault at the permanent URL above."
echo "Tunnel restarts will auto-update via this script."
