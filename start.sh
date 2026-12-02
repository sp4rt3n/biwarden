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

docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick up -d --build

echo ""
echo "======================================"
echo "  Vault (permanent)  : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev"
echo "  Monitor (remote)   : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev/monitor/"
echo "  Monitor (local)    : http://localhost:5000/monitor/"
echo ""
echo "  KV update runs automatically via kv-sync container."
echo "  Check: docker logs vw_kv_sync"
echo "======================================"
