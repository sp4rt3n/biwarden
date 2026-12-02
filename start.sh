#!/bin/bash
set -e

if [ ! -f .env.quick ]; then
  echo "ERROR: .env.quick not found. Copy .env.quick.example and fill in values."
  exit 1
fi

# Read only the display vars safely — avoids $argon2id breaking xargs
CF_WORKER_NAME=$(grep '^CF_WORKER_NAME=' .env.quick | cut -d= -f2- | tr -d '[:space:]')
CF_SUBDOMAIN=$(grep '^CF_SUBDOMAIN='   .env.quick | cut -d= -f2- | tr -d '[:space:]')

echo "======================================"
echo "  Starting Vaultwarden + Dashboard..."
echo "======================================"

docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick up -d --build

echo ""
echo "======================================"
echo "  Vault (permanent)  : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev"
echo "  Monitor (remote)   : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev/monitor/"
echo "  Mail viewer        : https://${CF_WORKER_NAME}.${CF_SUBDOMAIN}.workers.dev/mail/"
echo "  Monitor (local)    : http://localhost:5000/monitor/"
echo ""
echo "  KV update runs automatically via kv-sync container."
echo "  Check: docker logs vw_kv_sync"
echo "======================================"
