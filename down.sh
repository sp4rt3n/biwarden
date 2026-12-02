#!/bin/bash

echo "======================================"
echo "  Stopping all Vaultwarden services..."
echo "======================================"

docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick down

echo ""
echo "✔ Vaultwarden, tunnel and dashboard stopped."
echo "======================================"
