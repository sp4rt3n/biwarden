#!/bin/bash

echo "======================================"
echo "  Stopping Vaultwarden + Tunnel..."
echo "======================================"

docker compose -f docker-compose.quicktunnel.yml --env-file .env.quick down

echo ""
echo "======================================"
echo "  All services stopped."
echo "======================================"
