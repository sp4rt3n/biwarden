#!/bin/bash
# Nightly restart — stops and restarts all services, preserves all data/logs.
# Safe to run from cron on any server: uses the script's own directory.
# KV is updated automatically by the kv-sync container on startup.

# Resolve the directory this script lives in (works from any working directory / cron)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || exit 1

# Cron runs with a minimal PATH — ensure Docker is found
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"

LOGFILE="$SCRIPT_DIR/data/restart.log"
mkdir -p "$SCRIPT_DIR/data"

stamp() { date '+%Y-%m-%d %H:%M:%S'; }

{
  echo ""
  echo "==== $(stamp) — scheduled restart ===="
} >> "$LOGFILE"

if [ ! -f "$SCRIPT_DIR/.env.quick" ]; then
  echo "[$(stamp)] ERROR: .env.quick not found in $SCRIPT_DIR" | tee -a "$LOGFILE"
  exit 1
fi

echo "[$(stamp)] Stopping containers..." | tee -a "$LOGFILE"
docker compose -f "$SCRIPT_DIR/docker-compose.quicktunnel.yml" \
  --env-file "$SCRIPT_DIR/.env.quick" down >> "$LOGFILE" 2>&1

sleep 3

echo "[$(stamp)] Starting containers..." | tee -a "$LOGFILE"
docker compose -f "$SCRIPT_DIR/docker-compose.quicktunnel.yml" \
  --env-file "$SCRIPT_DIR/.env.quick" up -d >> "$LOGFILE" 2>&1

echo "[$(stamp)] Restart complete — kv-sync will update Cloudflare KV automatically." | tee -a "$LOGFILE"
