#!/bin/sh
# Waits for both tunnel URLs and pushes them to Cloudflare KV.
# Exits 0 on success, 1 on timeout (triggers restart: on-failure retry).

push_kv() {
    KEY="$1"
    VAL="$2"
    RESULT=$(curl -sf -X PUT \
        "https://api.cloudflare.com/client/v4/accounts/${CF_ACCOUNT_ID}/storage/kv/namespaces/${CF_KV_NAMESPACE_ID}/values/${KEY}" \
        -H "Authorization: Bearer ${CF_API_TOKEN}" \
        -H "Content-Type: text/plain" \
        --data "$VAL")
    echo "$RESULT" | grep -q '"success":true'
}

wait_for_url() {
    CONTAINER="$1"
    echo "[kv-sync] Waiting for tunnel URL from $CONTAINER..." >&2
    # Uses DOCKER_HOST (set by docker-compose to the socket-proxy TCP address).
    # Falls back to the raw unix socket only when DOCKER_HOST is not set,
    # so local dev without the proxy still works.
    if [ -n "$DOCKER_HOST" ]; then
        DOCKER_API="${DOCKER_HOST#tcp://}"
        LOGS_URL="http://${DOCKER_API}/containers/${CONTAINER}/logs?stdout=1&stderr=1&follow=0"
    else
        LOGS_URL="http://localhost/containers/${CONTAINER}/logs?stdout=1&stderr=1&follow=0"
    fi
    for i in $(seq 1 90); do
        if [ -n "$DOCKER_HOST" ]; then
            URL=$(curl -sf "$LOGS_URL" \
                2>/dev/null | grep -ao 'https://[a-zA-Z0-9.-]*\.trycloudflare\.com' | tail -1)
        else
            URL=$(curl -sf --unix-socket /var/run/docker.sock "$LOGS_URL" \
                2>/dev/null | grep -ao 'https://[a-zA-Z0-9.-]*\.trycloudflare\.com' | tail -1)
        fi
        if [ -n "$URL" ]; then
            echo "$URL"
            return 0
        fi
        sleep 2
    done
    return 1
}

# --- Vaultwarden tunnel ---
VW_URL=$(wait_for_url "cloudflared_quick")
if [ -z "$VW_URL" ]; then
    echo "[kv-sync] ERROR: timed out waiting for Vaultwarden tunnel — retrying"
    exit 1
fi
echo "[kv-sync] Vaultwarden tunnel: $VW_URL"
if push_kv "TUNNEL_URL" "$VW_URL"; then
    echo "[kv-sync] TUNNEL_URL pushed to KV"
else
    echo "[kv-sync] TUNNEL_URL KV push failed — retrying"
    exit 1
fi

# --- Monitor tunnel ---
MON_URL=$(wait_for_url "cloudflared_monitor")
if [ -z "$MON_URL" ]; then
    echo "[kv-sync] ERROR: timed out waiting for monitor tunnel — retrying"
    exit 1
fi
echo "[kv-sync] Monitor tunnel: $MON_URL"
if push_kv "MONITOR_URL" "$MON_URL"; then
    echo "[kv-sync] MONITOR_URL pushed to KV"
else
    echo "[kv-sync] MONITOR_URL KV push failed — retrying"
    exit 1
fi

# --- Mail tunnel ---
MAIL_URL=$(wait_for_url "cloudflared_mail")
if [ -z "$MAIL_URL" ]; then
    echo "[kv-sync] ERROR: timed out waiting for mail tunnel — retrying"
    exit 1
fi
echo "[kv-sync] Mail tunnel: $MAIL_URL"
if push_kv "MAIL_URL" "$MAIL_URL"; then
    echo "[kv-sync] MAIL_URL pushed to KV"
else
    echo "[kv-sync] MAIL_URL KV push failed — retrying"
    exit 1
fi

echo "[kv-sync] All KV entries updated — permanent URLs are live"
exit 0
