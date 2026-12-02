export default {
  async fetch(request, env) {
    const tunnelUrl = await env.TUNNEL_KV.get('TUNNEL_URL');

    if (!tunnelUrl) {
      return new Response(
        'Vault is currently offline. Tunnel not active.',
        { status: 503, headers: { 'Content-Type': 'text/plain' } }
      );
    }

    const url = new URL(request.url);
    const target = tunnelUrl.replace(/\/$/, '') + url.pathname + url.search;

    // Handle WebSocket upgrade (needed for Vaultwarden real-time sync)
    if (request.headers.get('Upgrade') === 'websocket') {
      return fetch(target, request);
    }

    const response = await fetch(target, {
      method: request.method,
      headers: request.headers,
      body: ['GET', 'HEAD'].includes(request.method) ? null : request.body,
      redirect: 'follow',
    });

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
    });
  }
};
