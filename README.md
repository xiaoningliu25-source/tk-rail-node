# notes-sync-service

A very small Node service. It serves a static page at `/` and handles WebSocket
connections routed by path, forwarding bytes to the peer configured for that path
in a remote JSON document. The document is fetched at boot and refreshed every
five minutes, so peers can be changed without redeploying.

## Run

```bash
npm install
CONFIG_URL=https://example.com/config.json node index.js
```

Environment:

| Variable | Meaning |
|---|---|
| `PORT` | Listen port, defaults to 3000 (platform-assigned value wins) |
| `CONFIG_URL` | HTTPS URL of the JSON document with the peer list |
| `CONFIG_TOKEN` | Optional token sent to the `CONFIG_URL` host only |

The document shape is `{"lines": {"<id>": {"uuid": "...", "path": "/ws-<id>", "ur_host": "...", "ur_port": 443}}}`.

A line may instead name a landing host, in which case no UR edge is used:
`{"uuid": "...", "path": "/cf-hk", "mode": "proxyip", "proxy_ip": "203.0.113.7"}`.
Such a line dials the target directly, and for Cloudflare-fronted targets (or
when the direct dial fails) passes the raw bytes to `proxy_ip:443`, so those
targets exit from the landing host's IP.

UDP is carried for DNS only: a VLESS command 2 to port 53 is answered over
encrypted DoH (`1.1.1.1` -> `dns.google` -> `dns.quad9.net`, `DOH_URLS`
overrides). Any other UDP target is closed with WebSocket code 1000 so the
client falls back to TCP.

## Deploy

Any Node runtime: install with `npm install`, start with `node index.js`.
Container platforms can build the included `Dockerfile` (node:22-alpine).
