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

## Deploy

Any Node runtime: install with `npm install`, start with `node index.js`.
Container platforms can build the included `Dockerfile` (node:22-alpine).
