# Documentation

| Document | Scope |
|---|---|
| [Getting Started](getting-started.md) | Local development, production installation, pairing, reverse proxy, first wake |
| [Deployment](deployment.md) | Configuration, process model, backup, credential rotation, Docker Compose (recommended), fail2ban |
| [Reverse Proxy under a Subpath](reverse-proxy-subpath.md) | Serving from a subdirectory mount such as `/aegiswol-server/` |
| [Protocol and API](protocol.md) | Endpoints, error codes, task lifecycle, v1 wire format, security limits |
| [Troubleshooting](troubleshooting.md) | Diagnostics by symptom |
| [Development](development.md) | Static checks, tests, distribution builds |

## Sources of Truth

- [`aegiswol/protocol.py`](../aegiswol/protocol.py) — v1 fields, limits and validation.
- [`aegiswol-v1-test-vectors.json`](../aegiswol-v1-test-vectors.json) — fixed interoperability vectors.
- [`config.example.yaml`](../config.example.yaml) — configuration keys and defaults.
- [`docker-compose.yml`](../docker-compose.yml) — recommended production deployment.
- [`deploy/docker/config.example.yaml`](../deploy/docker/config.example.yaml) — Docker-specific config template.
- [`deploy/nginx/aegiswol.conf`](../deploy/nginx/aegiswol.conf) — reference reverse proxy.
- [`deploy/fail2ban/filter.d/aegiswol.conf`](../deploy/fail2ban/filter.d/aegiswol.conf) — audit log filter.
