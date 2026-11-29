# AegisWOL Server

English · [简体中文](README.zh-CN.md)

Very secure Wake-on-LAN relay server written in Python. Administrators submit wake tasks over HTTPS; clients inside the target LAN collect them through HTTP long polling and emit the UDP broadcast locally.

FastAPI · single-process Uvicorn · persistent SQLite.

`ACKED` means your WOL request has been successfully sent by a client, but does not guarantee the target device actually woke up. So you need to see the target device's own status (e.g., ping, SSH, or HTTP) to confirm it is actually awake.

## Requirements

Linux · Python 3.11+ (`venv`, `pip`) · `make`.

## Quick Start

### Recommended: Docker Compose

```sh
./scripts/compose-init.sh
docker compose run --rm aegiswol addclient --name home-router-01
docker compose up -d --build --wait
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

See [Getting Started](docs/getting-started.md) and [Deployment](docs/deployment.md#docker-compose-recommended-on-linux).

### Local development

```sh
make dev
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

`make dev` installs locked dependencies, creates a `0600` development config and a random Admin Token, then serves on `127.0.0.1:8080`. Proxy headers are untrusted and admin endpoints require HTTPS.

## Documentation

| Document | Scope |
|---|---|
| [Getting Started](docs/getting-started.md) | Installation, pairing, reverse proxy, first wake |
| [Deployment](docs/deployment.md) | Configuration, operations, backup, rotation, containers |
| [Reverse Proxy under a Subpath](docs/reverse-proxy-subpath.md) | Serving from a subdirectory mount such as `/aegiswol-server/` |
| [Protocol and API](docs/protocol.md) | Wire format, endpoints, error codes, security limits |
| [Troubleshooting](docs/troubleshooting.md) | Diagnostics by symptom and audit events |
| [Development](docs/development.md) | Static checks, tests, builds |

## Reference

[Compose file](docker-compose.yml) · [Docker config template](deploy/docker/config.example.yaml) · [Interoperability vectors](aegiswol-v1-test-vectors.json) · [Configuration example](config.example.yaml) · [Nginx reference](deploy/nginx/aegiswol.conf) · [Protocol implementation](aegiswol/protocol.py)

`aegiswol/protocol.py` defines the v1 fields and validation rules; the vectors file is the fixed interoperability contract.

## License

MIT © 2026 Remik1r3n. See [LICENSE](LICENSE).
