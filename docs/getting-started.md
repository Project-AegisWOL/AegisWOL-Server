# Getting Started

Commands run from the repository root unless stated otherwise.

## 1. Local development

Requires Linux/POSIX, Python 3.11+ with `venv` and `pip`, and `make`.

```sh
make dev
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

`make dev` installs locked dependencies, creates `config.yaml` and `data/superadmin-token` with mode `0600` when absent, and starts `aegiswol serve` on `127.0.0.1:8080`. An existing `config.yaml` is preserved. The generated config does not trust proxy headers. Device endpoints, `/healthz` and `/readyz` are available; admin endpoints reject plaintext HTTP. For local debugging only, `server.allow_insecure_plain_http_debug: true` removes that requirement. Never enable it in production. Stop with `Ctrl+C`.

## 2. Production installation

```sh
./scripts/compose-init.sh
docker compose up -d --build --wait
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

See [Deployment](deployment.md).

### Alternative: bare-metal Python

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps .
umask 077
install -d -m 0700 data
install -m 0600 config.example.yaml config.yaml
.venv/bin/aegiswol gen-superadmin-token > data/superadmin-token
.venv/bin/aegiswol check-config
.venv/bin/aegiswol serve
```

`aegiswol keygen` generates a standalone PSK. `check-config` initializes `SERVER_SECRET` on a validated path.

## 3. Reverse proxy

Install Nginx on the same VPS and deploy [`deploy/nginx/aegiswol.conf`](../deploy/nginx/aegiswol.conf), replacing the hostname and certificate paths. Enable DNS, a trusted certificate and host time synchronization. Validate with `nginx -t`, then reload. Expose only ports 80 and 443; do not expose backend port 8080. Admin calls must use `https://` from the outset: port 80 rejects admin paths, and a token already sent over plaintext HTTP cannot be reclaimed. `server.trusted_proxies` must contain only directly controlled proxies; the example trusts loopback only, which places same-host processes inside that trust boundary.

To serve under a subdirectory such as `https://services.remiki.ren/aegiswol-server/`, use [Reverse Proxy under a Subpath](reverse-proxy-subpath.md) instead: the proxy must strip the mount prefix before forwarding, since the server registers routes at the root.

## 4. LAN client

Install the client on a device inside the target LAN. See AegisWOL-Client-Rust. The client must be able to reach the server over HTTPS and have permission to send UDP broadcasts on the LAN interface.

In WebUI, add the Server URL and Superadmin Token. Register a gateway in **Router Nodes**, then copy the returned client ID and PSK to the client configuration. In **Admin Tokens**, issue a token for the gateway and save it to the connection.

## 5. First wake via the API

This Bash example requires `jq`. Start with the deployment’s Superadmin Token file. Use `docker-config/superadmin-token` for Compose or `data/superadmin-token` for the bare-metal example. Copy the PSK from registration output to the gateway’s configuration.

```sh
BASE=https://wol.example.com
ROOT_FILE=data/superadmin-token
call() {
    local credential=$1
    shift
    printf 'Authorization: Bearer %s\n' "$credential" |
        curl --silent --show-error --fail-with-body --header @- "$@"
}
ROOT_TOKEN=$(tr -d '\r\n' < "$ROOT_FILE")
call "$ROOT_TOKEN" "$BASE/api/v1/superadmin/clients" \
    -H 'Content-Type: application/json' \
    --data-binary '{"client_id":"home-router-01"}' | jq .
ADMIN_TOKEN=$(call "$ROOT_TOKEN" "$BASE/api/v1/superadmin/admin-tokens" \
    -H 'Content-Type: application/json' \
    --data-binary '{"name":"Home","client_ids":["home-router-01"]}' | jq -er .token)
unset ROOT_TOKEN
admin_call() {
    call "$ADMIN_TOKEN" "$@"
}
KEY=$(python3 -c 'import uuid; print(uuid.uuid4())')
REQUEST='{"client_id":"home-router-01","mac":"02:00:00:00:00:01","broadcast_ipv4":"192.168.1.255","port":9,"ttl_seconds":60}'
result=$(admin_call "$BASE/api/v1/admin/wake" \
    -H "Idempotency-Key: $KEY" -H 'Content-Type: application/json' \
    --data-binary "$REQUEST")
printf '%s\n' "$result" | jq .
TASK_ID=$(printf '%s\n' "$result" | jq -er .task_id)
```

A `202` response returns a `task_id` even when the client is offline. The captured datagram is 102 bytes: six `0xff` bytes followed by sixteen repetitions of the target MAC, destined to UDP port 9. After the client hands the packet to its socket, the next poll acknowledges it.

```sh
admin_call "$BASE/api/v1/admin/tasks/$TASK_ID" | jq .
admin_call "$BASE/api/v1/admin/clients" | jq .
```

If the creation response is lost, retry the same intent with the same `KEY`. An identical key with normalized identical parameters resolves to the same task; changing the target, port or TTL requires a new key, otherwise `409 idempotency_conflict` is returned. Idempotency records are retained for `idempotency_retention_hours`; reusing a key after that window creates a new task. A rotated Admin Token can retry with the same key while the record is retained.
