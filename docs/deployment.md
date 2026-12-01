# Deployment

## Configuration

[`config.example.yaml`](../config.example.yaml) documents all keys and defaults. `AEGISWOL_CONFIG_PATH` defaults to `./config.yaml`; relative paths resolve from the working directory. `AEGISWOL_SUPERADMIN_TOKEN` takes precedence over the environment variable named by `superadmin.token_env`; `superadmin.token_file` is used when no environment variable is set. `AEGISWOL_SERVER_SECRET_FILE` overrides the YAML path.

Configuration, token, `SERVER_SECRET` and database files must be `0600`; their parent directories must not be writable by group or others (`0700` recommended). Startup validates the data directory and credential parents. The data directory must not reside in a temporary location such as `/tmp`. `server_secret_file` and `superadmin.token_file` must live on a persistent volume: ephemeral orchestrator mounts rotate `SERVER_SECRET` on restart and invalidate in-flight challenges.

Enable trusted NTP. The server rejects wall-clock rollback and forward jumps exceeding two seconds relative to the monotonic clock; a large NTP correction yields `503 unavailable` until the clock is corrected and the process restarted.

## Process

Run `aegiswol serve` with exactly one worker and no reload. A second instance using the same data directory fails on the exclusive lock. Stop with `SIGTERM`. `log_level` controls framework logging and never disables audit events.

The reverse proxy must overwrite source and protocol headers on every request, disable API caching and response buffering, and preserve the timeout ladder: `5s retry < 25s long poll < 35s client read timeout < 60s proxy read timeout`. A CDN must not shorten the waiting period or cache API responses. `client_expected_read_timeout` and `proxy_read_timeout` are validated at startup only; they do not rewrite the client or Nginx timeouts. Changing them requires matching changes on both ends. For a subdirectory mount such as `/aegiswol-server/`, the proxy must also strip the mount prefix; see [Reverse Proxy under a Subpath](reverse-proxy-subpath.md).

## Health and metrics

`GET /healthz` reports liveness; `GET /readyz` reports readiness. The reference proxy does not expose `/readyz` publicly. Online status derives from the current long poll or a complete device authentication within the last 90 seconds; it does not guarantee LAN reachability. Authenticated `GET /api/v1/superadmin/clients` includes `metrics`: in-process rate limiting, capacity rejections, authentication failures, noop counts and the live `polls_waiting` value.

## Backup

Protect backups at the same level as the database. Use SQLite online backup or a consistent snapshot taken after shutdown:

```sh
umask 077
install -d -m 0700 backups
sqlite3 data/aegiswol.sqlite3 '.backup backups/aegiswol.sqlite3'
```

Do not copy a live WAL-mode database file alone. When restoring an old snapshot, keep dispatch disabled until the original deadlines of active tasks in that snapshot have passed, to avoid replaying tasks whose ACKs were lost.

### Fresh Server setup

Start with the current example configuration and a fresh Server data directory or Docker volume. Register each router in WebUI or through the Superadmin API, then update its `client.conf` with the new PSK. Protect the persistent Server database and its backups as credentials.

## Credential rotation

- **Superadmin Token**. Generate a new token with `gen-superadmin-token`, replace the configured credential and restart.
- **Admin Token**. Rotate it from WebUI or the Superadmin API. The token ID, grants and idempotency records are preserved.
- **Client PSK:** delete the node in WebUI or the Superadmin API, then register it again and install the new PSK on the router. If the old identity has active tasks, wait for them to expire before reusing the ID.
- **SERVER_SECRET:** stop the service, replace the secret file securely and restart. Every restart invalidates outstanding challenges.

## Docker Compose (recommended on Linux)

[`docker-compose.yml`](../docker-compose.yml) is the recommended production deployment. It uses Linux host networking on purpose: the container joins the host network namespace, the backend stays bound to `127.0.0.1:8080`, port 8080 is never published, and `trusted_proxies` keeps trusting loopback only. The host Nginx still terminates TLS and is required for admin calls. Do not replace this with a bridge port publish without re-deriving the proxy trust boundary: a bridge peer becomes the TCP source address and would need to be trusted in `server.trusted_proxies`.

Prepare the private bind mount once, then start the service.

```sh
./scripts/compose-init.sh
docker compose up -d --build --wait
```

`compose-init.sh` is idempotent. It copies [`deploy/docker/config.example.yaml`](../deploy/docker/config.example.yaml) to `docker-config/config.yaml`, generates a random Superadmin Token at `docker-config/superadmin-token`, and fixes ownership to UID `10001` from inside the image, which also works for rootless/UID-remapped Docker. The gateway registry and issued Admin Tokens live in the `aegiswol-data` volume. Issue Admin Tokens from WebUI or the Superadmin API after deployment.

Use WebUI or the Superadmin API while the service is running. For offline provisioning, stop the Server and run `docker compose run --rm aegiswol addclient --name home-router-01` against the same volume.

The image sets `aegiswol` as its `ENTRYPOINT`, so `docker compose run --rm aegiswol <subcommand>` passes the subcommand to the CLI directly. Use `--entrypoint` when an arbitrary filesystem tool is needed, as `compose-init.sh` does for `chown`.

### Environment variables from `.env`

Compose loads **every** variable in `.env` (next to `docker-compose.yml`) into the container; see [`.env.example`](../.env.example) for the supported names. The file is optional — the defaults in `docker-compose.yml` apply when it is absent.

### Port already in use

8080 is only a default. If another service already holds it on the host, set a free loopback port once in `.env` (next to `docker-compose.yml`):

```sh
AEGISWOL_SERVER_PORT=18080
```

Compose passes this value to `serve --port`. The backend still binds `127.0.0.1` inside the host network namespace: no port is published, and `trusted_proxies` remains loopback-only. Update every `proxy_pass http://127.0.0.1:8080` in the host Nginx configuration (including the examples in `docs/reverse-proxy-subpath.md`) to the new port before restarting.

```sh
docker compose ps
docker compose logs -f aegiswol
docker compose exec aegiswol aegiswol check-config
docker compose down          # stop; keeps the named volume
docker compose down -v       # deletes the database and SERVER_SECRET
```

Stop the stack before replacing credentials.

### Raw `docker run` (equivalent, advanced)

If Compose is unavailable, the same host-network layout can be started directly. In the container config, set `server.data_dir` to `/var/lib/aegiswol` and `superadmin.token_file` to `/etc/aegiswol/superadmin-token`; the image points `SERVER_SECRET` to the same persistent volume and reads `/etc/aegiswol/config.yaml`.

```sh
install -m 0600 config.yaml docker-config/config.yaml
install -m 0600 data/superadmin-token docker-config/superadmin-token
sudo chown -R 10001:10001 docker-config
docker build --tag aegiswol:local .
docker volume create aegiswol-data
docker run --detach --name aegiswol --network host --read-only \
    --mount type=bind,src="$PWD/docker-config",dst=/etc/aegiswol,readonly \
    --mount type=volume,src=aegiswol-data,dst=/var/lib/aegiswol \
    aegiswol:local
```

Inspect `docker logs aegiswol` for startup failures.

## fail2ban

[`deploy/fail2ban/filter.d/aegiswol.conf`](../deploy/fail2ban/filter.d/aegiswol.conf) matches `admin_auth_failed` and management-path `rate_limited` events. Plaintext `403 https_required` responses are rejected by the proxy on port 80, are not counted against server rate limits and do not trigger the filter. The filter depends on the `%(asctime)s %(levelname)s %(message)s` format emitted by `aegiswol serve` via `logging.basicConfig`; other launch methods require matching `datepattern` and `failregex` adjustments.

Capture **stderr** from the service manager into a private log such as `/var/log/aegiswol/service.log`, install the filter to `/etc/fail2ban/filter.d/aegiswol.conf`, and verify with `fail2ban-regex /var/log/aegiswol/service.log /etc/fail2ban/filter.d/aegiswol.conf` before enabling the jail:

```ini
[aegiswol]
enabled = true
filter = aegiswol
backend = polling
logpath = /var/log/aegiswol/service.log
port = 443
findtime = 60
maxretry = 10
bantime = 600
```

Confirm that logged source IPs come from headers overwritten by a trusted proxy. With a CDN in the path, validate the real source separately and ban at the appropriate hop to avoid blocking shared proxies. Configure log rotation, file permissions and clock monitoring according to the deployment.
