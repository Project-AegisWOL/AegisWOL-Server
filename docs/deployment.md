# Deployment

## Configuration

[`config.example.yaml`](../config.example.yaml) documents all keys and defaults. `AEGISWOL_CONFIG_PATH` defaults to `./config.yaml`; relative paths resolve from the working directory. `AEGISWOL_ADMIN_TOKEN` takes precedence over the environment variable named by `admin.token_env`; `admin.token_file` is used when no environment variable is set. `AEGISWOL_SERVER_SECRET_FILE` overrides the YAML path.

Configuration, token, `SERVER_SECRET` and database files must be `0600`; their parent directories must not be writable by group or others (`0700` recommended). Startup validates the data directory and credential parents. The data directory must not reside in a temporary location such as `/tmp`. `server_secret_file` and `admin.token_file` must live on a persistent volume: ephemeral orchestrator mounts rotate `SERVER_SECRET` on restart and invalidate in-flight challenges.

Enable trusted NTP. The server rejects wall-clock rollback and forward jumps exceeding two seconds relative to the monotonic clock; a large NTP correction yields `503 unavailable` until the clock is corrected and the process restarted.

## Process

Run `aegiswol serve` with exactly one worker and no reload. A second instance using the same data directory fails on the exclusive lock. Stop with `SIGTERM`. `log_level` controls framework logging and never disables audit events.

The reverse proxy must overwrite source and protocol headers on every request, disable API caching and response buffering, and preserve the timeout ladder: `5s retry < 25s long poll < 35s client read timeout < 60s proxy read timeout`. A CDN must not shorten the waiting period or cache API responses. `client_expected_read_timeout` and `proxy_read_timeout` are validated at startup only; they do not rewrite the client or Nginx timeouts. Changing them requires matching changes on both ends. For a subdirectory mount such as `/aegiswol-server/`, the proxy must also strip the mount prefix; see [Reverse Proxy under a Subpath](reverse-proxy-subpath.md).

## Health and metrics

`GET /healthz` reports liveness; `GET /readyz` reports readiness. The reference proxy does not expose `/readyz` publicly. Online status derives from the current long poll or a complete device authentication within the last 90 seconds; it does not guarantee LAN reachability. Authenticated `GET /api/v1/admin/clients` includes `metrics`: in-process rate limiting, capacity rejections, authentication failures, noop counts and the live `polls_waiting` value.

## Backup

Protect backups at the same level as the database. Use SQLite online backup or a consistent snapshot taken after shutdown:

```sh
umask 077
install -d -m 0700 backups
sqlite3 data/aegiswol.sqlite3 '.backup backups/aegiswol.sqlite3'
```

Do not copy a live WAL-mode database file alone. When restoring an old snapshot, keep dispatch disabled until the original deadlines of active tasks in that snapshot have passed, to avoid replaying tasks whose ACKs were lost.

## Credential rotation

- **Admin Token:** generate a new random token, replace the credential and restart. Verify that no stale environment variable still overrides it. Query the original `task_id` instead of recreating the task with an old idempotency key across the rotation.
- **Client PSK:** disable the node in configuration and restart. Replace the PSK on both ends during a maintenance window using `aegiswol keygen`, or provision a new identity. Tasks that have not expired may still be dispatched to the original identity before it is re-enabled.
- **SERVER_SECRET:** stop the service, replace the secret file securely and restart. Every restart invalidates outstanding challenges.

## Docker (Linux)

The image runs as a non-root user. Linux host networking keeps the backend bound to the host loopback so the host Nginx can reach it; do not publish port 8080 or change the backend to `0.0.0.0`. Complete pairing first, then place `config.yaml` and the token file in a private directory (`docker-config` below).

In the container config, set `server.data_dir` to `/var/lib/aegiswol` and `admin.token_file` to `/etc/aegiswol/admin-token`. The image points `SERVER_SECRET` to the same persistent volume and reads `/etc/aegiswol/config.yaml`. Keep files `0600` and directories `0700`, owned by `10001:10001`:

```sh
install -m 0600 config.yaml docker-config/config.yaml
install -m 0600 data/admin-token docker-config/admin-token
sudo chown -R 10001:10001 docker-config
docker build --tag aegiswol:local .
docker volume create aegiswol-data
docker run --detach --name aegiswol --network host --read-only \
    --mount type=bind,src="$PWD/docker-config",dst=/etc/aegiswol,readonly \
    --mount type=volume,src=aegiswol-data,dst=/var/lib/aegiswol \
    aegiswol:local
```

For rootless or UID-remapped Docker, apply the corresponding UID mapping. Never bake credentials into the image or relax key permissions to make the container start. Inspect `docker logs aegiswol` for startup failures. System layers follow the Python base image tag; runtime and build dependencies are pinned by the lock files.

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
