# Reverse Proxy under a Subpath

AegisWOL Server registers every route at the ASGI root: `/api/v1/client/*`, `/api/v1/admin/*`, `/api/v1/superadmin/*`, `/healthz` and `/readyz` (see [Protocol and API](protocol.md)). It does not set `root_path` and it never emits absolute URLs. To serve it from a subdirectory such as `https://services.remiki.ren/aegiswol-server/`, keep the backend bound to loopback and have the reverse proxy **strip the mount prefix before forwarding**. No change to the server itself is needed for the path.

| Public URL | Path seen by the backend |
|---|---|
| `https://services.remiki.ren/aegiswol-server/api/v1/client/challenge` | `/api/v1/client/challenge` |
| `https://services.remiki.ren/aegiswol-server/api/v1/client/poll` | `/api/v1/client/poll` |
| `https://services.remiki.ren/aegiswol-server/api/v1/client/report` | `/api/v1/client/report` |
| `https://services.remiki.ren/aegiswol-server/api/v1/admin/wake` | `/api/v1/admin/wake` |
| `https://services.remiki.ren/aegiswol-server/api/v1/admin/tasks` | `/api/v1/admin/tasks` |
| `https://services.remiki.ren/aegiswol-server/api/v1/admin/tasks/{task_id}` | `/api/v1/admin/tasks/{task_id}` |
| `https://services.remiki.ren/aegiswol-server/api/v1/admin/clients` | `/api/v1/admin/clients` |
| `https://services.remiki.ren/aegiswol-server/healthz` | `/healthz` |

Do **not** forward `/aegiswol-server/...` unchanged: the routes would return `404` and the admin authentication branch in `Boundary` would not run. The app also uses `redirect_slashes=False`, so use the exact paths above; a trailing slash after an endpoint is not normalized.

## Nginx reference

Based on [`deploy/nginx/aegiswol.conf`](../deploy/nginx/aegiswol.conf). Replace `server_name`, certificate paths and the mount prefix as needed. The backend stays on `127.0.0.1:8080` and port 8080 must remain unexposed.

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name services.remiki.ren;

    access_log off;
    error_log stderr crit;
    client_header_timeout 5s;
    client_body_timeout 5s;
    client_max_body_size 64k;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto http;
    proxy_set_header X-Real-IP "";
    proxy_set_header Forwarded "";
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_cache off;
    proxy_connect_timeout 5s;
    proxy_read_timeout 60s;
    proxy_hide_header Cache-Control;
    proxy_hide_header X-Content-Type-Options;
    add_header Cache-Control no-store always;
    add_header X-Content-Type-Options nosniff always;

    location ^~ /aegiswol-server/api/v1/client/ {
        proxy_pass http://127.0.0.1:8080/api/v1/client/;
    }
    location = /aegiswol-server/api/v1/admin { return 403; }
    location ^~ /aegiswol-server/api/v1/admin/ { return 403; }
    location = /aegiswol-server/api/v1/superadmin { return 403; }
    location ^~ /aegiswol-server/api/v1/superadmin/ { return 403; }
    location / { return 404; }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name services.remiki.ren;
    ssl_certificate /etc/nginx/tls/services.fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/services.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    access_log off;
    error_log stderr crit;
    client_header_timeout 5s;
    client_body_timeout 5s;
    client_max_body_size 64k;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Real-IP "";
    proxy_set_header Forwarded "";
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_cache off;
    proxy_connect_timeout 5s;
    proxy_read_timeout 60s;
    proxy_hide_header Cache-Control;
    proxy_hide_header X-Content-Type-Options;
    add_header Cache-Control no-store always;
    add_header X-Content-Type-Options nosniff always;

    location ^~ /aegiswol-server/api/v1/client/ {
        proxy_pass http://127.0.0.1:8080/api/v1/client/;
    }
    location ^~ /aegiswol-server/api/v1/admin/ {
        client_max_body_size 32k;
        proxy_pass http://127.0.0.1:8080/api/v1/admin/;
    }
    location ^~ /aegiswol-server/api/v1/superadmin/ {
        client_max_body_size 2m;
        proxy_pass http://127.0.0.1:8080/api/v1/superadmin/;
    }
    location = /aegiswol-server/healthz {
        proxy_pass http://127.0.0.1:8080/healthz;
    }
    # Optional: expose readiness only to a trusted monitoring network.
    # location = /aegiswol-server/readyz { proxy_pass http://127.0.0.1:8080/readyz; }
    location / { return 404; }
}
```

`proxy_pass` with a URI (here `/api/v1/client/` and `/api/v1/admin/`) is what removes the mount prefix; Nginx replaces the matched `location` prefix with that URI and preserves the query string. A bare `proxy_pass http://127.0.0.1:8080;` inside a prefixed `location` forwards the full public path and breaks routing. A single `location ^~ /aegiswol-server/ { proxy_pass http://127.0.0.1:8080/; }` also strips the prefix, but it exposes every backend path under the mount; the explicit locations above preserve the reference policy: admin calls are rejected on port 80, `/readyz` is not public, and everything else returns `404`.

Validate with `nginx -t` and reload.

## Server and proxy settings

- Keep `server.trusted_proxies` in `config.yaml` limited to the directly controlled proxy (the example trusts `127.0.0.1/32` and `::1/128`). If Nginx runs on another host, add that host's address; do not trust broad CDN ranges. The admin API accepts `X-Forwarded-Proto: https` only from a trusted peer, so an untrusted proxy yields `403 https_required`.
- Keep the header overwrites shown above. `X-Forwarded-For $remote_addr`, an empty `X-Real-IP`/`Forwarded`, and a single `X-Forwarded-Proto` value prevent a client from spoofing the source IP used for rate limiting, audit logs and fail2ban.
- Keep `proxy_request_buffering off`, `proxy_buffering off`, `proxy_cache off`, `Cache-Control: no-store` and the timeout ladder (`5s retry < 25s long poll < 35s client read timeout < 60s proxy read timeout`). The mount does not change these constraints; see [Deployment](deployment.md).
- No `proxy_redirect` or HTML rewriting is needed: the API returns JSON without absolute URLs or redirects. With the explicit locations above, anything outside the listed endpoints (including the bare `/aegiswol-server/` root) returns Nginx's `404`; with the single-location shortcut, unknown paths under the mount reach the backend and return its structured `404` JSON.
- Audit logs still record unprefixed routes (for example `route=/api/v1/admin/clients`), so the fail2ban filter in `deploy/fail2ban/filter.d/aegiswol.conf` needs no change.

## Client and WebUI base URLs

Both consumers append the endpoint paths to a base URL and preserve a path prefix, so only their base URL changes.

- **Rust client:** set `server_url = https://services.remiki.ren/aegiswol-server` in `config.example.conf` style configs. The CLI `--server-url` and `AEGISWOL_SERVER_URL` take precedence. For OpenWrt: `uci set aegiswol.main.server_url='https://services.remiki.ren/aegiswol-server' && uci commit aegiswol`. A trailing `/` is optional; query strings and fragments are rejected.
- **WebUI:** on the **Servers** page set the server's **Base URL** to `https://services.remiki.ren/aegiswol-server`. This is the per-server `base_url` field, not `server.public_base_url` in the WebUI's own `config.yaml` (which is the WebUI's external address). If `egress.mode` is `allowlist`, also add `services.remiki.ren` to `egress.allowed_hosts`; keep `allow_insecure_http: false`.
- **Admin `curl`:** set `BASE=https://services.remiki.ren/aegiswol-server` in the helper from [Getting Started](getting-started.md#5-first-wake-via-the-api) and use the same management API paths. Admin calls must start as HTTPS; a token already sent over port 80 cannot be reclaimed.

## Verification

```sh
curl --fail --silent --show-error https://services.remiki.ren/aegiswol-server/healthz
# 403 from Nginx: plaintext never reaches the admin API
curl -sS -o /dev/null -w '%{http_code}\n' \
    http://services.remiki.ren/aegiswol-server/api/v1/admin/clients
# 404: the unmounted root path is not proxied
curl -sS -o /dev/null -w '%{http_code}\n' \
    https://services.remiki.ren/api/v1/admin/clients
# authenticated Superadmin call (token passed via stdin)
{ printf 'Authorization: Bearer '; tr -d '\r\n' < data/superadmin-token; printf '\n'; } |
    curl --fail --silent --show-error --header @- \
        https://services.remiki.ren/aegiswol-server/api/v1/superadmin/clients
```

The health check and the authenticated call should return `{"status":"ok"}` and the client list respectively. Then wake a device using the prefixed `BASE`, confirm the task reaches `ACKED`, and check the service log: `route=/api/v1/superadmin/clients` confirms the prefix is being stripped. If clients return `404` or admin calls return `403 https_required`, recheck the `proxy_pass` URI and `trusted_proxies` first.
