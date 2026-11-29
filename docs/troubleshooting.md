# Troubleshooting

| Symptom | Check |
|---|---|
| `403 https_required` | Use HTTPS for admin calls; confirm the proxy overwrites `X-Forwarded-Proto` and that the TCP peer is listed in `trusted_proxies`. Never forge the header client-side. |
| Admin `401` / `429` | Verify token injection precedence and restart after rotation; honour `Retry-After`; inspect `admin_auth_failed` and `rate_limited` events. |
| Device `401` persists | Check PSK, client ID, `enabled` and server clock; discard the current ticket and re-acquire one while preserving queued ACKs. |
| `PENDING` / `DISPATCHED` | Check last authentication and online state in `/clients`; correlate `task_dispatched` and `task_redispatched` with the `task_id`. `DISPATCHED` does not confirm downlink delivery. |
| `EXPIRED` | Inspect `attempt_count`, `last_dispatched_at`, `last_failure_code` and `late_ack_at` for the `task_id`, then search the audit log (`rg --fixed-strings "$TASK_ID" /var/log/aegiswol/service.log`). `attempt_count=0` means no dispatch was committed; `udp_send_failed` indicates broadcast permissions or LAN routing. |
| `ACKED` but the host is down | The client confirmed transmission. Check target NIC/BIOS WoL settings, suspended power, broadcast address and VLAN; capture packets on the target segment. |
| `503 unavailable` | Check clock, SQLite lock and disk, active task and long-poll capacity, and replay-cache capacity. Back off; do not retry the same wake with a new idempotency key. |
| `listen address ... is already in use` | Another process holds `server.port`. Change `AEGISWOL_SERVER_PORT` in `.env` (Compose) or `server.port` in `config.yaml`, and update the Nginx `proxy_pass` target to match. |

Audit events are emitted on stderr by `aegiswol serve`. See [Deployment](deployment.md#fail2ban) for the reference fail2ban filter and log requirements.
