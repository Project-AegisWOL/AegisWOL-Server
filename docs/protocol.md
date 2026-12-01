# Protocol and API

## Endpoints

| Method | Path | Authentication |
|---|---|---|
| `GET` | `/healthz` | None |
| `GET` | `/readyz` | None |
| `GET` | `/api/v1/client/challenge` | Client PSK |
| `POST` | `/api/v1/client/poll` | Client PSK + challenge |
| `POST` | `/api/v1/client/report` | Client PSK + challenge |
| `POST` | `/api/v1/admin/wake` | Admin Token over HTTPS |
| `GET` | `/api/v1/admin/tasks` | Admin Token over HTTPS |
| `GET` | `/api/v1/admin/tasks/{task_id}` | Admin Token over HTTPS |
| `GET` | `/api/v1/admin/clients` | Admin Token over HTTPS |
| `GET` / `POST` | `/api/v1/superadmin/clients` | Superadmin Token over HTTPS |
| `DELETE` | `/api/v1/superadmin/clients/{client_id}` | Superadmin Token over HTTPS |
| `GET` / `POST` | `/api/v1/superadmin/admin-tokens` | Superadmin Token over HTTPS |
| `PUT` | `/api/v1/superadmin/admin-tokens/{id}/clients` | Superadmin Token over HTTPS |
| `POST` | `/api/v1/superadmin/admin-tokens/{id}/rotate` | Superadmin Token over HTTPS |
| `DELETE` | `/api/v1/superadmin/admin-tokens/{id}` | Superadmin Token over HTTPS |

`GET /api/v1/admin/tasks` accepts `client_id`, `status` (`PENDING`, `DISPATCHED`, `ACKED`, `EXPIRED`), `limit` (1–100) and an opaque `cursor`. `POST /api/v1/admin/wake` requires `client_id`, `mac`, `broadcast_ipv4`, an `Idempotency-Key` of 16–128 characters from `[A-Za-z0-9._:-]`, and optional `port` and `ttl_seconds`. It returns `202` with the task view; replays carry `Idempotency-Replayed: true`.

Errors are JSON objects of the form `{"error": {"code": "...", "message": "..."}}` with the corresponding HTTP status.

## Client registration

- `POST /api/v1/superadmin/clients` takes a JSON object such as `{"client_id":"home-router-01","description":"Home router"}`. Use 1–64 lowercase ASCII letters, digits, underscores or hyphens, starting with a letter or digit. The optional description has a 256-character limit. A `201` response contains `client_id`, `description` and the generated 32-byte PSK in standard Base64. This is the only API response that returns the PSK. A duplicate ID returns `409 client_already_exists`. If the creation response is lost, check the list, then delete and re-register the client if you need new credentials.
- `DELETE /api/v1/superadmin/clients/{client_id}` requires the client's `etag` from the list or the `ETag` header from creation. Send this value in `If-Match`, including its quotes. The response is `204` on removal, `404 client_not_found` for an absent client, `412 client_changed` for a different registration, or `428 client_etag_required` if the header is missing.
- Removal revokes the PSK and ends the long poll. The registration’s grants are removed and unfinished tasks expire at their original deadline. A new registration starts with its own authorization and task history. An already delivered task may still execute. Until the old tasks expire, reusing the ID returns `409 client_has_active_tasks`. Reuse an ID for the same logical router, since saved devices address it by ID.

## Admin Tokens

Management requests use the Bearer credential for their API. Deployment configures the Superadmin Token. The Admin Token registry starts empty.

- `POST /api/v1/superadmin/admin-tokens` takes `{"name":"Lab","client_ids":["lab-router"]}` and returns `201` with `id`, `name`, `client_ids` and `token`.
- `GET /api/v1/superadmin/admin-tokens` returns `{"admin_tokens":[...]}` with IDs, names and gateway grants.
- `PUT /api/v1/superadmin/admin-tokens/{id}/clients` replaces the grants with `{"client_ids":[...]}` and returns `204`. An empty list grants zero gateways. Each ID must identify a registered gateway.
- `POST /api/v1/superadmin/admin-tokens/{id}/rotate` replaces the secret and returns `200` with the same `id` and a new `token`.
- `DELETE /api/v1/superadmin/admin-tokens/{id}` revokes the token and returns `204`.

Issuing or updating grants accepts an optional `client_etags` object keyed by every selected `client_id`. Use the ETags from the Superadmin gateway list. If a selected registration has changed or been deleted, the request returns `412 client_changed` and leaves the grants intact. Requests using only `client_ids` select the current registrations.

The Server stores token digests. The full secret appears on issuance and rotation. Admin Tokens can discover their granted gateways and read their shared task history. Waking an ungranted gateway or reading an ungranted task returns `404`. A task list filtered by an ungranted gateway is empty. Revocation and scope changes apply to subsequent requests. Already accepted tasks keep their original deadlines.

## Task lifecycle

A task is `PENDING` until dispatched, `DISPATCHED` after delivery to a client, `ACKED` after the client confirms socket-level transmission, or `EXPIRED` at its deadline. `DISPATCHED` does not prove the downlink reached the client. Late ACKs do not change terminal state; absence of a valid ACK does not prove that no packet was sent. Unacknowledged tasks provide at-least-once delivery within their TTL; client restarts and deduplication-ring overflow may cause duplicate broadcasts.

Idempotency keys are scoped to the stable Admin Token ID and remain valid across rotation. The request target includes the gateway registration. A changed target, port or TTL under the same key returns `409 idempotency_conflict`. Records expire after `idempotency_retention_hours`. Configuration requires `idempotency_retention_hours >= terminal_retention_hours`; physical deletion of terminal tasks is therefore bounded by the longer idempotency retention, while `terminal_retention_hours` controls query visibility.

## Wire format v1

[`aegiswol/protocol.py`](../aegiswol/protocol.py) defines fields, canonical Base64, JSON parsing and validation. [`aegiswol-v1-test-vectors.json`](../aegiswol-v1-test-vectors.json) is the fixed interoperability vector set; its credentials are test-only and must never be deployed.

- IETF ChaCha20-Poly1305 (RFC 8439) with domain-separated AAD bound to the client identity.
- Requests combine a PSK-authenticated ticket with a single-use challenge bound to the node and boot generation; responses bind to the current `req_nonce`. Replay protection applies in both directions.
- Clients should use a 16-byte `req_nonce`. Envelope JSON is capped at 65536 bytes, plaintext at 16384 bytes, tickets at 4096 bytes; a response carries at most 16 tasks and 64 ACK or failure entries. The constants in `aegiswol/protocol.py` are authoritative.

## Security boundaries

- The protocol protects confidentiality, integrity and replay resistance of the business payload. HTTP still exposes `client_id`, source IP, message length and access timing. An active attacker can drop, delay, block or replay valid requests to cause denial of service; the protocol does not provide availability guarantees. Prefer TLS.
- An Admin Token can submit wake targets reachable from its granted gateways. Superadmin handles gateway and token administration. Keep each gateway’s network reachability aligned with the intended scope.
- Run one Server worker against each registry.
- The server only validates that `broadcast_ipv4` is an IPv4 address whose last octet is `255`; it does not verify that the address is a real directed broadcast for the target LAN (`255.255.255.255` is accepted). Confirm the target subnet on the management side.
- Altering retry, polling or retention parameters requires corresponding changes on the client and reverse proxy.
