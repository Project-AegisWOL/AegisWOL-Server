CREATE TABLE clients (
    id TEXT PRIMARY KEY NOT NULL,
    registration_id TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL,
    psk BLOB NOT NULL UNIQUE CHECK (typeof(psk) = 'blob' AND length(psk) = 32)
);

CREATE TABLE tasks (
    task_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    registration_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    broadcast_ipv4 TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'DISPATCHED', 'ACKED', 'EXPIRED')),
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL CHECK (expires_at > created_at),
    last_dispatched_at REAL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    acked_at REAL,
    late_ack_at REAL,
    last_failure_code TEXT,
    CHECK ((status = 'ACKED') = (acked_at IS NOT NULL)),
    CHECK (late_ack_at IS NULL OR status = 'EXPIRED'),
    CHECK ((attempt_count = 0) = (last_dispatched_at IS NULL)),
    CHECK (status != 'DISPATCHED' OR attempt_count > 0),
    CHECK (status != 'PENDING' OR attempt_count = 0)
);
CREATE INDEX tasks_by_client ON tasks (client_id, status, created_at, task_id);
CREATE INDEX tasks_by_expiry ON tasks (status, expires_at);
CREATE INDEX tasks_by_ack_retention ON tasks (status, acked_at);
CREATE INDEX tasks_by_created_desc ON tasks (created_at DESC, task_id DESC);

CREATE INDEX tasks_by_registration ON tasks (registration_id, created_at DESC, task_id DESC);

CREATE TABLE admin_tokens (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    digest BLOB NOT NULL UNIQUE CHECK (typeof(digest) = 'blob' AND length(digest) = 32)
);

CREATE TABLE admin_token_clients (
    admin_token_id TEXT NOT NULL REFERENCES admin_tokens(id) ON DELETE CASCADE,
    registration_id TEXT NOT NULL REFERENCES clients(registration_id) ON DELETE CASCADE,
    PRIMARY KEY (admin_token_id, registration_id)
);
CREATE INDEX admin_token_clients_by_registration ON admin_token_clients (registration_id);

CREATE TABLE admin_idempotency (
    admin_token_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    created_at REAL NOT NULL,
    cleanup_at REAL NOT NULL,
    PRIMARY KEY (admin_token_id, idempotency_key)
);
CREATE INDEX idempotency_by_expiry ON admin_idempotency (cleanup_at);
CREATE INDEX idempotency_by_task ON admin_idempotency (task_id);

CREATE TABLE client_presence (
    client_id TEXT PRIMARY KEY,
    last_seen_at REAL NOT NULL,
    last_ip TEXT NOT NULL
);

PRAGMA user_version=2;
