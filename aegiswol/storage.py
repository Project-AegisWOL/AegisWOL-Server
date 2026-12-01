import asyncio
import base64
import hashlib
import json
import math
import os
import secrets
import sqlite3
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, TypeVar
from uuid import uuid4

import aiosqlite
from pydantic import Field

from .audit import audit
from .config import (
    MAX_CLIENTS,
    Clock,
    ConfigError,
    ServerConfig,
    private_mode,
)
from .protocol import (
    CapacityError,
    ClientID,
    Failure,
    ProtocolError,
    StrictModel,
    Target,
    task_id,
)

Row = sqlite3.Row
Params = Sequence[Any]
Result = TypeVar("Result")
ACTIVE = "status IN ('PENDING','DISPATCHED')"
SCHEMA_VERSION = 2
SCHEMA_ERROR = "unsupported SQLite schema; use a fresh server data directory"
# (task_id, 审计事件, 失败码)；只有 task_failure 带失败码。
Change = tuple[str, str, str | None]


class ConflictError(Exception):
    pass


class ClientAlreadyExists(Exception):
    pass


class ClientHasActiveTasks(Exception):
    pass


class InvalidAdminToken(Exception):
    pass


class AdminTokenNotFound(Exception):
    pass


class ClientNotFound(Exception):
    pass


class ClientChanged(Exception):
    pass


@dataclass(frozen=True)
class AdminCredential:
    id: str
    digest: bytes


def gateway_scope(column: str) -> str:
    return f"""EXISTS (
        SELECT 1 FROM admin_token_clients AS grants
        WHERE grants.admin_token_id=? AND grants.registration_id={column}
    )"""


def cursor_scope(client_id: str | None, status: str | None, admin_id: str) -> str:
    return hashlib.sha256(f"{admin_id}|{client_id or ''}|{status or ''}".encode()).hexdigest()


def encode_cursor(created_at: float, identifier: str, scope: str) -> str:
    raw = json.dumps(
        [created_at, identifier, scope], separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(cursor: str) -> tuple[float, str, str]:
    if not cursor or len(cursor) > 256:
        raise ProtocolError("invalid pagination cursor")
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ProtocolError("invalid pagination cursor") from None
    if (
        not isinstance(parsed, list)
        or len(parsed) != 3
        or isinstance(parsed[0], bool)
        or not isinstance(parsed[0], (int, float))
        or not math.isfinite(parsed[0])
        or not isinstance(parsed[1], str)
        or not isinstance(parsed[2], str)
        or len(parsed[2]) > 128
    ):
        raise ProtocolError("invalid pagination cursor")
    return float(parsed[0]), task_id(parsed[1]), parsed[2]


class Wake(Target):
    client_id: ClientID
    # 协议层硬上限 300 是纵深防御；实际运营上限由 admin_api 依据
    # max_task_ttl_seconds 再校验一次。保留两处，避免配置误放宽时无限 TTL。
    ttl_seconds: Annotated[int, Field(ge=5, le=300)]

    def digest(self) -> str:
        intent = (
            f"{self.client_id}\n{self.mac}\n{self.broadcast_ipv4}\n{self.port}\n{self.ttl_seconds}"
        )
        return hashlib.sha256(intent.encode()).hexdigest()


class ClientCreate(StrictModel):
    client_id: ClientID
    description: Annotated[str, Field(max_length=256)] = ""


async def check_schema(connection: aiosqlite.Connection, reserved: set[bytes]) -> bool:
    [(version,)] = await connection.execute_fetchall("PRAGMA user_version")
    if version == 0 and not await connection.execute_fetchall(
        "SELECT 1 FROM sqlite_schema LIMIT 1"
    ):
        return False
    if version != SCHEMA_VERSION:
        raise ConfigError(SCHEMA_ERROR)
    if not reserved.isdisjoint(
        key for (key,) in await connection.execute_fetchall("SELECT psk FROM clients")
    ):
        raise ConfigError("long-term credentials must be independent")
    return True


async def check_credentials(path: Path, reserved: set[bytes]) -> None:
    try:
        private_mode(path.lstat(), path)
    except FileNotFoundError:
        return
    try:
        async with aiosqlite.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=0.75) as db:
            await db.execute("BEGIN")
            await check_schema(db, reserved)
    except sqlite3.Error:
        raise ConfigError("cannot read the SQLite client registry") from None


class Repository:
    def __init__(
        self,
        connection: aiosqlite.Connection,
        config: ServerConfig,
        clock: Clock,
        reserved_psks: set[bytes],
    ):
        self.connection = connection
        self.config = config
        self.clock = clock
        self.lock = asyncio.Lock()
        self.cooldowns: dict[str, float] = {}
        self.reserved_psks = reserved_psks

    @classmethod
    async def open(
        cls, path: Path, config: ServerConfig, clock: Clock, reserved_psks: set[bytes]
    ) -> "Repository":
        def prepare() -> None:
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags, 0o600)
            try:
                private_mode(os.fstat(descriptor), path)
            finally:
                os.close(descriptor)
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = path.with_name(path.name + suffix)
                if sidecar.exists() or sidecar.is_symlink():
                    private_mode(sidecar.lstat(), sidecar)

        await asyncio.to_thread(prepare)
        connection = await aiosqlite.connect(path, isolation_level=None, timeout=0.75)
        connection.row_factory = Row
        repository = cls(connection, config, clock, reserved_psks)
        try:
            # aiosqlite.connect(timeout=0.75) 已设置 busy_timeout，无需重复 PRAGMA。
            await repository.write("PRAGMA foreign_keys=ON")
            await repository.write("PRAGMA synchronous=FULL")
            check = await repository.one("PRAGMA quick_check")
            if not check or check[0] != "ok":
                raise ConfigError("SQLite integrity check failed")
            await repository.initialize()
            journal = await repository.one("PRAGMA journal_mode=WAL")
            if journal is None or journal[0] != "wal":
                raise ConfigError("SQLite WAL is unavailable")
            await repository.recover()
        except BaseException:
            await connection.close()
            raise
        return repository

    async def write(self, sql: str, args: Params = ()) -> int:
        async with self.connection.execute(sql, args) as cursor:
            return cursor.rowcount

    async def one(self, sql: str, args: Params = ()) -> Row | None:
        async with self.connection.execute(sql, args) as cursor:
            return await cursor.fetchone()

    async def all(self, sql: str, args: Params = ()) -> list[Row]:
        async with self.connection.execute(sql, args) as cursor:
            return list(await cursor.fetchall())

    @asynccontextmanager
    async def exclusive(self) -> AsyncIterator[None]:
        try:
            async with asyncio.timeout(0.8):
                await self.lock.acquire()
        except TimeoutError:
            raise CapacityError("database_wait") from None
        try:
            yield
        finally:
            self.lock.release()

    async def transaction(
        self,
        operation: Callable[[], Awaitable[Result]],
        on_commit: Callable[[Result], None] | None = None,
    ) -> Result:
        async def run() -> Result:
            async with self.exclusive():
                await self.write("BEGIN IMMEDIATE")
                try:
                    value = await operation()
                    await self.connection.commit()
                except BaseException:
                    await self.connection.rollback()
                    raise
                if on_commit is not None:
                    try:
                        on_commit(value)
                    except Exception as exc:
                        # 事务已经提交：回调失败不能把已生效的写入伪装成 500，
                        # 否则调用方重试只会拿到幂等重放而非预期结果。
                        audit("on_commit_failed", type=type(exc).__name__)
                return value

        pending = asyncio.create_task(run())
        try:
            return await asyncio.shield(pending)
        except asyncio.CancelledError:
            while not pending.done():
                try:
                    await asyncio.shield(pending)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            if not pending.cancelled():
                pending.exception()
            raise

    async def initialize(self) -> None:
        async def apply() -> None:
            if await check_schema(self.connection, self.reserved_psks):
                return
            sql = await asyncio.to_thread(
                files("aegiswol").joinpath("schema.sql").read_text, encoding="utf-8"
            )
            for statement in sql.split(";"):
                if statement.strip():
                    await self.write(statement)

        await self.transaction(apply)

    async def authenticate_admin(self, digest: bytes) -> AdminCredential:
        async with self.exclusive():
            row = await self.one("SELECT id FROM admin_tokens WHERE digest=?", (digest,))
        if row is None:
            raise InvalidAdminToken
        return AdminCredential(row["id"], digest)

    async def require_admin(self, admin: AdminCredential) -> None:
        if not await self.one(
            "SELECT 1 FROM admin_tokens WHERE id=? AND digest=?", (admin.id, admin.digest)
        ):
            raise InvalidAdminToken

    async def list_admin_tokens(self) -> list[dict[str, Any]]:
        async def operation() -> list[dict[str, Any]]:
            rows = await self.all(
                """SELECT tokens.id, tokens.name, clients.id AS client_id
                FROM admin_tokens AS tokens
                LEFT JOIN admin_token_clients AS grants ON grants.admin_token_id=tokens.id
                LEFT JOIN clients ON clients.registration_id=grants.registration_id
                ORDER BY tokens.name, tokens.id, clients.id"""
            )
            tokens: dict[str, dict[str, Any]] = {}
            for row in rows:
                token = tokens.setdefault(
                    row["id"], {"id": row["id"], "name": row["name"], "client_ids": []}
                )
                if row["client_id"] is not None:
                    token["client_ids"].append(row["client_id"])
            return list(tokens.values())

        return await self.transaction(operation)

    async def _replace_admin_grants(
        self, identifier: str, client_ids: list[str], expected_registrations: dict[str, str] | None
    ) -> None:
        registrations = {
            row["id"]: row["registration_id"]
            for row in await self.all("SELECT id,registration_id FROM clients")
        }
        if expected_registrations is not None and any(
            registrations.get(cid) != expected_registrations[cid] for cid in client_ids
        ):
            raise ClientChanged
        if any(cid not in registrations for cid in client_ids):
            raise ClientNotFound
        await self.write("DELETE FROM admin_token_clients WHERE admin_token_id=?", (identifier,))
        if client_ids:
            await (
                await self.connection.executemany(
                    "INSERT INTO admin_token_clients (admin_token_id,registration_id) VALUES (?,?)",
                    ((identifier, registrations[cid]) for cid in client_ids),
                )
            ).close()

    async def create_admin_token(
        self,
        name: str,
        client_ids: list[str],
        digest: bytes,
        expected_registrations: dict[str, str] | None,
    ) -> str:
        async def operation() -> str:
            identifier = str(uuid4())
            await self.write(
                "INSERT INTO admin_tokens (id,name,digest) VALUES (?,?,?)",
                (identifier, name, digest),
            )
            await self._replace_admin_grants(identifier, client_ids, expected_registrations)
            return identifier

        return await self.transaction(operation)

    async def set_admin_grants(
        self, identifier: str, client_ids: list[str], expected_registrations: dict[str, str] | None
    ) -> None:
        async def operation() -> None:
            if not await self.one("SELECT 1 FROM admin_tokens WHERE id=?", (identifier,)):
                raise AdminTokenNotFound
            await self._replace_admin_grants(identifier, client_ids, expected_registrations)

        await self.transaction(operation)

    async def rotate_admin_token(self, identifier: str, digest: bytes) -> None:
        async def operation() -> None:
            if not await self.write(
                "UPDATE admin_tokens SET digest=? WHERE id=?", (digest, identifier)
            ):
                raise AdminTokenNotFound

        await self.transaction(operation)

    async def revoke_admin_token(self, identifier: str) -> None:
        async def operation() -> None:
            if not await self.write("DELETE FROM admin_tokens WHERE id=?", (identifier,)):
                raise AdminTokenNotFound

        await self.transaction(operation)

    async def register_client(
        self, client: ClientCreate, on_commit: Callable[[bytes, str], None] | None = None
    ) -> bytes:
        registration_id = str(uuid4())

        async def operation() -> bytes:
            cid = client.client_id
            if await self.one("SELECT 1 FROM clients WHERE id=?", (cid,)):
                raise ClientAlreadyExists
            if await self.one(
                f"SELECT 1 FROM tasks WHERE client_id=? AND {ACTIVE} AND expires_at>? LIMIT 1",
                (cid, self.clock.now()),
            ):
                raise ClientHasActiveTasks
            count = await self.one("SELECT count(*) FROM clients")
            assert count is not None
            if count[0] >= MAX_CLIENTS:
                raise CapacityError("client_registry")
            while True:
                key = secrets.token_bytes(32)
                if key not in self.reserved_psks and await self.write(
                    """INSERT INTO clients (id,registration_id,description,psk) VALUES (?,?,?,?)
                    ON CONFLICT(psk) DO NOTHING""",
                    (cid, registration_id, client.description, key),
                ):
                    break
            await self.write("DELETE FROM client_presence WHERE client_id=?", (cid,))
            return key

        return await self.transaction(
            operation, (lambda key: on_commit(key, registration_id)) if on_commit else None
        )

    async def delete_client(self, cid: str, on_commit: Callable[[None], None]) -> None:
        async def operation() -> None:
            await self.write("DELETE FROM clients WHERE id=?", (cid,))
            await self.write("DELETE FROM client_presence WHERE client_id=?", (cid,))

        await self.transaction(operation, on_commit)

    async def expire(self, now: float, cid: str | None = None) -> list[Row]:
        query = f"UPDATE tasks SET status='EXPIRED' WHERE {ACTIVE} AND expires_at<=?"
        args: Params = (now,)
        if cid is not None:
            query += " AND client_id=?"
            args = (now, cid)
        return await self.all(query + " RETURNING task_id,client_id", args)

    async def recover(self) -> None:
        async def operation() -> list[Row]:
            now = self.clock.now()
            lower_bound = await self.one(
                """SELECT max(latest) FROM (
                    SELECT max(max(created_at,coalesce(last_dispatched_at,0),
                        coalesce(acked_at,0),coalesce(late_ack_at,0))) AS latest FROM tasks
                    UNION ALL SELECT max(last_seen_at) FROM client_presence
                )"""
            )
            if lower_bound and lower_bound[0] is not None and now < lower_bound[0]:
                raise ConfigError("untrusted UTC: clock precedes persisted service timestamps")
            return await self.expire(now)

        await self.transaction(operation, self.committed_expiry)

    def committed_expiry(self, rows: list[Row]) -> None:
        for row in rows:
            self.cooldowns.pop(row["task_id"], None)
            audit("task_expired", **dict(row))

    async def sweep(self, cleanup: bool = False) -> None:
        async def operation() -> list[Row]:
            now = self.clock.now()
            expired = await self.expire(now)
            if cleanup:
                # 幂等记录先删，tasks 才能删（外键 + NOT EXISTS 约束）。
                # 因此当 idempotency_retention_hours > terminal_retention_hours 时，
                # 物理删除实际以较长的幂等保留期为准，terminal 只影响查询可见性。
                await self.write(
                    """DELETE FROM admin_idempotency WHERE rowid IN (
                        SELECT rowid FROM admin_idempotency WHERE cleanup_at<=?
                        ORDER BY cleanup_at LIMIT 512)""",
                    (now,),
                )
                cutoff = now - self.config.terminal_retention_hours * 3600
                await self.write(
                    """DELETE FROM tasks WHERE task_id IN (
                        SELECT task_id FROM tasks
                        WHERE ((status='ACKED' AND acked_at<=?)
                            OR (status='EXPIRED' AND expires_at<=?))
                        AND NOT EXISTS (
                            SELECT 1 FROM admin_idempotency WHERE task_id=tasks.task_id)
                        LIMIT 512)""",
                    (cutoff, cutoff),
                )
            return expired

        await self.transaction(operation, self.committed_expiry)

    async def create(
        self,
        wake: Wake,
        admin: AdminCredential,
        key: str,
        notify: Callable[[Row, bool], None] | None = None,
        *,
        check_client: Callable[[], None],
    ) -> tuple[Row, bool]:
        async def operation() -> tuple[Row, bool, list[Row]]:
            await self.require_admin(admin)
            check_client()
            client = await self.one(
                f"SELECT registration_id FROM clients WHERE id=? AND {gateway_scope('clients.registration_id')}",
                (wake.client_id, admin.id),
            )
            if client is None:
                raise ClientNotFound
            registration_id = client["registration_id"]
            now = self.clock.now()
            expired = await self.expire(now)
            digest = wake.digest()
            match = await self.one(
                """SELECT tasks.*, request_hash FROM admin_idempotency JOIN tasks USING(task_id)
                WHERE admin_token_id=? AND idempotency_key=?""",
                (admin.id, key),
            )
            if match is not None:
                if match["request_hash"] != digest or match["registration_id"] != registration_id:
                    raise ConflictError
                return match, True, expired
            count = await self.one(
                f"SELECT count(*), sum(client_id=?) FROM tasks WHERE {ACTIVE}", (wake.client_id,)
            )
            assert count is not None
            if (
                count[0] >= self.config.max_active_tasks
                or (count[1] or 0) >= self.config.max_client_tasks
            ):
                raise CapacityError("task_queue")
            identifier = str(uuid4())
            expires = now + wake.ttl_seconds
            row = await self.one(
                """INSERT INTO tasks (task_id,client_id,registration_id,mac,broadcast_ipv4,port,status,created_at,expires_at)
                VALUES (?,?,?,?,?,?,'PENDING',?,?) RETURNING *""",
                (
                    identifier,
                    wake.client_id,
                    registration_id,
                    wake.mac,
                    wake.broadcast_ipv4,
                    wake.port,
                    now,
                    expires,
                ),
            )
            assert row is not None
            await self.write(
                """INSERT INTO admin_idempotency
                (admin_token_id,idempotency_key,request_hash,task_id,created_at,cleanup_at)
                VALUES (?,?,?,?,?,?)""",
                (
                    admin.id,
                    key,
                    digest,
                    identifier,
                    now,
                    expires + self.config.idempotency_retention_hours * 3600,
                ),
            )
            return row, False, expired

        def committed(result: tuple[Row, bool, list[Row]]) -> None:
            row, replayed, expired = result
            if notify is not None:
                notify(row, replayed)
            self.committed_expiry(expired)

        row, replayed, _ = await self.transaction(operation, committed)
        return row, replayed

    async def is_ready(self) -> bool:
        async with self.exclusive():
            row = await self.one("PRAGMA user_version")
            return row is not None and row[0] == SCHEMA_VERSION

    async def get_presence(self, cid: str, registration_id: str | None = None) -> Row | None:
        async with self.exclusive():
            if registration_id is not None:
                return await self.one(
                    """SELECT presence.* FROM client_presence AS presence
                    JOIN clients ON clients.id=presence.client_id
                    WHERE clients.id=? AND clients.registration_id=?""",
                    (cid, registration_id),
                )
            return await self.one("SELECT * FROM client_presence WHERE client_id=?", (cid,))

    async def _fetch_task(
        self, identifier: str, now: float, admin: AdminCredential
    ) -> tuple[Row | None, list[Row]]:
        expired = await self.all(
            f"""UPDATE tasks SET status='EXPIRED' WHERE {ACTIVE}
            AND task_id=? AND expires_at<=? AND {gateway_scope("tasks.registration_id")}
            RETURNING task_id,client_id""",
            (identifier, now, admin.id),
        )
        row = await self.one(
            f"""SELECT * FROM tasks WHERE task_id=? AND {gateway_scope("tasks.registration_id")}
            AND CASE status WHEN 'ACKED' THEN acked_at WHEN 'EXPIRED' THEN expires_at
            ELSE expires_at END>?""",
            (identifier, admin.id, now - self.config.terminal_retention_hours * 3600),
        )
        return row, expired

    async def get_with_presence(
        self, identifier: str, admin: AdminCredential
    ) -> tuple[Row | None, Row | None, float]:
        async def operation() -> tuple[Row | None, Row | None, float, list[Row]]:
            await self.require_admin(admin)
            now = self.clock.now()
            row, expired = await self._fetch_task(identifier, now, admin)
            presence = (
                await self.one(
                    "SELECT * FROM client_presence WHERE client_id=?", (row["client_id"],)
                )
                if row is not None
                else None
            )
            return row, presence, now, expired

        row, presence, now, _ = await self.transaction(
            operation, lambda result: self.committed_expiry(result[3])
        )
        return row, presence, now

    async def list_tasks(
        self,
        admin: AdminCredential,
        *,
        client_id: str | None = None,
        status: str | None = None,
        limit: int = 20,
        cursor: str | None = None,
    ) -> tuple[list[Row], str | None, dict[str, Row], float]:
        scope = cursor_scope(client_id, status, admin.id)
        cursor_pair = decode_cursor(cursor) if cursor is not None else None
        if cursor_pair is not None and cursor_pair[2] != scope:
            # 换筛选条件复用游标会静默返回错位列表，直接拒绝（400）。
            raise ProtocolError("pagination cursor does not match filters")

        async def operation() -> tuple[list[Row], str | None, dict[str, Row], float, list[Row]]:
            await self.require_admin(admin)
            now = self.clock.now()
            expired = await self.expire(now)
            cutoff = now - self.config.terminal_retention_hours * 3600
            clauses = [
                "CASE status WHEN 'ACKED' THEN acked_at WHEN 'EXPIRED' THEN expires_at "
                "ELSE expires_at END > ?",
                gateway_scope("tasks.registration_id"),
            ]
            params: list[Any] = [cutoff, admin.id]
            if client_id is not None:
                clauses.append("client_id = ?")
                params.append(client_id)
            if status is not None:
                clauses.append("status = ?")
                params.append(status)
            if cursor_pair is not None:
                c_created, c_tid, _ = cursor_pair
                clauses.append("(created_at < ? OR (created_at = ? AND task_id < ?))")
                params.extend([c_created, c_created, c_tid])
            where_sql = " AND ".join(clauses)
            params.append(limit + 1)
            rows = await self.all(
                f"SELECT * FROM tasks WHERE {where_sql} "
                "ORDER BY created_at DESC, task_id DESC LIMIT ?",
                params,
            )
            has_more = len(rows) > limit
            items = rows[:limit]
            next_cursor = (
                encode_cursor(
                    float(items[-1]["created_at"]),
                    str(items[-1]["task_id"]),
                    scope,
                )
                if has_more and items
                else None
            )
            presence_rows = await self.all("SELECT * FROM client_presence")
            presence = {str(r["client_id"]): r for r in presence_rows}
            return items, next_cursor, presence, now, expired

        items, next_cursor, presence, now, _ = await self.transaction(
            operation, lambda result: self.committed_expiry(result[4])
        )
        return items, next_cursor, presence, now

    async def clients(self, admin: AdminCredential | None) -> tuple[list[Row], float]:
        async def operation() -> tuple[list[Row], float, list[Row]]:
            if admin is not None:
                await self.require_admin(admin)
            where = f"WHERE {gateway_scope('clients.registration_id')}" if admin else ""
            now = self.clock.now()
            expired = await self.expire(now)
            rows = await self.all(
                f"""SELECT clients.*, last_seen_at, last_ip,
                    (SELECT count(*) FROM tasks WHERE client_id=clients.id AND {ACTIVE})
                    AS pending_task_count
                FROM clients LEFT JOIN client_presence ON clients.id=client_presence.client_id
                {where}
                ORDER BY clients.id""",
                (admin.id,) if admin else (),
            )
            return rows, now, expired

        rows, now, _ = await self.transaction(
            operation, lambda result: self.committed_expiry(result[2])
        )
        return rows, now

    async def report(
        self,
        cid: str,
        ip: str,
        ack_ids: list[str],
        failures: list[Failure],
    ) -> tuple[list[str], float]:
        async def operation() -> tuple[list[str], float, list[Row], list[Change]]:
            now = self.clock.now()
            expired = await self.expire(now, cid)
            receipts = []
            changed: list[Change] = []
            cutoff = now - self.config.terminal_retention_hours * 3600
            for identifier in ack_ids:
                row = await self.one(
                    """SELECT status,acked_at,expires_at,late_ack_at FROM tasks
                    WHERE client_id=? AND task_id=?
                    AND registration_id=(SELECT registration_id FROM clients WHERE id=?)""",
                    (cid, identifier, cid),
                )
                if row is None:
                    continue
                if row["status"] == "EXPIRED":
                    if row["expires_at"] <= cutoff:
                        continue
                    if row["late_ack_at"] is None:
                        await self.write(
                            "UPDATE tasks SET late_ack_at=? WHERE task_id=?", (now, identifier)
                        )
                        changed.append((identifier, "late_ack", None))
                elif row["status"] == "ACKED":
                    if row["acked_at"] <= cutoff:
                        continue
                else:
                    updated = await self.write(
                        f"""UPDATE tasks SET status='ACKED',acked_at=?
                        WHERE task_id=? AND {ACTIVE} AND expires_at>?""",
                        (now, identifier, now),
                    )
                    if updated:
                        changed.append((identifier, "task_acked", None))
                receipts.append(identifier)
            for failure in failures:
                if await self.write(
                    f"""UPDATE tasks SET last_failure_code=?
                    WHERE task_id=? AND client_id=? AND {ACTIVE}""",
                    (failure.error_code, failure.task_id, cid),
                ):
                    changed.append((failure.task_id, "task_failure", failure.error_code))
            await self.write(
                """INSERT INTO client_presence (client_id,last_seen_at,last_ip) VALUES (?,?,?)
                ON CONFLICT(client_id)
                DO UPDATE SET last_seen_at=excluded.last_seen_at,last_ip=excluded.last_ip""",
                (cid, now, ip),
            )
            return receipts, now, expired, changed

        def committed(result: tuple[list[str], float, list[Row], list[Change]]) -> None:
            _, _, expired, changed = result
            self.committed_expiry(expired)
            for identifier, event, error_code in changed:
                if event == "task_acked":
                    self.cooldowns.pop(identifier, None)
                # 只给 task_failure 增加字段；既有事件（含 fail2ban 依赖的两个）
                # 的字段格式保持不变。
                if error_code is not None:
                    audit(event, task_id=identifier, client_id=cid, error_code=error_code)
                else:
                    audit(event, task_id=identifier, client_id=cid)

        receipts, now, _, _ = await self.transaction(operation, committed)
        return receipts, now

    async def dispatch(self, cid: str) -> tuple[list[Row], float | None, float]:
        async def operation() -> tuple[list[Row], float | None, list[Row], float]:
            now, tick = self.clock.now(), time.monotonic()
            margin = now + self.config.dispatch_min_remaining_ms / 1000
            # 只有真实到期才进入终态；剩余时间不足的任务留在原状态，仍被下面的
            # 查询排除，避免把 TTL 内的 ACK 误记为 late_ack。
            expired = await self.expire(now, cid)
            candidates = await self.all(
                f"""SELECT task_id,expires_at FROM tasks WHERE client_id=? AND {ACTIVE}
                AND expires_at>? ORDER BY created_at,task_id""",
                (cid, margin),
            )
            identifiers = []
            wake_at = None
            for row in candidates:
                identifier = row["task_id"]
                retry_at = self.cooldowns.get(identifier, tick)
                if retry_at <= tick:
                    identifiers.append(identifier)
                    if len(identifiers) == self.config.max_tasks_per_response:
                        break
                else:
                    next_check = min(retry_at, tick + row["expires_at"] - now)
                    wake_at = next_check if wake_at is None else min(wake_at, next_check)
            if identifiers:
                placeholders = ",".join("?" for _ in identifiers)
                dispatched = await self.all(
                    f"""UPDATE tasks SET status='DISPATCHED',attempt_count=attempt_count+1,
                    last_dispatched_at=?
                    WHERE {ACTIVE} AND task_id IN ({placeholders}) RETURNING *""",
                    (now, *identifiers),
                )
                dispatched.sort(key=lambda row: (row["created_at"], row["task_id"]))
                return dispatched, None, expired, now
            return [], wake_at, expired, now

        def committed(result: tuple[list[Row], float | None, list[Row], float]) -> None:
            dispatched, _, expired, _ = result
            retry_at = time.monotonic() + self.config.retry_interval_seconds
            self.committed_expiry(expired)
            for row in dispatched:
                self.cooldowns[row["task_id"]] = retry_at
                audit(
                    "task_dispatched" if row["attempt_count"] == 1 else "task_redispatched",
                    task_id=row["task_id"],
                    client_id=cid,
                    attempt_count=row["attempt_count"],
                )

        dispatched, wake_at, _, now = await self.transaction(operation, committed)
        return dispatched, wake_at, now
