import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import APIRouter, Request
from pydantic import Field, ValidationError
from starlette.responses import Response

from ..audit import audit
from ..config import MAX_CLIENTS
from ..protocol import ADMIN_LIMIT, ClientID, ProtocolError, StrictModel, b64, client_id, task_id
from ..storage import (
    AdminCredential,
    ClientAlreadyExists,
    ClientCreate,
    ClientHasActiveTasks,
    Row,
    Wake,
)
from .boundary import ADMIN, SUPERADMIN, APIError, iso, read_json_body, response
from .runtime import Node, Runtime

# Each grant can carry a 64-character ID and an ETag beside the ID list.
ADMIN_GRANT_LIMIT = MAX_CLIENTS * 176 + ADMIN_LIMIT
IDEMPOTENCY = re.compile(r"[A-Za-z0-9._:-]{16,128}", re.ASCII)
CLIENT_ETAG = re.compile(r'"[0-9a-f]{32}"', re.ASCII)
TASK_STATUSES = frozenset({"PENDING", "DISPATCHED", "ACKED", "EXPIRED"})
TASK_LIST_PARAMS = frozenset({"client_id", "status", "limit", "cursor"})

router = APIRouter(prefix=ADMIN)
superadmin_router = APIRouter(prefix=SUPERADMIN)


@dataclass(frozen=True)
class TaskListQuery:
    client_id: str | None
    status: str | None
    limit: int
    cursor: str | None


def parse_task_list_query(request: Request) -> TaskListQuery:
    seen: set[str] = set()
    for key, _ in request.query_params.multi_items():
        if key not in TASK_LIST_PARAMS or key in seen:
            raise APIError(400, "invalid_request")
        seen.add(key)

    cid_raw = request.query_params.get("client_id")
    cid: str | None = None
    if cid_raw is not None:
        try:
            cid = client_id(cid_raw)
        except ProtocolError:
            raise APIError(400, "invalid_request") from None

    status_filter = request.query_params.get("status")
    if status_filter is not None and status_filter not in TASK_STATUSES:
        raise APIError(400, "invalid_request")

    limit_raw = request.query_params.get("limit")
    if limit_raw is not None:
        if not re.fullmatch(r"[0-9]{1,4}", limit_raw):
            raise APIError(400, "invalid_request")
        limit = int(limit_raw)
        if not 1 <= limit <= 100:
            raise APIError(400, "invalid_request")
    else:
        limit = 20

    # 长度与格式由 storage.decode_cursor 统一校验（错误同样是 400 invalid_request）。
    cursor = request.query_params.get("cursor")

    return TaskListQuery(client_id=cid, status=status_filter, limit=limit, cursor=cursor)


def task_view(runtime: Runtime, row: Row, presence: Row | None, now: float) -> dict[str, Any]:
    data = {
        key: row[key]
        for key in (
            "task_id",
            "client_id",
            "mac",
            "broadcast_ipv4",
            "port",
            "status",
            "attempt_count",
            "last_failure_code",
        )
    }
    data.update(
        {
            key: iso(row[key])
            for key in (
                "created_at",
                "expires_at",
                "last_dispatched_at",
                "acked_at",
                "late_ack_at",
            )
        }
    )
    node = runtime.nodes.get(row["client_id"])
    data["client_online"] = (
        node is not None
        and node.registration_id == row["registration_id"]
        and runtime.online(row["client_id"], presence, wall=now)
    )
    return data


@router.post("/wake")
async def wake(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    admin: AdminCredential = request.state.admin
    keys = request.headers.getlist("idempotency-key")
    if len(keys) != 1 or not IDEMPOTENCY.fullmatch(keys[0]):
        raise APIError(400, "invalid_request")
    try:
        data = await read_json_body(request, ADMIN_LIMIT, runtime.settings.body_timeout_seconds)
        data.setdefault("port", runtime.settings.default_port)
        data.setdefault("ttl_seconds", runtime.settings.default_task_ttl_seconds)
        intent = Wake.model_validate(data)
    except (ValidationError, ProtocolError):
        raise APIError(400, "invalid_request") from None
    if intent.ttl_seconds > runtime.settings.max_task_ttl_seconds:
        raise APIError(400, "invalid_request")
    node = runtime.nodes.get(intent.client_id)
    if node is None:
        raise APIError(404, "client_not_found")

    def check_client() -> None:
        # The registry and wake writes share the repository transaction lock.
        if runtime.nodes.get(intent.client_id) is not node:
            raise APIError(404, "client_not_found")

    def notify(row: Row, replayed: bool) -> None:
        if not replayed:
            # 重放不产生新任务，无需唤醒长轮询，否则会多一次纯空轮询。
            node.event.set()
        audit(
            "admin_wake",
            task_id=row["task_id"],
            client_id=intent.client_id,
            mac=intent.mac,
            broadcast_ipv4=intent.broadcast_ipv4,
            port=intent.port,
            created_at=iso(row["created_at"]),
            ttl_seconds=intent.ttl_seconds,
            replayed=replayed,
            ip=request.state.source_ip,
            admin_id=admin.id,
        )

    row, replayed = await runtime.repo.create(
        intent, admin, keys[0], notify, check_client=check_client
    )
    headers = {"Idempotency-Replayed": "true"} if replayed else {}
    entry = await runtime.repo.get_presence(intent.client_id, row["registration_id"])
    return response(task_view(runtime, row, entry, runtime.clock.now()), 202, **headers)


@router.get("/tasks")
async def list_tasks(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    query = parse_task_list_query(request)
    try:
        items, next_cursor, presence, wall = await runtime.repo.list_tasks(
            request.state.admin,
            client_id=query.client_id,
            status=query.status,
            limit=query.limit,
            cursor=query.cursor,
        )
    except ProtocolError:
        raise APIError(400, "invalid_request") from None

    audit("admin_task_list", count=len(items), ip=request.state.source_ip)
    return response(
        {
            "tasks": [
                task_view(runtime, row, presence.get(row["client_id"]), wall) for row in items
            ],
            "next_cursor": next_cursor,
        }
    )


@router.get("/tasks/{identifier}")
async def query_task(request: Request, identifier: str) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        task_id(identifier)
    except ProtocolError:
        raise APIError(404, "task_not_found") from None
    row, entry, wall = await runtime.repo.get_with_presence(identifier, request.state.admin)
    if row is None:
        raise APIError(404, "task_not_found")
    audit("admin_task_query", task_id=identifier, ip=request.state.source_ip)
    return response(task_view(runtime, row, entry, wall))


@router.get("/clients")
async def clients(request: Request) -> Response:
    return await client_list(request, request.state.admin)


@superadmin_router.get("/clients")
async def superadmin_clients(request: Request) -> Response:
    return await client_list(request, None)


async def client_list(request: Request, admin: AdminCredential | None) -> Response:
    runtime: Runtime = request.app.state.runtime
    rows, wall = await runtime.repo.clients(admin)
    audit("admin_clients_list" if admin else "superadmin_clients_list", ip=request.state.source_ip)
    entries = []
    for row in rows:
        cid = row["id"]
        node = runtime.nodes.get(cid)
        if node is not None and node.key != row["psk"]:
            node = None
        presence = row if row["last_seen_at"] is not None else None
        entries.append(
            {
                "client_id": cid,
                "etag": runtime.client_etag(cid, row["psk"]),
                "description": row["description"],
                "online": node is not None and runtime.online(cid, presence, wall=wall),
                "poll_in_progress": node is not None and node.active is not None,
                "last_seen_at": iso(row["last_seen_at"]),
                "last_ip": row["last_ip"],
                "pending_task_count": row["pending_task_count"],
            }
        )
    data: dict[str, Any] = {"clients": entries}
    if admin is None:
        waiting = sum(
            node.active is not None and node.active.waiting for node in runtime.nodes.values()
        )
        data["metrics"] = {**runtime.metrics, "polls_waiting": waiting}
    return response(data)


@superadmin_router.post("/clients")
async def create_client(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        data = await read_json_body(request, ADMIN_LIMIT, runtime.settings.body_timeout_seconds)
        client = ClientCreate.model_validate(data)
    except (ValidationError, ProtocolError):
        raise APIError(400, "invalid_request") from None

    def registered(key: bytes, registration_id: str) -> None:
        runtime.nodes[client.client_id] = Node(key, registration_id)
        audit(
            "superadmin_client_created",
            client_id=client.client_id,
            ip=request.state.source_ip,
        )

    try:
        key = await runtime.repo.register_client(client, registered)
    except ClientAlreadyExists:
        raise APIError(409, "client_already_exists") from None
    except ClientHasActiveTasks:
        raise APIError(409, "client_has_active_tasks") from None
    return response(
        {**client.model_dump(), "psk": b64(key)},
        201,
        ETag=runtime.client_etag(client.client_id, key),
    )


@superadmin_router.delete("/clients/{identifier}")
async def delete_client(request: Request, identifier: str) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        cid = client_id(identifier)
    except ProtocolError:
        raise APIError(400, "invalid_request") from None
    tags = request.headers.getlist("if-match")
    if not tags:
        raise APIError(428, "client_etag_required")
    if len(tags) != 1 or not CLIENT_ETAG.fullmatch(tags[0]):
        raise APIError(400, "invalid_request")
    node = runtime.nodes.get(cid)
    if node is None:
        raise APIError(404, "client_not_found")

    def removed(_: None) -> None:
        runtime.remove_node(cid)
        audit(
            "superadmin_client_deleted",
            client_id=cid,
            ip=request.state.source_ip,
        )

    async with node.lock:
        if runtime.nodes.get(cid) is not node:
            if cid not in runtime.nodes:
                raise APIError(404, "client_not_found")
            raise APIError(412, "client_changed")
        if tags[0] != runtime.client_etag(cid, node.key):
            raise APIError(412, "client_changed")
        await runtime.repo.delete_client(cid, removed)
    return Response(status_code=204)


class AdminGrant(StrictModel):
    client_ids: Annotated[list[ClientID], Field(max_length=MAX_CLIENTS)]
    client_etags: Annotated[dict[ClientID, str], Field(max_length=MAX_CLIENTS)] | None = None


class AdminTokenCreate(AdminGrant):
    name: Annotated[str, Field(min_length=1, max_length=64)]


def unique_grants(grant: AdminGrant) -> list[str]:
    if len(grant.client_ids) != len(set(grant.client_ids)):
        raise APIError(400, "invalid_request")
    return sorted(grant.client_ids)


def expected_registrations(runtime: Runtime, grant: AdminGrant) -> dict[str, str] | None:
    if grant.client_etags is None:
        return None
    if grant.client_etags.keys() != set(grant.client_ids) or any(
        not CLIENT_ETAG.fullmatch(tag) for tag in grant.client_etags.values()
    ):
        raise APIError(400, "invalid_request")
    expected = {}
    for cid, tag in grant.client_etags.items():
        node = runtime.nodes.get(cid)
        if node is None or runtime.client_etag(cid, node.key) != tag:
            raise APIError(412, "client_changed")
        expected[cid] = node.registration_id
    return expected


def new_admin_token() -> tuple[str, bytes]:
    token = f"aw-admin-{secrets.token_hex(32)}"
    return token, hashlib.sha256(token.encode("ascii")).digest()


@superadmin_router.get("/admin-tokens")
async def admin_tokens(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    return response({"admin_tokens": await runtime.repo.list_admin_tokens()})


@superadmin_router.post("/admin-tokens")
async def create_admin_token(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        data = await read_json_body(
            request, ADMIN_GRANT_LIMIT, runtime.settings.body_timeout_seconds
        )
        model = AdminTokenCreate.model_validate(data)
    except (ValidationError, ProtocolError):
        raise APIError(400, "invalid_request") from None
    name = model.name.strip()
    if not name:
        raise APIError(400, "invalid_request")
    client_ids = unique_grants(model)
    token, digest = new_admin_token()
    identifier = await runtime.repo.create_admin_token(
        name, client_ids, digest, expected_registrations(runtime, model)
    )
    audit("admin_token_created", admin_id=identifier, ip=request.state.source_ip)
    return response({"id": identifier, "name": name, "client_ids": client_ids, "token": token}, 201)


@superadmin_router.put("/admin-tokens/{identifier}/clients")
async def set_admin_grants(request: Request, identifier: str) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        identifier = task_id(identifier)
        data = await read_json_body(
            request, ADMIN_GRANT_LIMIT, runtime.settings.body_timeout_seconds
        )
        grant = AdminGrant.model_validate(data)
    except (ValidationError, ProtocolError):
        raise APIError(400, "invalid_request") from None
    await runtime.repo.set_admin_grants(
        identifier, unique_grants(grant), expected_registrations(runtime, grant)
    )
    audit("admin_token_grants_updated", admin_id=identifier, ip=request.state.source_ip)
    return Response(status_code=204)


@superadmin_router.post("/admin-tokens/{identifier}/rotate")
async def rotate_admin_token(request: Request, identifier: str) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        identifier = task_id(identifier)
    except ProtocolError:
        raise APIError(404, "admin_token_not_found") from None
    token, digest = new_admin_token()
    await runtime.repo.rotate_admin_token(identifier, digest)
    audit("admin_token_rotated", admin_id=identifier, ip=request.state.source_ip)
    return response({"id": identifier, "token": token})


@superadmin_router.delete("/admin-tokens/{identifier}")
async def revoke_admin_token(request: Request, identifier: str) -> Response:
    runtime: Runtime = request.app.state.runtime
    try:
        identifier = task_id(identifier)
    except ProtocolError:
        raise APIError(404, "admin_token_not_found") from None
    await runtime.repo.revoke_admin_token(identifier)
    audit("admin_token_revoked", admin_id=identifier, ip=request.state.source_ip)
    return Response(status_code=204)
