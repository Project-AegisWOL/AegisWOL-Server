import re
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Request
from pydantic import ValidationError
from starlette.responses import Response

from ..audit import audit
from ..protocol import ADMIN_LIMIT, ProtocolError, client_id, task_id
from ..storage import Row, Wake
from .boundary import ADMIN, APIError, iso, read_json_body, response
from .runtime import Runtime

IDEMPOTENCY = re.compile(r"[A-Za-z0-9._:-]{16,128}", re.ASCII)
TASK_STATUSES = frozenset({"PENDING", "DISPATCHED", "ACKED", "EXPIRED"})
TASK_LIST_PARAMS = frozenset({"client_id", "status", "limit", "cursor"})

router = APIRouter(prefix=ADMIN)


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
    data["client_online"] = runtime.online(row["client_id"], presence, wall=now)
    return data


@router.post("/wake")
async def wake(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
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
    if intent.client_id in runtime.disabled_clients:
        raise APIError(409, "client_disabled")
    node = runtime.nodes.get(intent.client_id)
    if node is None:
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
            admin_id=runtime.admin_id[:16],
        )

    row, replayed = await runtime.repo.create(intent, runtime.admin_id, keys[0], notify)
    headers = {"Idempotency-Replayed": "true"} if replayed else {}
    entry = (
        None
        if runtime.online(intent.client_id)
        else await runtime.repo.get_presence(intent.client_id)
    )
    return response(task_view(runtime, row, entry, runtime.clock.now()), 202, **headers)


@router.get("/tasks")
async def list_tasks(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    query = parse_task_list_query(request)
    try:
        items, next_cursor, presence, wall = await runtime.repo.list_tasks(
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
    row, entry, wall = await runtime.repo.get_with_presence(identifier)
    if row is None:
        raise APIError(404, "task_not_found")
    audit("admin_task_query", task_id=identifier, ip=request.state.source_ip)
    return response(task_view(runtime, row, entry, wall))


@router.get("/clients")
async def clients(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    presence, counts = await runtime.repo.clients()
    audit("admin_clients_list", ip=request.state.source_ip)
    wall = runtime.clock.now()
    entries = []
    for entry in sorted(runtime.cfg.clients, key=lambda item: item.id):
        node = runtime.nodes.get(entry.id)
        row = presence.get(entry.id)
        entries.append(
            {
                "client_id": entry.id,
                "description": entry.description,
                "enabled": entry.enabled,
                "online": runtime.online(entry.id, row, wall=wall),
                "poll_in_progress": node is not None and node.active is not None,
                "last_seen_at": iso(row["last_seen_at"]) if row else None,
                "last_ip": row["last_ip"] if row else None,
                "pending_task_count": counts.get(entry.id, 0),
            }
        )
    waiting = sum(
        node.active is not None and node.active.waiting for node in runtime.nodes.values()
    )
    return response(
        {
            "clients": entries,
            "metrics": {**runtime.metrics, "polls_waiting": waiting},
        }
    )
