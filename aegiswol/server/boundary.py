import asyncio
import re
import secrets
import sqlite3
import time
import traceback
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from fastapi import FastAPI, Request
from pydantic import ValidationError
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..audit import audit, logger, request_id
from ..config import ClockError
from ..protocol import AuthError, CapacityError, ProtocolError, parse_json
from ..storage import (
    AdminTokenNotFound,
    ClientChanged,
    ClientNotFound,
    ConflictError,
    InvalidAdminToken,
)

if TYPE_CHECKING:
    from .runtime import Runtime

CLIENT = "/api/v1/client"
ADMIN = "/api/v1/admin"
SUPERADMIN = "/api/v1/superadmin"
KNOWN_ROUTES = frozenset(
    {
        f"{CLIENT}/challenge",
        f"{CLIENT}/poll",
        f"{CLIENT}/report",
        f"{ADMIN}/wake",
        f"{ADMIN}/tasks",
        f"{ADMIN}/clients",
        f"{SUPERADMIN}/clients",
        f"{SUPERADMIN}/admin-tokens",
        "/readyz",
        "/healthz",
    }
)
JSON_TYPE = "application/json; charset=utf-8"
JSON_INPUT = re.compile(r'application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?', re.I)
ErrorCode = Literal[
    "invalid_body",
    "invalid_request",
    "unauthorized",
    "https_required",
    "client_not_found",
    "client_already_exists",
    "client_has_active_tasks",
    "client_etag_required",
    "client_changed",
    "task_not_found",
    "admin_token_not_found",
    "not_found",
    "method_not_allowed",
    "idempotency_conflict",
    "poll_superseded",
    "body_too_large",
    "unsupported_media_type",
    "request_timeout",
    "rate_limited",
    "internal_error",
    "unavailable",
    "shutting_down",
]
ERRORS: dict[ErrorCode, str] = {
    "invalid_body": "invalid request body",
    "invalid_request": "invalid request",
    "unauthorized": "authentication failed",
    "https_required": "management API requires HTTPS",
    "client_not_found": "client not found",
    "client_already_exists": "client is already registered",
    "client_has_active_tasks": "wait for this client's previous tasks to expire",
    "client_etag_required": "send the client's etag in If-Match",
    "client_changed": "client registration has changed",
    "task_not_found": "task not found",
    "admin_token_not_found": "Admin Token not found",
    "not_found": "not found",
    "method_not_allowed": "method not allowed",
    "idempotency_conflict": "idempotency key conflicts with an existing request",
    "poll_superseded": "poll replaced by a newer authenticated poll",
    "body_too_large": "request body exceeds the limit",
    "unsupported_media_type": "expected uncompressed UTF-8 JSON",
    "request_timeout": "request body timed out",
    "rate_limited": "request rate exceeded",
    "internal_error": "internal server error",
    "unavailable": "temporarily unavailable",
    "shutting_down": "server is shutting down",
}


class APIError(Exception):
    def __init__(self, status: int, code: ErrorCode, *, retry: int | None = None):
        self.status = status
        self.code = code
        self.retry = retry


def response(data: dict[str, Any], status: int = 200, **headers: str) -> JSONResponse:
    return JSONResponse(data, status_code=status, media_type=JSON_TYPE, headers=headers)


def failure(error: APIError) -> JSONResponse:
    headers = {"Retry-After": str(error.retry)} if error.retry is not None else {}
    return response(
        {"error": {"code": error.code, "message": ERRORS[error.code]}}, error.status, **headers
    )


def http_error_response(exc: HTTPException) -> Response:
    # 当前路由只会产生 404/405；若未来出现其它 HTTPException，这里的 code
    # 会与保留的 exc.status_code 不一致，届时应补映射（属于响应体变更）。
    result = failure(
        APIError(exc.status_code, "method_not_allowed" if exc.status_code == 405 else "not_found")
    )
    if exc.headers:
        result.headers.update(exc.headers)
    return result


def iso(value: float | None) -> str | None:
    return (
        None
        if value is None
        else datetime.fromtimestamp(value, UTC).isoformat().replace("+00:00", "Z")
    )


async def read_json_body(request: Request, limit: int, timeout: float) -> dict[str, Any]:
    media = request.headers.getlist("content-type")
    encodings = request.headers.getlist("content-encoding")
    if (
        len(media) != 1
        or not JSON_INPUT.fullmatch(media[0])
        or [value.lower() for value in encodings] not in ([], ["identity"])
    ):
        raise APIError(415, "unsupported_media_type")
    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,20}", lengths[0]):
            raise APIError(400, "invalid_body")
        if int(lengths[0]) > limit:
            raise APIError(413, "body_too_large")
    data = bytearray()
    try:
        async with asyncio.timeout(timeout):
            async for chunk in request.stream():
                if len(data) + len(chunk) > limit:
                    raise APIError(413, "body_too_large")
                data.extend(chunk)
    except TimeoutError:
        raise APIError(408, "request_timeout") from None
    return parse_json(bytes(data), limit)


def classify_route(path: str) -> str:
    if path in KNOWN_ROUTES:
        return path
    if path.startswith(f"{ADMIN}/tasks/"):
        return f"{ADMIN}/tasks/{{task_id}}"
    if path.startswith(f"{SUPERADMIN}/clients/"):
        return f"{SUPERADMIN}/clients/{{client_id}}"
    if path.startswith(f"{SUPERADMIN}/admin-tokens/"):
        return f"{SUPERADMIN}/admin-tokens/{{token_id}}"
    return "other"


class Boundary:
    def __init__(self, app: ASGIApp, owner: FastAPI):
        self.app = app
        self.owner = owner

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        route = classify_route(path)
        rid = secrets.token_hex(8)
        token = request_id.set(rid)
        status, start = 499, time.monotonic()
        started = False
        ip = "unknown"
        # 声明与赋值分离：赋值放进下面的 try，使 lifespan 未就绪时也必定走
        # finally（审计 + ContextVar 复位），而不是从 try 之前直接逃逸。
        runtime: Runtime

        async def guarded_send(message: Message) -> None:
            nonlocal status, started
            if message["type"] == "http.response.start":
                started = True
                status = message["status"]
                message["headers"] = [
                    *message.get("headers", []),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-request-id", rid.encode("ascii")),
                ]
            try:
                await send(message)
            except OSError:
                raise ClientDisconnect from None

        async def invoke() -> None:
            nonlocal ip
            req = Request(scope)
            ip, secure = runtime.network(req)
            req.state.source_ip = ip
            superadmin = path == SUPERADMIN or path.startswith(SUPERADMIN + "/")
            try:
                if superadmin or path == ADMIN or path.startswith(ADMIN + "/"):
                    await runtime.authenticate_management(req, ip, secure, superadmin=superadmin)
                    if req.scope["query_string"] and not (
                        path == f"{ADMIN}/tasks" and scope.get("method") == "GET"
                    ):
                        raise APIError(400, "invalid_request")
                    if runtime.stop.is_set():
                        raise APIError(503, "shutting_down", retry=1)
                await self.app(scope, receive, guarded_send)
            except InvalidAdminToken:
                runtime.reject_management(ip)

        try:
            runtime = self.owner.state.runtime
            try:
                await invoke()
                return
            except ClientDisconnect:
                return
            except APIError as exc:
                error = exc
                if error.status == 429:
                    runtime.metrics["rate_limited"] += 1
                    audit("rate_limited", ip=ip, route=route)
                elif error.code == "poll_superseded":
                    audit("poll_superseded", ip=ip)
            except AuthError as exc:
                runtime.metrics["device_auth_failed"] += 1
                audit("device_auth_failed", ip=ip, reason=str(exc))
                error = APIError(401, "unauthorized")
            except (ValidationError, ProtocolError):
                error = APIError(400, "invalid_body")
            except AdminTokenNotFound:
                error = APIError(404, "admin_token_not_found")
            except ClientChanged:
                error = APIError(412, "client_changed")
            except ClientNotFound:
                error = APIError(404, "client_not_found")
            except ConflictError:
                error = APIError(409, "idempotency_conflict")
            except CapacityError as exc:
                key = f"capacity_{exc.reason}"
                runtime.metrics[key] += 1
                if runtime.metrics[key] % 64 == 1:
                    audit(
                        "capacity_limit", route=route, reason=exc.reason, count=runtime.metrics[key]
                    )
                error = APIError(503, "unavailable", retry=1)
            except ClockError:
                runtime.metrics["clock_unavailable"] += 1
                error = APIError(503, "unavailable", retry=1)
            except sqlite3.OperationalError as exc:
                runtime.metrics["sqlite_unavailable"] += 1
                sqlite_code = getattr(exc, "sqlite_errorcode", 0)
                if sqlite_code & 0xFF not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    audit("sqlite_operational_error", sqlite_error_code=sqlite_code)
                error = APIError(503, "unavailable", retry=1)
            except Exception as exc:
                logger.error(
                    "internal_error request_id=%s type=%s stack=%s",
                    rid,
                    type(exc).__name__,
                    "".join(traceback.format_tb(exc.__traceback__)),
                )
                error = APIError(500, "internal_error")
            if not started:
                try:
                    await failure(error)(scope, receive, guarded_send)
                except ClientDisconnect:
                    # 错误响应发送时客户端已断开：静默结束，仍由 finally 记审计。
                    return
        except AttributeError:
            # lifespan 未就绪（app.state.runtime 尚未挂载）时，上面那行取值会抛
            # AttributeError 并逃逸到 ASGI 服务器：客户端只拿到裸 500，审计记 499。
            # 内层 try 已有 except Exception 兜底，因此这里只会捕获取值那一行。
            # 用既有 error.code 返回结构化 503，仍由 finally 记审计并复位 ContextVar。
            try:
                await failure(APIError(503, "unavailable", retry=1))(scope, receive, guarded_send)
            except ClientDisconnect:
                pass
        finally:
            audit(
                "http_request",
                route=route,
                status=status,
                ip=ip,
                elapsed_ms=round((time.monotonic() - start) * 1000),
            )
            request_id.reset(token)
