import asyncio
import time
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Request
from starlette.requests import ClientDisconnect
from starlette.responses import Response

from ..audit import audit
from ..protocol import (
    ENVELOPE_LIMIT,
    PLAINTEXT_LIMIT,
    AuthError,
    DeviceRequest,
    Envelope,
    Operation,
    ProtocolError,
    client_id,
    json_bytes,
    open_envelope,
    parse_json,
    seal_envelope,
)
from ..storage import Row
from .boundary import CLIENT, APIError, read_json_body, response
from .runtime import Node, Poll, Runtime

router = APIRouter(prefix=CLIENT)


async def disconnected(request: Request) -> None:
    while (await request.receive())["type"] != "http.disconnect":
        pass


def checkpoint(
    runtime: Runtime, cid: str, node: Node, poll: Poll, gone: asyncio.Task[None]
) -> None:
    if gone.done():
        raise ClientDisconnect
    if runtime.stop.is_set():
        raise APIError(503, "shutting_down", retry=1)
    if runtime.nodes.get(cid) is not node:
        raise AuthError("invalid_tag")
    if node.active is not poll:
        raise APIError(409, "poll_superseded")


async def collect(
    request: Request,
    runtime: Runtime,
    cid: str,
    node: Node,
    poll: Poll,
    immediate: bool,
    deadline: float,
    finish: Callable[[list[Row], float], Response],
) -> Response:
    gone = asyncio.create_task(disconnected(request))
    stop = asyncio.create_task(runtime.stop.wait())
    replaced = asyncio.create_task(poll.replaced.wait())
    tasks = (gone, stop, replaced)
    try:
        while True:
            async with node.lock:
                checkpoint(runtime, cid, node, poll, gone)
                node.event.clear()
                rows, retry_at, dispatched_at = await runtime.repo.dispatch(cid)
                checkpoint(runtime, cid, node, poll, gone)
                now = time.monotonic()
                if rows or immediate or now >= deadline:
                    return finish(rows, dispatched_at)
                delay = min(retry_at if retry_at is not None else deadline, deadline) - now
            wake = asyncio.create_task(node.event.wait())
            poll.waiting = True
            try:
                await asyncio.wait(
                    (*tasks, wake), timeout=max(0, delay), return_when=asyncio.FIRST_COMPLETED
                )
            finally:
                poll.waiting = False
                wake.cancel()
                await asyncio.gather(wake, return_exceptions=True)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def decode_device_request(
    request: Request, runtime: Runtime, operation: Operation
) -> tuple[str, Node, DeviceRequest, bytes, int]:
    if request.scope["query_string"]:
        raise APIError(400, "invalid_request")
    if runtime.stop.is_set():
        raise APIError(503, "shutting_down", retry=1)
    envelope = Envelope.model_validate(
        await read_json_body(request, ENVELOPE_LIMIT, runtime.settings.body_timeout_seconds)
    )
    cid = envelope.client_id
    node = runtime.nodes.get(cid)
    try:
        plaintext = open_envelope(
            node.key if node else runtime.dummy, envelope, operation, "request"
        )
    except (AuthError, ProtocolError):
        if node is None:
            raise AuthError("invalid_tag") from None
        raise
    if node is None:
        raise AuthError("invalid_tag")
    message = DeviceRequest.model_validate(parse_json(plaintext, PLAINTEXT_LIMIT))
    if message.kind != operation:
        raise APIError(400, "invalid_body")
    jti, exp = runtime.check_ticket(cid, message.challenge)
    return cid, node, message, jti, exp


def build_device_response(
    runtime: Runtime,
    operation: Operation,
    cid: str,
    node: Node,
    ip: str,
    req_nonce: str,
    receipts: list[str],
    start: float,
    rows: list[Row] | None = None,
    dispatched_at: float | None = None,
) -> Response:
    result: dict[str, Any] = {
        "v": 1,
        "kind": f"{operation}_response",
        "req_nonce": req_nonce,
        "ack_received": receipts,
        "next_challenge": runtime.issue(cid, ip=ip),
    }
    if rows is not None:
        wall = runtime.clock.now()
        # 可交付性以派发事务的时间基准判断，避免短暂 DB 延迟把已提交的任务误剔除；
        # execute_within_ms 仍按当前时间给出，并用 expires_at > wall 阻止真正过期的任务下发。
        baseline = wall if dispatched_at is None else dispatched_at
        deliveries = [
            {
                "task_id": row["task_id"],
                "action": "wake",
                "mac": row["mac"],
                "broadcast_ipv4": row["broadcast_ipv4"],
                "port": row["port"],
                "attempt": row["attempt_count"],
                "execute_within_ms": max(0, int((row["expires_at"] - wall) * 1000)),
            }
            for row in rows
            if row["expires_at"] > wall
            and row["expires_at"] - baseline > runtime.settings.dispatch_min_remaining_ms / 1000
        ]
        result["tasks"] = deliveries
        if not deliveries:
            runtime.metrics["poll_noop"] += 1
        audit(
            "poll_success" if deliveries else "poll_noop",
            client_id=cid,
            ip=ip,
            tasks=len(deliveries),
            elapsed_ms=round((time.monotonic() - start) * 1000),
            timed_out=not deliveries
            and time.monotonic() - start >= runtime.settings.poll_hold_seconds,
        )
    else:
        audit("report_success", client_id=cid, ip=ip)
    return response(seal_envelope(node.key, cid, operation, "response", json_bytes(result)))


async def process_device(request: Request, runtime: Runtime, operation: Operation) -> Response:
    ip = request.state.source_ip
    runtime.post_limit.check(ip)
    cid, node, message, jti, exp = await decode_device_request(request, runtime, operation)
    poll: Poll | None = None
    start = time.monotonic()
    try:
        async with node.lock:
            if runtime.stop.is_set():
                raise APIError(503, "shutting_down", retry=1)
            if runtime.nodes.get(cid) is not node:
                raise AuthError("invalid_tag")
            now = int(runtime.clock.now())
            runtime.tickets.ensure_unused(jti, exp, now)
            if operation == "poll":
                runtime.ensure_poll_capacity(node)
            runtime.node_limit.check(cid)
            runtime.tickets.consume(jti, exp, now)
            if operation == "poll":
                poll = runtime.start_poll(node)
            receipts, _ = await runtime.repo.report(cid, ip, message.ack_task_ids, message.failures)
            node.last_tick = time.monotonic()
            if poll is None:
                if runtime.stop.is_set():
                    raise APIError(503, "shutting_down", retry=1)
                return build_device_response(
                    runtime, operation, cid, node, ip, message.req_nonce, receipts, start
                )
        return await collect(
            request,
            runtime,
            cid,
            node,
            poll,
            bool(message.ack_task_ids),
            start + runtime.settings.poll_hold_seconds,
            lambda rows, dispatched_at: build_device_response(
                runtime,
                operation,
                cid,
                node,
                ip,
                message.req_nonce,
                receipts,
                start,
                rows,
                dispatched_at,
            ),
        )
    finally:
        if poll is not None:
            # 唯一释放点：release_poll 的 `node.active is poll` 守卫同时
            # 处理被新轮询替换的情况，此时不能把 node.active 清空。
            runtime.release_poll(node, poll)


@router.get("/challenge")
async def challenge(request: Request) -> Response:
    runtime: Runtime = request.app.state.runtime
    runtime.challenge_limit.check(request.state.source_ip)
    if runtime.stop.is_set():
        raise APIError(503, "shutting_down", retry=1)
    params = request.query_params.multi_items()
    if len(params) != 1 or params[0][0] != "client_id":
        raise APIError(400, "invalid_request")
    cid = client_id(params[0][1])
    return response(
        {
            "challenge": runtime.issue(cid, ip=request.state.source_ip),
            "expires_in": runtime.settings.challenge_ttl_seconds,
        }
    )


@router.post("/poll")
async def poll(request: Request) -> Response:
    return await process_device(request, request.app.state.runtime, "poll")


@router.post("/report")
async def report(request: Request) -> Response:
    return await process_device(request, request.app.state.runtime, "report")
