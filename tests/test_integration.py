import asyncio
import base64
import hashlib
import json
import logging
import sqlite3
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import yaml
from fastapi import FastAPI
from starlette.types import Message, Scope

import aegiswol.config as config_module
import aegiswol.server as server_module
import tests.reference_client as client_module
from aegiswol.audit import request_id
from aegiswol.config import ClockError, ConfigError
from aegiswol.protocol import (
    ADMIN_LIMIT,
    ENVELOPE_LIMIT,
    PLAINTEXT_LIMIT,
    AuthError,
    Delivery,
    Envelope,
    Operation,
    PollResponse,
    ProtocolError,
    b64,
    json_bytes,
    open_envelope,
    parse_json,
    seal_envelope,
    unb64,
)
from aegiswol.server import Runtime, create_app
from tests.reference_client import NetworkError, ReferenceClient

ADMIN_TOKEN = "fedcba9876543210" * 4
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
CLIENT_PATH = "/api/v1/client"
ADMIN_PATH = "/api/v1/admin"
SUPERADMIN_PATH = "/api/v1/superadmin"
SUPERADMIN_TOKEN = "0123456789abcdef" * 4
SUPERADMIN_HEADERS = {"Authorization": f"Bearer {SUPERADMIN_TOKEN}"}
ADMIN_ID = "7b2af21b-7996-44ad-b916-637cf1929dc5"
ROUTER = "router-a"
OTHER = "router-b"
KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))
TARGET = {"client_id": ROUTER, "mac": "02:11:22:33:44:55", "broadcast_ipv4": "192.168.1.255"}


@dataclass
class Harness:
    app: FastAPI
    device: httpx.AsyncClient
    admin: httpx.AsyncClient
    superadmin: httpx.AsyncClient

    @property
    def runtime(self) -> Runtime:
        return self.app.state.runtime

    def transport(self, host: str = "198.51.100.21") -> httpx.ASGITransport:
        return httpx.ASGITransport(app=self.app, client=(host, 45203))

    async def ticket(self, cid: str = ROUTER) -> str:
        result = await self.device.get(f"{CLIENT_PATH}/challenge", params={"client_id": cid})
        assert result.status_code == 200
        return result.json()["challenge"]

    async def wake(
        self,
        *,
        key: str | None = None,
        **target: Any,
    ) -> dict[str, Any]:
        result = await self.admin.post(
            f"{ADMIN_PATH}/wake",
            headers={"Idempotency-Key": key or str(uuid4())},
            json={**TARGET, **target},
        )
        assert result.status_code == 202, result.text
        return result.json()

    async def task(self, identifier: str) -> dict[str, Any]:
        result = await self.admin.get(f"{ADMIN_PATH}/tasks/{identifier}")
        assert result.status_code == 200
        return result.json()

    async def grant_clients(self, *client_ids: str) -> None:
        result = await self.superadmin.put(
            f"{SUPERADMIN_PATH}/admin-tokens/{ADMIN_ID}/clients",
            json={"client_ids": list(client_ids)},
        )
        assert result.status_code == 204, result.text

    async def clients(self) -> dict[str, dict[str, Any]]:
        result = await self.admin.get(f"{ADMIN_PATH}/clients")
        assert result.status_code == 200
        rows = result.json()["clients"]
        assert [row["client_id"] for row in rows] == sorted(row["client_id"] for row in rows)
        return {row["client_id"]: row for row in rows}


@pytest.fixture
def launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    config_file = tmp_path / "config.yaml"
    data = tmp_path / "db"
    data.mkdir(mode=0o700)
    monkeypatch.setenv("AEGISWOL_SUPERADMIN_TOKEN", SUPERADMIN_TOKEN)
    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.delenv("AEGISWOL_SERVER_SECRET_FILE", raising=False)
    monkeypatch.setattr(server_module, "prepare_data_dir", lambda value: Path(value))

    @asynccontextmanager
    async def initialized(*, empty: bool = False, **settings: Any) -> AsyncIterator[Harness]:
        db_path = data / "aegiswol.sqlite3"
        if not db_path.exists() and not empty:
            with closing(sqlite3.connect(db_path)) as db:
                db.executescript(
                    files("aegiswol").joinpath("schema.sql").read_text(encoding="utf-8")
                )
                registrations = [
                    (ROUTER, str(uuid4()), "Test router", KEY),
                    (OTHER, str(uuid4()), "", OTHER_KEY),
                ]
                db.executemany(
                    "INSERT INTO clients (id,registration_id,description,psk) VALUES (?,?,?,?)",
                    registrations,
                )
                db.execute(
                    "INSERT INTO admin_tokens (id,name,digest) VALUES (?,?,?)",
                    (ADMIN_ID, "Test Admin", hashlib.sha256(ADMIN_TOKEN.encode("ascii")).digest()),
                )
                db.executemany(
                    "INSERT INTO admin_token_clients (admin_token_id,registration_id) VALUES (?,?)",
                    [(ADMIN_ID, registration[1]) for registration in registrations],
                )
                db.commit()
            db_path.chmod(0o600)
        config_file.write_text(
            yaml.safe_dump(
                {
                    "server": {
                        "data_dir": str(data),
                        "server_secret_file": str(data / "secret"),
                        "trusted_proxies": ["127.0.0.1"],
                        "poll_hold_seconds": 1.0,
                        "retry_interval_seconds": 0.2,
                        "expiry_scan_seconds": 0.05,
                        "body_timeout_seconds": 0.08,
                        **settings,
                    },
                }
            ),
            encoding="utf-8",
        )
        config_file.chmod(0o600)
        app = create_app(config_file)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                base_url="http://device.test",
                transport=httpx.ASGITransport(app=app, client=("198.51.100.21", 40001)),
            ) as device,
            httpx.AsyncClient(
                base_url="https://admin.test",
                transport=httpx.ASGITransport(app=app, client=("203.0.113.31", 40002)),
                headers=ADMIN_HEADERS,
            ) as admin,
            httpx.AsyncClient(
                base_url="https://admin.test",
                transport=httpx.ASGITransport(app=app, client=("203.0.113.32", 40003)),
                headers=SUPERADMIN_HEADERS,
            ) as superadmin,
        ):
            yield Harness(app, device, admin, superadmin)

    return initialized


class WallClock:
    """模拟时间流逝；rollback() 单独制造墙钟回拨。"""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.offset = 0.0
        self.rollback_offset = 0.0
        monkeypatch.setattr(
            config_module,
            "time",
            SimpleNamespace(
                time=lambda: time.time() + self.offset - self.rollback_offset,
                monotonic=lambda: time.monotonic() + self.offset,
            ),
        )

    def __call__(self, seconds: float) -> None:
        # 墙钟与单调时钟同步推进，等价于真实时间流逝，Clock 不应视为异常。
        self.offset += seconds

    def rollback(self, seconds: float) -> None:
        # 只回拨墙钟，模拟 NTP 回拨或时钟被篡改。
        self.rollback_offset += seconds


@pytest.fixture
def wall_clock(monkeypatch: pytest.MonkeyPatch) -> WallClock:
    return WallClock(monkeypatch)


def pack(
    ticket: str,
    operation: Operation = "poll",
    *,
    cid: str = ROUTER,
    key: bytes = KEY,
    **fields: Any,
) -> tuple[dict[str, Any], str]:
    nonce = b64(uuid4().bytes)
    inner = {
        "v": 1,
        "kind": operation,
        "challenge": ticket,
        "req_nonce": nonce,
        "ack_task_ids": [],
        **fields,
    }
    return seal_envelope(key, cid, operation, "request", json_bytes(inner)), nonce


def inner(
    result: httpx.Response,
    nonce: str,
    operation: Operation = "poll",
    key: bytes = KEY,
) -> dict[str, Any]:
    assert result.status_code == 200, result.text
    envelope = Envelope.model_validate(result.json())
    document = parse_json(open_envelope(key, envelope, operation, "response"), PLAINTEXT_LIMIT)
    assert document["kind"] == f"{operation}_response"
    assert document["req_nonce"] == nonce
    return document


async def operation(
    env: Harness,
    ticket: str,
    kind: Operation = "poll",
    *,
    cid: str = ROUTER,
    key: bytes = KEY,
    **fields: Any,
) -> dict[str, Any]:
    envelope, nonce = pack(ticket, kind, cid=cid, key=key, **fields)
    result = await env.device.post(f"{CLIENT_PATH}/{kind}", json=envelope)
    return inner(result, nonce, kind, key)


def error(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-type"] == "application/json; charset=utf-8"
    assert response.headers["x-request-id"]


async def until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(2):
        while not predicate():
            await asyncio.sleep(0.002)


async def quiet_sender(task: Delivery) -> None:
    pass


class FaultTransport(httpx.AsyncBaseTransport):
    def __init__(self, backend: httpx.ASGITransport):
        self.backend = backend
        self.modify: Callable[[httpx.Response], Awaitable[httpx.Response]] | None = None
        self.drop_request = False
        self.paths: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        if request.method == "POST" and self.drop_request:
            self.drop_request = False
            raise httpx.WriteError("simulated write loss", request=request)
        response = await self.backend.handle_async_request(request)
        if request.method == "POST" and self.modify is not None:
            modify, self.modify = self.modify, None
            return await modify(response)
        return response

    async def aclose(self) -> None:
        await self.backend.aclose()


async def lose_response(response: httpx.Response) -> httpx.Response:
    await response.aclose()
    raise httpx.ReadError("simulated response loss")


@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_reference_flow_with_1970_client_and_rolling_challenge(launch, monkeypatch, scheme):
    monkeypatch.setattr(
        client_module,
        "time",
        SimpleNamespace(time=lambda: 0.0, monotonic=time.monotonic),
    )
    sent = []

    async def send(task: Delivery) -> None:
        sent.append((task.mac, task.broadcast_ipv4, task.port))

    async with launch() as env:
        transport = FaultTransport(env.transport())
        async with httpx.AsyncClient(
            base_url=f"{scheme}://device.test", transport=transport
        ) as http:
            device = ReferenceClient(http, ROUTER, KEY, send)
            async with asyncio.TaskGroup() as group:
                pending = group.create_task(device.cycle())
                await until(lambda: env.runtime.nodes[ROUTER].active is not None)
                status = (await env.clients())[ROUTER]
                assert status["online"] and status["poll_in_progress"]
                assert status["last_seen_at"] and status["description"] == "Test router"
                assert status["last_ip"] == "198.51.100.21"
                task = await env.wake(mac="02-11-22-33-44-55", port=7)
            assert isinstance(pending.result(), PollResponse)
            assert sent == [("02:11:22:33:44:55", "192.168.1.255", 7)]
            dispatched = await env.task(task["task_id"])
            assert dispatched["status"] == "DISPATCHED"
            assert dispatched["attempt_count"] == 1
            assert dispatched["last_dispatched_at"] is not None
            second = await device.cycle()
            assert isinstance(second, PollResponse) and second.tasks == []
            assert second.ack_received == [task["task_id"]]
            assert not device.pending
            assert transport.paths == [
                f"{CLIENT_PATH}/challenge",
                f"{CLIENT_PATH}/poll",
                f"{CLIENT_PATH}/poll",
            ]
            acked = await env.task(task["task_id"])
            assert acked["status"] == "ACKED" and acked["acked_at"] is not None
            assert acked["attempt_count"] == 1


@pytest.mark.parametrize("window", ["before_query", "before_wait", "while_waiting"])
async def test_notify_ordering_at_each_poll_boundary(launch, monkeypatch, window):
    async with launch() as env:
        barrier, resume = asyncio.Event(), asyncio.Event()
        node = env.runtime.nodes[ROUTER]
        dispatch = env.runtime.repo.dispatch
        wait = node.event.wait
        first = True

        async def dispatch_with_barrier(*args: Any, **kwargs: Any):
            nonlocal first
            if not first or window == "while_waiting":
                return await dispatch(*args, **kwargs)
            first = False
            assert not node.event.is_set()
            if window == "before_query":
                barrier.set()
                await resume.wait()
                return await dispatch(*args, **kwargs)
            result = await dispatch(*args, **kwargs)
            assert not result[0]
            barrier.set()
            await resume.wait()
            return result

        async def wait_with_barrier() -> bool:
            barrier.set()
            return await wait()

        if window == "while_waiting":
            monkeypatch.setattr(node.event, "wait", wait_with_barrier)
        else:
            monkeypatch.setattr(env.runtime.repo, "dispatch", dispatch_with_barrier)

        envelope, nonce = pack(await env.ticket())
        poll = asyncio.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=envelope))
        try:
            await asyncio.wait_for(barrier.wait(), 2)
            assert not poll.done()
            task = await env.wake()
            if window != "while_waiting":
                assert node.event.is_set()
            resume.set()
            result = await asyncio.wait_for(poll, 0.5)
            assert [item["task_id"] for item in inner(result, nonce)["tasks"]] == [task["task_id"]]
        finally:
            resume.set()
            if not poll.done():
                poll.cancel()
                await asyncio.gather(poll, return_exceptions=True)


async def test_report_receipt_failures_and_task_ownership(launch):
    async with launch() as env:
        mine = (await env.wake())["task_id"]
        foreign = (
            await env.wake(client_id=OTHER, mac="aa1122334455", broadcast_ipv4="10.1.2.255")
        )["task_id"]
        start = await env.ticket()
        failure = await operation(
            env,
            start,
            "report",
            failures=[
                {"task_id": mine, "error_code": "udp_send_failed"},
                {"task_id": foreign, "error_code": "wrong_owner"},
            ],
        )
        assert failure["ack_received"] == [] and "tasks" not in failure
        first = await env.task(mine)
        assert first["status"] == "PENDING" and first["attempt_count"] == 0
        assert first["last_failure_code"] == "udp_send_failed"
        receipt = await operation(
            env,
            failure["next_challenge"],
            "report",
            ack_task_ids=[mine, foreign, str(uuid4())],
        )
        assert receipt["ack_received"] == [mine]
        terminal = await env.task(mine)
        assert terminal["status"] == "ACKED" and terminal["attempt_count"] == 0
        repeated = await operation(
            env,
            receipt["next_challenge"],
            "report",
            failures=[{"task_id": mine, "error_code": "ignored"}],
        )
        again = await operation(env, repeated["next_challenge"], "report", ack_task_ids=[mine])
        assert again["ack_received"] == [mine]
        assert await env.task(mine) == terminal
        assert (await env.task(foreign))["last_failure_code"] is None
        their_poll = await operation(env, await env.ticket(OTHER), cid=OTHER, key=OTHER_KEY)
        assert [item["task_id"] for item in their_poll["tasks"]] == [foreign]


async def test_batch_limit_and_stable_tie_breaking(launch, monkeypatch):
    async with launch() as env:
        stamp = env.runtime.clock.now()
        monkeypatch.setattr(env.runtime.clock, "now", lambda: stamp)
        tasks = [await env.wake(port=port) for port in range(6010, 6027)]
        expected = sorted(tasks, key=lambda item: (item["created_at"], item["task_id"]))
        first = await operation(env, await env.ticket())
        identifiers = [item["task_id"] for item in first["tasks"]]
        assert identifiers == [item["task_id"] for item in expected[:16]]
        assert [item["port"] for item in first["tasks"]] == [item["port"] for item in expected[:16]]
        second = await operation(env, first["next_challenge"], ack_task_ids=identifiers)
        assert second["ack_received"] == identifiers
        assert [item["task_id"] for item in second["tasks"]] == [expected[-1]["task_id"]]


async def test_unknown_client_wrong_key_and_credential_isolation(launch):
    async with launch() as env:
        target = await env.wake()
        issued = [
            await env.device.get(f"{CLIENT_PATH}/challenge", params={"client_id": cid})
            for cid in (ROUTER, "router-z")
        ]
        for result in issued:
            assert result.status_code == 200
            assert set(result.json()) == {"challenge", "expires_in"}
            assert result.headers["cache-control"] == "no-store"
        tickets = [result.json()["challenge"] for result in issued]
        assert len({len(value) for value in tickets}) == 1
        auth_failures = []
        for cid, token, key in (
            (ROUTER, tickets[0], OTHER_KEY),
            ("router-z", tickets[1], OTHER_KEY),
            (ROUTER, tickets[0], bytes.fromhex(ADMIN_TOKEN)),
        ):
            frame, _ = pack(token, cid=cid, key=key)
            result = await env.device.post(f"{CLIENT_PATH}/poll", json=frame)
            error(result, 401, "unauthorized")
            auth_failures.append(result.content)
        assert len(set(auth_failures)) == 1
        assert not env.runtime.tickets.entries
        assert (await env.clients())[ROUTER]["last_seen_at"] is None
        denied = await env.admin.get(
            f"{ADMIN_PATH}/clients", headers={"Authorization": f"Bearer {b64(KEY)}"}
        )
        error(denied, 401, "unauthorized")
        delivered = await operation(env, tickets[0])
        assert delivered["tasks"][0]["task_id"] == target["task_id"]


async def test_admin_https_only_and_forwarders_must_be_trusted(launch):
    async with launch() as env:
        forged = await env.device.get(
            f"{ADMIN_PATH}/clients",
            headers={**ADMIN_HEADERS, "X-Forwarded-Proto": "https", "X-Forwarded-For": "127.0.0.1"},
        )
        error(forged, 403, "https_required")
        error(await env.device.get(f"{ADMIN_PATH}/no-such-route"), 403, "https_required")
        async with httpx.AsyncClient(
            base_url="http://proxy.test",
            transport=env.transport("127.0.0.1"),
            headers=ADMIN_HEADERS,
        ) as proxy:
            error(await proxy.get(f"{ADMIN_PATH}/clients"), 403, "https_required")
            duplicated = await proxy.get(
                f"{ADMIN_PATH}/clients",
                headers=[("X-Forwarded-Proto", "https"), ("X-Forwarded-Proto", "http")],
            )
            error(duplicated, 403, "https_required")
            real = await proxy.get(f"{ADMIN_PATH}/clients", headers={"X-Forwarded-Proto": "https"})
            assert real.status_code == 200
        from_query = await env.admin.get(f"{ADMIN_PATH}/clients", params={"token": ADMIN_TOKEN})
        error(from_query, 400, "invalid_request")
        for path in ("/healthz", "/readyz"):
            result = await env.device.get(path)
            assert result.status_code == 200 and result.json() == {"status": "ok"}
        for path in ("/docs", "/redoc", "/openapi.json"):
            error(await env.device.get(path), 404, "not_found")


async def test_admin_allow_insecure_plain_http_debug(launch, caplog):
    with caplog.at_level(logging.INFO, logger="aegiswol"):
        async with launch(allow_insecure_plain_http_debug=True) as env:
            assert "insecure_plain_http_debug_enabled" in caplog.text
            assert "allow_insecure_plain_http_debug is enabled" in caplog.text
            unauth = await env.device.get(f"{ADMIN_PATH}/clients")
            error(unauth, 401, "unauthorized")
            clients = await env.device.get(f"{ADMIN_PATH}/clients", headers=ADMIN_HEADERS)
            assert clients.status_code == 200
            created = await env.device.post(
                f"{ADMIN_PATH}/wake",
                headers={**ADMIN_HEADERS, "Idempotency-Key": str(uuid4())},
                json=TARGET,
            )
            assert created.status_code == 202
            queried = await env.device.get(
                f"{ADMIN_PATH}/tasks/{created.json()['task_id']}", headers=ADMIN_HEADERS
            )
            assert queried.status_code == 200
            from_query = await env.device.get(
                f"{ADMIN_PATH}/clients", headers=ADMIN_HEADERS, params={"token": ADMIN_TOKEN}
            )
            error(from_query, 400, "invalid_request")


@pytest.mark.parametrize(
    "changes",
    [
        {"mac": "00:00:00:00:00:00"},
        {"mac": "01:11:22:33:44:55"},
        {"mac": "02:11-22:33:44:55"},
        {"mac": "02:11:22:33:44:5g"},
        {"broadcast_ipv4": "239.1.2.255"},
        {"broadcast_ipv4": "127.0.0.255"},
        {"broadcast_ipv4": "0.0.0.0"},
        {"broadcast_ipv4": "192.168.1.7"},
        {"broadcast_ipv4": "::1"},
        {"broadcast_ipv4": "192.168.01.255"},
        {"port": 0},
        {"port": 65536},
        {"port": True},
        {"port": "9"},
        {"ttl_seconds": 4},
        {"ttl_seconds": 301},
        {"ttl_seconds": False},
        {"ttl_seconds": 5.0},
        {"Target": "not registered"},
    ],
)
async def test_invalid_wake_values_do_not_create_tasks(launch, changes):
    async with launch() as env:
        result = await env.admin.post(
            f"{ADMIN_PATH}/wake",
            json={**TARGET, **changes},
            headers={"Idempotency-Key": str(uuid4())},
        )
        error(result, 400, "invalid_request")
        assert (await env.clients())[ROUTER]["pending_task_count"] == 0


@pytest.mark.parametrize("value", [None, "short", "." * 129, "invalid key 12345"])
async def test_invalid_idempotency_key(launch, value):
    async with launch() as env:
        headers = {} if value is None else {"Idempotency-Key": value}
        result = await env.admin.post(f"{ADMIN_PATH}/wake", headers=headers, json=TARGET)
        error(result, 400, "invalid_request")


async def test_canonical_wake_targets_and_concurrent_idempotency(launch):
    async with launch() as env:
        key = str(uuid4())
        responses = await asyncio.gather(
            *(
                env.admin.post(
                    f"{ADMIN_PATH}/wake",
                    headers={"Idempotency-Key": key},
                    json={**TARGET, "mac": spelling, **defaults},
                )
                for spelling, defaults in [
                    ("02-11-22-33-44-55", {}),
                    ("021122334455", {"port": 9, "ttl_seconds": 60}),
                    ("02:11:22:33:44:55", {"port": 9}),
                    ("021122334455", {}),
                ]
            )
        )
        assert all(item.status_code == 202 for item in responses)
        assert len({item.json()["task_id"] for item in responses}) == 1
        assert sum(item.headers.get("idempotency-replayed") == "true" for item in responses) == 3
        identifier = responses[0].json()["task_id"]
        assert all(item.json() == responses[0].json() for item in responses)
        assert responses[0].json()["mac"] == TARGET["mac"]
        conflict = await env.admin.post(
            f"{ADMIN_PATH}/wake",
            headers={"Idempotency-Key": key},
            json={**TARGET, "broadcast_ipv4": "255.255.255.255"},
        )
        error(conflict, 409, "idempotency_conflict")
        await env.wake(mac="AA:BB:CC:DD:EE:FF", broadcast_ipv4="255.255.255.255", port=65535)
        await env.wake(client_id=OTHER, mac="020304050607", broadcast_ipv4="172.20.7.255")
        missing_resp = await env.admin.post(
            f"{ADMIN_PATH}/wake",
            json={**TARGET, "client_id": "no-such-client"},
            headers={"Idempotency-Key": str(uuid4())},
        )
        error(missing_resp, 404, "client_not_found")
        await operation(env, await env.ticket(), "report", ack_task_ids=[identifier])
        replay = await env.wake(key=key)
        assert replay["task_id"] == identifier and replay["status"] == "ACKED"
        assert set(replay) == set(await env.task(identifier))
        counts = await env.clients()
        assert counts[ROUTER]["pending_task_count"] == counts[OTHER]["pending_task_count"] == 1


async def test_simultaneous_replay_consumed_at_most_once_and_independent_tickets(launch):
    async with launch() as env:
        target = await env.wake()
        first, spare = await env.ticket(), await env.ticket()
        envelope, nonce = pack(first)
        responses = await asyncio.gather(
            *(env.device.post(f"{CLIENT_PATH}/poll", json=envelope) for _ in range(20))
        )
        success = [item for item in responses if item.status_code == 200]
        assert len(success) == 1
        assert inner(success[0], nonce)["tasks"][0]["attempt"] == 1
        for rejected in (item for item in responses if item.status_code != 200):
            error(rejected, 401, "unauthorized")
        receipts = await operation(env, spare, "report", ack_task_ids=[target["task_id"]])
        assert receipts["ack_received"] == [target["task_id"]]
        assert (await env.task(target["task_id"]))["attempt_count"] == 1
        assert len(env.runtime.tickets.entries) == 2


async def test_only_fresh_authenticated_poll_can_supersede_waiter(launch):
    async with launch() as env:
        old_frame, _ = pack(await env.ticket())
        newer = await env.ticket()
        old = asyncio.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=old_frame))
        try:
            await until(lambda: env.runtime.nodes[ROUTER].active is not None)
            forged, _ = pack(newer, key=OTHER_KEY)
            error(await env.device.post(f"{CLIENT_PATH}/poll", json=forged), 401, "unauthorized")
            error(await env.device.post(f"{CLIENT_PATH}/poll", json=old_frame), 401, "unauthorized")
            assert not old.done()
            frame, nonce = pack(newer)
            new = asyncio.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=frame))
            try:
                error(await asyncio.wait_for(old, 0.5), 409, "poll_superseded")
                target = await env.wake()
                result = inner(await asyncio.wait_for(new, 0.5), nonce)
                assert [task["task_id"] for task in result["tasks"]] == [target["task_id"]]
                assert result["tasks"][0]["attempt"] == 1
            finally:
                if not new.done():
                    new.cancel()
                    await asyncio.gather(new, return_exceptions=True)
        finally:
            if not old.done():
                old.cancel()
                await asyncio.gather(old, return_exceptions=True)
        assert env.runtime.poll_count == 0


async def test_ack_wins_before_cooldown_without_state_rollback(launch):
    async with launch(retry_interval_seconds=0.15, poll_hold_seconds=0.45) as env:
        target = await env.wake()
        identifier = target["task_id"]
        delivered = await operation(env, await env.ticket())
        next_ticket = delivered["next_challenge"]
        report_ticket = await env.ticket()
        async with asyncio.TaskGroup() as group:
            rescan = group.create_task(operation(env, next_ticket))
            await until(lambda: env.runtime.nodes[ROUTER].active is not None)
            receipt = await operation(env, report_ticket, "report", ack_task_ids=[identifier])
            assert receipt["ack_received"] == [identifier]
        assert rescan.result()["tasks"] == []
        after = await env.task(identifier)
        assert after["status"] == "ACKED" and after["attempt_count"] == 1


async def test_downlink_loss_retries_after_cooldown_and_ack_response_loss_is_idempotent(launch):
    async with launch(retry_interval_seconds=0.35) as env:
        identifier = (await env.wake())["task_id"]
        transport = FaultTransport(env.transport())
        async with httpx.AsyncClient(base_url="http://device.test", transport=transport) as http:
            device = ReferenceClient(http, ROUTER, KEY, quiet_sender)
            transport.modify = lose_response
            with pytest.raises(httpx.ReadError):
                await device.cycle()
            assert device.challenge is None and not device.history and not device.pending
            initial = await env.task(identifier)
            assert initial["status"] == "DISPATCHED" and initial["attempt_count"] == 1
            result = await device.cycle()
            assert isinstance(result, PollResponse)
            assert [(task.task_id, task.attempt) for task in result.tasks] == [(identifier, 2)]
            repeated = await env.task(identifier)
            duration = (
                datetime.fromisoformat(repeated["last_dispatched_at"])
                - datetime.fromisoformat(initial["last_dispatched_at"])
            ).total_seconds()
            assert duration >= 0.34
            transport.modify = lose_response
            with pytest.raises(httpx.ReadError):
                await device.cycle("report")
            assert device.challenge is None and list(device.pending) == [identifier]
            acked = await env.task(identifier)
            assert acked["status"] == "ACKED"
            receipt = await device.cycle("report")
            assert receipt.ack_received == [identifier] and not device.pending
            assert await env.task(identifier) == acked


async def test_uplink_ack_loss_and_history_keep_udp_send_at_most_once(launch, monkeypatch):
    async with launch() as env:
        identifier = (await env.wake())["task_id"]
        sends = []

        async def send(task: Delivery) -> None:
            sends.append(task.task_id)

        transport = FaultTransport(env.transport())
        async with httpx.AsyncClient(base_url="http://device.test", transport=transport) as http:
            device = ReferenceClient(http, ROUTER, KEY, send)
            await device.cycle()
            transport.drop_request = True
            with pytest.raises(httpx.WriteError):
                await device.cycle("report")
            assert list(device.pending) == [identifier] and device.challenge is None
            assert (await env.task(identifier))["status"] == "DISPATCHED"
            original_request = device.json_request

            async def observe_forced_redelivery(method: str, path: str, **kwargs: Any):
                if method == "POST" and path == "/poll":
                    request = Envelope.model_validate(kwargs["json"])
                    payload = parse_json(
                        open_envelope(KEY, request, "poll", "request"), PLAINTEXT_LIMIT
                    )
                    assert payload["ack_task_ids"] == [identifier]
                    payload["ack_task_ids"] = []
                    kwargs["json"] = seal_envelope(
                        KEY, ROUTER, "poll", "request", json_bytes(payload)
                    )
                return await original_request(method, path, **kwargs)

            with monkeypatch.context() as adapter:
                adapter.setattr(device, "json_request", observe_forced_redelivery)
                duplicated = await device.cycle("poll")
            assert isinstance(duplicated, PollResponse)
            assert [(task.task_id, task.attempt) for task in duplicated.tasks] == [(identifier, 2)]
            assert sends == [identifier] and list(device.pending) == [identifier]
            receipt = await device.cycle("report")
            assert receipt.ack_received == [identifier] and not device.pending


async def test_reference_client_restarts_without_retrying_expired_tasks(launch, wall_clock):
    async with launch() as env:
        surviving = await env.wake()
        dying = await env.wake(ttl_seconds=5)
        first = ReferenceClient(env.device, ROUTER, KEY, quiet_sender)
        original = await first.cycle()
        assert isinstance(original, PollResponse)
        assert {item.task_id for item in original.tasks} == {surviving["task_id"], dying["task_id"]}
        wall_clock(7)
        second = ReferenceClient(env.device, ROUTER, KEY, quiet_sender)
        assert not second.history and second.challenge is None and not second.pending
        retried = await second.cycle()
        assert isinstance(retried, PollResponse)
        assert [(item.task_id, item.attempt) for item in retried.tasks] == [
            (surviving["task_id"], 2)
        ]
        assert (await env.task(dying["task_id"]))["status"] == "EXPIRED"


async def test_server_restart_recovers_active_tasks_without_resurrecting_terminal_tasks(
    launch, wall_clock
):
    async with launch(retry_interval_seconds=2.0, poll_hold_seconds=3.0) as env:
        confirmed = await env.wake()
        await operation(env, await env.ticket(), "report", ack_task_ids=[confirmed["task_id"]])
        recover = await env.wake()
        dispatched = await operation(env, await env.ticket())
        assert [item["task_id"] for item in dispatched["tasks"]] == [recover["task_id"]]
        untouched = await env.wake()
        old_terminal = await env.wake(ttl_seconds=5, client_id=OTHER)
        wall_clock(6)
        expired = await env.task(old_terminal["task_id"])
        assert expired["status"] == "EXPIRED"
        expire_at_boot = await env.wake(ttl_seconds=5, client_id=OTHER)
        original_key = env.runtime.secret
        original_boot = env.runtime.boot
        old_envelope, _ = pack(await env.ticket(), "report")

    wall_clock(6)
    async with launch(retry_interval_seconds=2.0, poll_hold_seconds=3.0) as env:
        assert env.runtime.secret == original_key and env.runtime.boot != original_boot
        async with env.runtime.repo.lock:
            boot_expired = await env.runtime.repo.one(
                "SELECT status FROM tasks WHERE task_id=?", (expire_at_boot["task_id"],)
            )
        assert boot_expired is not None and boot_expired["status"] == "EXPIRED"
        error(
            await env.device.post(f"{CLIENT_PATH}/report", json=old_envelope), 401, "unauthorized"
        )
        status = await env.task(recover["task_id"])
        assert status["status"] == "DISPATCHED" and status["attempt_count"] == 1
        assert (await env.task(untouched["task_id"]))["status"] == "PENDING"
        restarted = await operation(env, await env.ticket())
        assert {item["task_id"]: item["attempt"] for item in restarted["tasks"]} == {
            recover["task_id"]: 2,
            untouched["task_id"]: 1,
        }
        assert (await env.task(confirmed["task_id"]))["status"] == "ACKED"
        assert await env.task(old_terminal["task_id"]) == expired


async def test_offline_expiry_scanner_and_idempotent_late_ack(launch, wall_clock):
    async with launch() as env:
        identifier = (await env.wake(client_id=OTHER, ttl_seconds=5))["task_id"]
        assert (await env.clients())[OTHER]["last_seen_at"] is None
        wall_clock(6)
        async with asyncio.timeout(0.75):
            while True:
                async with env.runtime.repo.lock:
                    row = await env.runtime.repo.one(
                        "SELECT status FROM tasks WHERE task_id=?", (identifier,)
                    )
                if row is not None and row["status"] == "EXPIRED":
                    break
                await asyncio.sleep(0.01)
        receipt = await operation(
            env,
            await env.ticket(OTHER),
            "report",
            cid=OTHER,
            key=OTHER_KEY,
            ack_task_ids=[identifier],
        )
        assert receipt["ack_received"] == [identifier]
        terminal = await env.task(identifier)
        assert terminal["status"] == "EXPIRED" and terminal["acked_at"] is None
        assert terminal["late_ack_at"] is not None and terminal["attempt_count"] == 0
        repeat = await operation(
            env,
            receipt["next_challenge"],
            "report",
            cid=OTHER,
            key=OTHER_KEY,
            ack_task_ids=[identifier],
        )
        assert repeat["ack_received"] == [identifier]
        assert await env.task(identifier) == terminal


@pytest.mark.parametrize("advance", [4.0, 4.75, 5.0])
async def test_poll_excludes_tasks_with_insufficient_ttl(launch, wall_clock, advance):
    async with launch(poll_hold_seconds=0.35, retry_interval_seconds=0.1) as env:
        old = await env.wake(ttl_seconds=5)
        wall_clock(advance)
        live = await env.wake()
        result = await operation(env, await env.ticket())
        assert [item["task_id"] for item in result["tasks"]] == [live["task_id"]]
        task = await env.task(old["task_id"])
        assert task["attempt_count"] == 0
        # 剩余不足 1s 时不再派发，但只在真实到期后才进入 EXPIRED，
        # 这样 TTL 内到达的 ACK 仍会被记为 ACKED 而不是 late_ack。
        assert task["status"] == ("EXPIRED" if advance >= 5 else "PENDING")


async def test_ack_inside_ttl_after_short_remaining_poll(launch, wall_clock):
    async with launch(poll_hold_seconds=0.3, retry_interval_seconds=0.1) as env:
        identifier = (await env.wake(ttl_seconds=5))["task_id"]
        wall_clock(3.5)
        sent = await operation(env, await env.ticket())
        assert [item["task_id"] for item in sent["tasks"]] == [identifier]
        wall_clock(0.75)
        idle = await operation(env, sent["next_challenge"])
        assert idle["tasks"] == []
        receipt = await operation(env, idle["next_challenge"], "report", ack_task_ids=[identifier])
        assert receipt["ack_received"] == [identifier]
        task = await env.task(identifier)
        assert task["status"] == "ACKED"
        assert task["acked_at"] is not None and task["late_ack_at"] is None


async def test_dispatched_task_survives_late_response_build(launch, wall_clock, monkeypatch):
    async with launch(poll_hold_seconds=0.3, retry_interval_seconds=0.1) as env:
        identifier = (await env.wake(ttl_seconds=5))["task_id"]
        wall_clock(3.5)
        original_all = env.runtime.repo.all
        once = True

        async def delayed(sql, args=()):
            nonlocal once
            rows = await original_all(sql, args)
            if once and sql.startswith("UPDATE tasks SET status='DISPATCHED'"):
                once = False
                wall_clock(0.75)
            return rows

        monkeypatch.setattr(env.runtime.repo, "all", delayed)
        result = await operation(env, await env.ticket())
        # 派发时还剩 1.5s，响应构造时只剩 0.75s；任务必须仍然下发。
        assert [item["task_id"] for item in result["tasks"]] == [identifier]
        assert result["tasks"][0]["execute_within_ms"] == pytest.approx(750, abs=50)


async def test_expiry_wins_when_cooldown_finishes_during_poll(launch, wall_clock, monkeypatch):
    async with launch() as env:
        old = await env.wake(ttl_seconds=5)
        sent = await operation(env, await env.ticket())
        assert sent["tasks"][0]["attempt"] == 1
        node = env.runtime.nodes[ROUTER]
        sleep_entered = asyncio.Event()
        original_wait = node.event.wait

        async def observe() -> bool:
            sleep_entered.set()
            return await original_wait()

        monkeypatch.setattr(node.event, "wait", observe)
        async with asyncio.TaskGroup() as group:
            poll = group.create_task(operation(env, sent["next_challenge"]))
            await asyncio.wait_for(sleep_entered.wait(), 1)
            wall_clock(6)
        assert poll.result()["tasks"] == []
        expired = await env.task(old["task_id"])
        assert expired["status"] == "EXPIRED" and expired["attempt_count"] == 1


async def test_delayed_response_deducts_entire_round_trip_window(launch, monkeypatch):
    offset = 0.0
    monkeypatch.setattr(
        client_module,
        "time",
        SimpleNamespace(monotonic=lambda: time.monotonic() + offset),
    )
    async with launch() as env:
        identifier = (await env.wake(ttl_seconds=6))["task_id"]
        transport = FaultTransport(env.transport())

        async def delay(response: httpx.Response) -> httpx.Response:
            nonlocal offset
            offset = 6.0
            return response

        async def unexpected(task: Delivery) -> None:
            pytest.fail("a delayed task must never be passed to the UDP sender")

        transport.modify = delay
        async with httpx.AsyncClient(base_url="http://device.test", transport=transport) as http:
            device = ReferenceClient(http, ROUTER, KEY, unexpected)
            report = await device.cycle()
            assert isinstance(report, PollResponse) and report.tasks[0].task_id == identifier
            assert not device.pending and not device.history
            assert device.challenge == report.next_challenge
            assert (await env.task(identifier))["status"] == "DISPATCHED"


async def test_window_is_rechecked_immediately_before_each_udp_send(launch, monkeypatch):
    offset = 0.0
    monkeypatch.setattr(
        client_module,
        "time",
        SimpleNamespace(monotonic=lambda: time.monotonic() + offset),
    )
    actual = []

    async def send(task: Delivery) -> None:
        nonlocal offset
        actual.append(task.task_id)
        offset = 6.0

    async with launch() as env:
        await env.wake(ttl_seconds=5)
        await env.wake(ttl_seconds=5)
        device = ReferenceClient(env.device, ROUTER, KEY, send)
        validated = await device.cycle()
        assert isinstance(validated, PollResponse) and len(validated.tasks) == 2
        assert actual == list(device.pending) == [validated.tasks[0].task_id]


async def test_reference_client_rejects_authentic_response_with_wrong_round_nonce(launch):
    async with launch() as env:
        transport = FaultTransport(env.transport())

        async def apply_previous_nonce(response: httpx.Response) -> httpx.Response:
            encoded = Envelope.model_validate_json(await response.aread())
            await response.aclose()
            decoded = parse_json(open_envelope(KEY, encoded, "poll", "response"), PLAINTEXT_LIMIT)
            decoded["req_nonce"] = b64(uuid4().bytes)
            replacement = seal_envelope(KEY, ROUTER, "poll", "response", json_bytes(decoded))
            return httpx.Response(200, json=replacement)

        async def unexpected(task: Delivery) -> None:
            pytest.fail("a response from another round must not trigger UDP")

        transport.modify = apply_previous_nonce
        await env.wake()
        prior = (await env.wake())["task_id"]
        async with httpx.AsyncClient(base_url="http://device.test", transport=transport) as http:
            device = ReferenceClient(http, ROUTER, KEY, unexpected)
            device.pending[prior] = None
            device.history.append(prior)
            device.backoff = 8
            with pytest.raises(AuthError, match="response_nonce"):
                await device.cycle()
            assert device.challenge is None
            assert list(device.pending) == list(device.history) == [prior]
            assert device.backoff == 8
            valid = await device.cycle("report")
            assert valid.ack_received == [prior] and not device.pending
            assert device.backoff == 1


@pytest.mark.parametrize(
    ("status", "content_type", "content", "failure_type"),
    [
        (200, "text/html", b"<html>proxy error</html>", ProtocolError),
        (200, "application/json", b'{"v":1', ProtocolError),
        (302, "application/json", b"{}", NetworkError),
        (503, "text/html", b"<html>maintenance</html>", NetworkError),
    ],
)
async def test_reference_client_recovers_from_proxy_response(
    launch, status, content_type, content, failure_type
):
    async with launch() as env:
        prior = (await env.wake())["task_id"]
        transport = FaultTransport(env.transport())

        async def gateway(response: httpx.Response) -> httpx.Response:
            await response.aclose()
            return httpx.Response(
                status,
                headers={"Content-Type": content_type, "Location": "/must-not-follow"},
                content=content,
            )

        async with httpx.AsyncClient(base_url="http://device.test", transport=transport) as http:
            device = ReferenceClient(http, ROUTER, KEY, quiet_sender)
            device.pending[prior] = None
            device.history.append(prior)
            transport.modify = gateway
            with pytest.raises(failure_type):
                await device.cycle()
            assert device.challenge is None
            assert list(device.pending) == list(device.history) == [prior]
            assert "/must-not-follow" not in transport.paths
            assert (await device.cycle("report")).ack_received == [prior]
            assert not device.pending


async def test_sqlite_contention_is_bounded_and_retry_preserves_intent(launch):
    async with launch() as env:
        key = str(uuid4())
        path = Path(env.runtime.settings.data_dir) / "aegiswol.sqlite3"
        async with asyncio.timeout(3):
            with sqlite3.connect(path, isolation_level=None, timeout=0) as lock:
                lock.execute("BEGIN IMMEDIATE")
                failed = await env.admin.post(
                    f"{ADMIN_PATH}/wake", json=TARGET, headers={"Idempotency-Key": key}
                )
                error(failed, 503, "unavailable")
                assert failed.headers["retry-after"] == "1"
                lock.rollback()
        assert (await env.clients())[ROUTER]["pending_task_count"] == 0
        task = await env.wake(key=key)
        assert await env.wake(key=key) == task
        assert (await env.clients())[ROUTER]["pending_task_count"] == 1


async def test_slow_and_oversized_streams_and_malformed_message_rejected(launch):
    async with launch() as env:
        json_type = {"Content-Type": "application/json"}
        admin_headers = {**json_type, "Idempotency-Key": str(uuid4())}

        async def oversize(limit: int):
            yield b" " * limit
            yield b" "

        async def slow_body():
            yield b"{"
            await asyncio.Event().wait()

        error(
            await env.device.post(f"{CLIENT_PATH}/poll", headers=json_type, content=slow_body()),
            408,
            "request_timeout",
        )
        error(
            await env.device.post(
                f"{CLIENT_PATH}/poll",
                headers=json_type,
                content=oversize(ENVELOPE_LIMIT),
            ),
            413,
            "body_too_large",
        )
        error(
            await env.admin.post(
                f"{ADMIN_PATH}/wake",
                headers=admin_headers,
                content=oversize(ADMIN_LIMIT),
            ),
            413,
            "body_too_large",
        )
        error(
            await env.device.post(
                f"{CLIENT_PATH}/poll",
                headers={**json_type, "Content-Length": str(ENVELOPE_LIMIT + 1)},
                content=b"{}",
            ),
            413,
            "body_too_large",
        )
        error(
            await env.device.post(
                f"{CLIENT_PATH}/poll",
                headers={**json_type, "Content-Encoding": "gzip"},
                content=b"{}",
            ),
            415,
            "unsupported_media_type",
        )
        error(
            await env.device.post(f"{CLIENT_PATH}/poll", headers=json_type, content=b'{"v":1'),
            400,
            "invalid_body",
        )
        error(
            await env.device.post(
                f"{CLIENT_PATH}/poll", headers=json_type, content=b'{"v":1,"v":1}'
            ),
            400,
            "invalid_body",
        )
        error(
            await env.device.get(f"{CLIENT_PATH}/challenge?client_id=router-a&client_id=router-a"),
            400,
            "invalid_request",
        )
        ticket = await env.ticket()
        for values in (
            {"ack_task_ids": [str(uuid4()) for _ in range(65)]},
            {"failures": [{"task_id": str(uuid4()), "error_code": "x"} for _ in range(65)]},
            {"challenge": "q" * 4097},
            {"ack_task_ids": [str(uuid4()).upper()]},
            {"unimplemented_flag": True},
        ):
            frame, _ = pack(ticket, "report", **values)
            error(await env.device.post(f"{CLIENT_PATH}/report", json=frame), 400, "invalid_body")
        frame, _ = pack(ticket, "report")
        error(
            await env.device.post(f"{CLIENT_PATH}/report?unexpected=1", json=frame),
            400,
            "invalid_request",
        )
        assert (await operation(env, ticket, "report"))["ack_received"] == []


async def test_disconnect_releases_capacity_without_consuming_another_nodes_ticket(
    launch, monkeypatch
):
    async with launch(max_polls=1) as env:
        waiting, disconnected = asyncio.Event(), asyncio.Event()
        replies: list[Message] = []
        node = env.runtime.nodes[ROUTER]
        original_wait = node.event.wait

        async def observe_wait() -> bool:
            waiting.set()
            return await original_wait()

        monkeypatch.setattr(node.event, "wait", observe_wait)
        envelope, _ = pack(await env.ticket())
        served = False

        async def receive() -> Message:
            nonlocal served
            if not served:
                served = True
                return {"type": "http.request", "body": json_bytes(envelope), "more_body": False}
            await disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(message: Message) -> None:
            replies.append(message)

        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "scheme": "http",
            "method": "POST",
            "path": f"{CLIENT_PATH}/poll",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
            "server": ("device.test", 80),
            "client": ("198.51.100.25", 40000),
            "root_path": "",
        }
        request = asyncio.create_task(env.app(scope, receive, send))
        try:
            await asyncio.wait_for(waiting.wait(), 1)
            other = await env.ticket(OTHER)
            frame, nonce = pack(other, cid=OTHER, key=OTHER_KEY)
            denied = await env.device.post(f"{CLIENT_PATH}/poll", json=frame)
            error(denied, 503, "unavailable")
            assert denied.headers["retry-after"] == "1"
            assert len(env.runtime.tickets.entries) == 1
            disconnected.set()
            await asyncio.wait_for(request, 1)
            assert not replies and env.runtime.poll_count == 0
            target = await env.wake(client_id=OTHER)
            available = await env.device.post(f"{CLIENT_PATH}/poll", json=frame)
            assert (
                inner(available, nonce, key=OTHER_KEY)["tasks"][0]["task_id"] == target["task_id"]
            )
            assert (await env.clients())[ROUTER]["poll_in_progress"] is False
        finally:
            disconnected.set()
            if not request.done():
                request.cancel()
                await asyncio.gather(request, return_exceptions=True)


async def test_shutdown_wakes_authenticated_poll(launch):
    async with launch() as env:
        envelope, _ = pack(await env.ticket())
        async with asyncio.TaskGroup() as group:
            request = group.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=envelope))
            await until(lambda: env.runtime.nodes[ROUTER].active is not None)
            env.runtime.stop.set()
            result = await asyncio.wait_for(request, 0.5)
        error(result, 503, "shutting_down")
        assert env.runtime.poll_count == 0
        error(await env.device.get("/readyz"), 503, "shutting_down")
        assert (await env.device.get("/healthz")).status_code == 200


async def test_server_rejects_old_database_without_changing_its_schema(launch, tmp_path):
    path = tmp_path / "db" / "aegiswol.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)")
        db.execute("INSERT INTO schema_migrations VALUES (1)")
        db.commit()
    path.chmod(0o600)
    original = path.read_bytes()
    with pytest.raises(ConfigError, match="use a fresh server data directory"):
        async with launch():
            pytest.fail("loaded an old database")
    assert path.read_bytes() == original


async def test_admin_registry_persists_changes(launch, wall_clock, caplog):
    caplog.set_level(logging.INFO, logger="aegiswol")
    url = f"{SUPERADMIN_PATH}/clients"
    new = {"client_id": "new-router", "description": "网关"}
    async with launch() as env:
        await operation(env, await env.ticket(), "report")
        task_id = (await env.wake(ttl_seconds=5))["task_id"]
        clients = await env.clients()
        assert clients[ROUTER]["last_ip"] == "198.51.100.21"

        error(await env.device.post(url, json=new, headers=ADMIN_HEADERS), 403, "https_required")
        error(
            await env.superadmin.delete(f"{url}/{ROUTER}", headers={"Authorization": ""}),
            401,
            "unauthorized",
        )
        error(await env.superadmin.post(url, json={**new, "psk": b64(KEY)}), 400, "invalid_request")
        first, second = sorted(
            await asyncio.gather(
                env.superadmin.post(url, json=new), env.superadmin.post(url, json=new)
            ),
            key=lambda result: result.status_code,
        )
        assert first.status_code == 201
        assert first.headers["cache-control"] == "no-store"
        psk = first.json()["psk"]
        key = unb64(psk, 32)
        assert first.json() == {**new, "psk": psk}
        error(second, 409, "client_already_exists")
        assert new["client_id"] not in await env.clients()
        await env.grant_clients(ROUTER, OTHER, new["client_id"])
        assert "psk" not in (await env.clients())[new["client_id"]]

        queued = await env.wake(client_id=new["client_id"])
        delivery = await operation(
            env, await env.ticket(new["client_id"]), cid=new["client_id"], key=key
        )
        assert delivery["tasks"][0]["task_id"] == queued["task_id"]
        await operation(
            env,
            delivery["next_challenge"],
            "report",
            cid=new["client_id"],
            key=key,
            ack_task_ids=[queued["task_id"]],
        )
        assert (await env.task(queued["task_id"]))["status"] == "ACKED"

        old_tag = {"If-Match": clients[ROUTER]["etag"]}
        error(await env.superadmin.delete(f"{url}/{ROUTER}"), 428, "client_etag_required")
        error(
            await env.superadmin.delete(f"{url}/{ROUTER}", headers={"If-Match": "*"}),
            400,
            "invalid_request",
        )
        assert (await env.superadmin.delete(f"{url}/{ROUTER}", headers=old_tag)).status_code == 204
        error(
            await env.superadmin.delete(f"{url}/{ROUTER}", headers=old_tag), 404, "client_not_found"
        )
        error(
            await env.superadmin.post(url, json={"client_id": ROUTER}),
            409,
            "client_has_active_tasks",
        )
        error(await env.admin.get(f"{ADMIN_PATH}/tasks/{task_id}"), 404, "task_not_found")
        assert (await env.runtime.repo.get_presence(ROUTER)) is None
        old_envelope, _ = pack(await env.ticket(ROUTER))
        error(await env.device.post(f"{CLIENT_PATH}/poll", json=old_envelope), 401, "unauthorized")
        assert psk not in caplog.text

    async with launch() as env:
        clients = await env.clients()
        assert (
            ROUTER not in clients and clients[new["client_id"]]["description"] == new["description"]
        )
        await operation(
            env, await env.ticket(new["client_id"]), "report", cid=new["client_id"], key=key
        )
        wall_clock(6)
        recreated = await env.superadmin.post(url, json={"client_id": ROUTER})
        assert recreated.status_code == 201 and recreated.json()["psk"] != b64(KEY)
        error(
            await env.superadmin.delete(f"{url}/{ROUTER}", headers=old_tag), 412, "client_changed"
        )
        assert ROUTER not in await env.clients()
        await env.grant_clients(ROUTER, OTHER, new["client_id"])
        error(await env.admin.get(f"{ADMIN_PATH}/tasks/{task_id}"), 404, "task_not_found")
        current = (await env.clients())[ROUTER]
        assert current["last_seen_at"] is None and current["etag"] == recreated.headers["etag"]


async def test_client_revocation_ends_long_poll_and_rejects_stale_wake(launch, monkeypatch):
    async with launch(poll_hold_seconds=2.0, max_polls=1) as env:
        url = f"{SUPERADMIN_PATH}/clients"
        node = env.runtime.nodes[ROUTER]
        envelope, _ = pack(await env.ticket())
        submitting, resume = asyncio.Event(), asyncio.Event()
        original = env.runtime.repo.create

        async def delayed_create(*args, **kwargs):
            submitting.set()
            await resume.wait()
            return await original(*args, **kwargs)

        monkeypatch.setattr(env.runtime.repo, "create", delayed_create)
        async with asyncio.TaskGroup() as group:
            poll = group.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=envelope))
            await until(lambda: node.active is not None and node.active.waiting)
            wake = group.create_task(
                env.admin.post(
                    f"{ADMIN_PATH}/wake", headers={"Idempotency-Key": str(uuid4())}, json=TARGET
                )
            )
            await asyncio.wait_for(submitting.wait(), 1)
            try:
                tag = (await env.clients())[ROUTER]["etag"]
                revoked = await env.superadmin.delete(f"{url}/{ROUTER}", headers={"If-Match": tag})
                assert revoked.status_code == 204
                error(await asyncio.wait_for(poll, 0.5), 401, "unauthorized")
                assert env.runtime.poll_count == 0
                assert ROUTER not in env.runtime.node_limit.history
                assert (
                    await env.superadmin.post(url, json={"client_id": ROUTER})
                ).status_code == 201
            finally:
                resume.set()
            error(await wake, 404, "client_not_found")
        await env.grant_clients(ROUTER, OTHER)
        assert (await env.clients())[ROUTER]["pending_task_count"] == 0


async def test_challenge_20th_21st_rate_limit_and_bounded_anonymous_state(launch):
    async with launch(ip_buckets=2) as env:
        existing = await env.ticket()
        for index in range(19):
            result = await env.device.get(f"{CLIENT_PATH}/challenge?client_id=unknown-{index}")
            assert result.status_code == 200
        for index in range(20, 40):
            rejected = await env.device.get(f"{CLIENT_PATH}/challenge?client_id=unknown-{index}")
            error(rejected, 429, "rate_limited")
            assert 1 <= int(rejected.headers["retry-after"]) <= 60
        for address in ("203.0.113.70", "203.0.113.71", "203.0.113.72"):
            async with httpx.AsyncClient(
                base_url="http://device.test",
                transport=env.transport("127.0.0.1"),
                headers={"X-Forwarded-For": address},
            ) as ip:
                response = await ip.get(f"{CLIENT_PATH}/challenge?client_id=unknown")
                assert response.status_code == (200 if address.endswith(".70") else 429)
        assert len(env.runtime.challenge_limit.history) == 2
        assert not env.runtime.tickets.entries
        assert (await env.clients())[ROUTER]["last_seen_at"] is None
        assert (await operation(env, existing, "report"))["ack_received"] == []


async def test_forwarded_ipv4_mapped_address_shares_limit_key(launch):
    async with launch(challenge_per_ip=1) as env:
        async with httpx.AsyncClient(
            base_url="http://device.test",
            transport=env.transport("127.0.0.1"),
        ) as proxy:
            first = await proxy.get(
                f"{CLIENT_PATH}/challenge?client_id=unknown",
                headers={"X-Forwarded-For": "::ffff:198.51.100.21"},
            )
            assert first.status_code == 200
            second = await proxy.get(
                f"{CLIENT_PATH}/challenge?client_id=unknown",
                headers={"X-Forwarded-For": "198.51.100.21"},
            )
            error(second, 429, "rate_limited")
        assert "198.51.100.21" in env.runtime.challenge_limit.history
        assert "::ffff:198.51.100.21" not in env.runtime.challenge_limit.history


async def test_capacity_of_task_queues_restores_after_terminal_state(launch):
    async with launch(max_active_tasks=2, max_client_tasks=1) as env:
        first = await env.wake()
        second = await env.wake(client_id=OTHER)
        for target in (first, second):
            result = await env.admin.post(
                f"{ADMIN_PATH}/wake",
                headers={"Idempotency-Key": str(uuid4())},
                json={**TARGET, "client_id": target["client_id"]},
            )
            error(result, 503, "unavailable")
        await operation(env, await env.ticket(), "report", ack_task_ids=[first["task_id"]])
        next_task = await env.wake()
        assert next_task["task_id"] != first["task_id"]


async def test_sensitive_values_not_written_to_structured_logs(launch, caplog, monkeypatch):
    with caplog.at_level(logging.INFO, logger="aegiswol"):
        async with launch() as env:
            issued = await env.ticket()
            task = await env.wake()
            frame, nonce = pack(issued)
            result = await env.device.post(f"{CLIENT_PATH}/poll", json=frame)
            plaintext = inner(result, nonce)
            await operation(
                env, plaintext["next_challenge"], "report", ack_task_ids=[task["task_id"]]
            )
            wrong = "private_wrong_bearer_value_123456789"
            error(
                await env.admin.get(
                    f"{ADMIN_PATH}/clients", headers={"Authorization": f"Bearer {wrong}"}
                ),
                401,
                "unauthorized",
            )
            error(await env.device.get(f"{ADMIN_PATH}/clients"), 403, "https_required")

            async def fail_enterprise(_admin) -> None:
                raise RuntimeError(wrong)

            monkeypatch.setattr(env.runtime.repo, "clients", fail_enterprise)
            error(await env.admin.get(f"{ADMIN_PATH}/clients"), 500, "internal_error")
            logs = caplog.text
            challenge_parts = parse_json(unb64(issued.split(".")[0], 1, 4096), 4096)
            for sensitive in (
                b64(KEY),
                ADMIN_TOKEN,
                SUPERADMIN_TOKEN,
                wrong,
                b64(env.runtime.secret),
                env.runtime.secret.hex(),
                issued,
                plaintext["next_challenge"],
                nonce,
                frame["nonce"],
                frame["ciphertext"],
                challenge_parts["jti"],
                challenge_parts["bid"],
                result.json()["ciphertext"],
                json.dumps(plaintext),
                json_bytes(plaintext).decode(),
            ):
                assert sensitive not in logs
            for expected_event in (
                "startup",
                "challenge_issued",
                "admin_wake",
                "task_dispatched",
                "poll_success",
                "task_acked",
                "report_success",
                "admin_auth_failed",
                "admin_https_rejected",
                "internal_error",
                "request_id=",
                "stack=",
            ):
                assert expected_event in logs


async def test_committed_wake_notifies_and_audits_after_admin_cancellation(
    launch, caplog, monkeypatch
):
    async with launch() as env:
        node = env.runtime.nodes[ROUTER]
        frame, nonce = pack(await env.ticket())
        poll = asyncio.create_task(env.device.post(f"{CLIENT_PATH}/poll", json=frame))
        await until(lambda: node.active is not None and node.active.waiting)
        inserted, proceed = asyncio.Event(), asyncio.Event()
        original_write = env.runtime.repo.write

        async def write(sql, args=()):
            result = await original_write(sql, args)
            if sql.startswith("INSERT INTO admin_idempotency"):
                inserted.set()
                await proceed.wait()
            return result

        monkeypatch.setattr(env.runtime.repo, "write", write)
        key = str(uuid4())
        with caplog.at_level(logging.INFO, logger="aegiswol"):
            admin = asyncio.create_task(env.wake(key=key))
            try:
                await asyncio.wait_for(inserted.wait(), 1)
                admin.cancel()
                await asyncio.sleep(0)
            finally:
                proceed.set()
            with pytest.raises(asyncio.CancelledError):
                await admin
            delivered = inner(await asyncio.wait_for(poll, 0.25), nonce)["tasks"]
            assert len(delivered) == 1
            assert "admin_wake" in caplog.text and delivered[0]["task_id"] in caplog.text
        assert (await env.wake(key=key))["task_id"] == delivered[0]["task_id"]


async def test_active_tasks_do_not_resume_while_utc_is_rolled_back(launch, wall_clock):
    async with launch() as env:
        task = await env.wake()
        wall_clock.rollback(20)
        error(await env.device.get("/readyz"), 503, "unavailable")
        error(
            await env.device.get(f"{CLIENT_PATH}/challenge", params={"client_id": ROUTER}),
            503,
            "unavailable",
        )
        error(
            await env.admin.post(
                f"{ADMIN_PATH}/wake", headers={"Idempotency-Key": str(uuid4())}, json=TARGET
            ),
            503,
            "unavailable",
        )
    with pytest.raises(ConfigError, match="clock precedes persisted"):
        async with launch():
            pytest.fail("rollback must fail startup")
    wall_clock.rollback(-20)
    async with launch() as env:
        assert (await env.task(task["task_id"]))["status"] == "PENDING"
        assert (await operation(env, await env.ticket()))["tasks"][0]["task_id"] == task["task_id"]


async def test_admin_tokens_compared_at_the_same_fixed_size(launch, monkeypatch):
    compared = []
    original = server_module.hmac.compare_digest

    def compare_digest(candidate, expected):
        compared.append((len(candidate), len(expected)))
        return original(candidate, expected)

    monkeypatch.setattr(server_module.hmac, "compare_digest", compare_digest)
    async with launch() as env:
        for token in ("x", "x" * 64, "y" * 100):
            error(
                await env.admin.get(
                    f"{ADMIN_PATH}/clients", headers={"Authorization": f"Bearer {token}"}
                ),
                401,
                "unauthorized",
            )
        assert (await env.admin.get(f"{ADMIN_PATH}/clients")).status_code == 200
        assert compared == [(32, 32)] * 4


async def test_history_cleanup_preserves_idempotency_links_and_active_tasks(launch, wall_clock):
    async with launch() as env:
        key = str(uuid4())
        original = await env.wake(key=key, ttl_seconds=5)
        acked = await operation(
            env, await env.ticket(), "report", ack_task_ids=[original["task_id"]]
        )
        assert acked["ack_received"] == [original["task_id"]]
        await env.runtime.repo.initialize()
        assert (await env.task(original["task_id"]))["status"] == "ACKED"

        wall_clock(24 * 3600 + 1)
        active = await env.wake()
        await env.runtime.repo.sweep(cleanup=True)
        error(
            await env.admin.get(f"{ADMIN_PATH}/tasks/{original['task_id']}"),
            404,
            "task_not_found",
        )
        replayed = await env.wake(key=key, ttl_seconds=5)
        assert replayed["status"] == "ACKED" and replayed["task_id"] == original["task_id"]

        wall_clock(5)
        await env.runtime.repo.sweep(cleanup=True)
        assert (await env.task(active["task_id"]))["status"] == "PENDING"
        assert (await env.wake(key=key, ttl_seconds=5))["task_id"] != original["task_id"]
        async with env.runtime.repo.exclusive():
            assert (
                await env.runtime.repo.one(
                    "SELECT 1 FROM tasks WHERE task_id=?", (original["task_id"],)
                )
                is None
            )
            assert await env.runtime.repo.all("PRAGMA foreign_key_check") == []


async def test_resend_cooldown_starts_after_dispatch_commit(launch, monkeypatch):
    async with launch() as env:
        await env.wake()
        original_all = env.runtime.repo.all
        once = True

        async def delayed_dispatch(sql, args=()):
            nonlocal once
            rows = await original_all(sql, args)
            if once and sql.startswith("UPDATE tasks SET status='DISPATCHED'"):
                once = False
                await asyncio.sleep(0.25)
            return rows

        monkeypatch.setattr(env.runtime.repo, "all", delayed_dispatch)
        first = await operation(env, await env.ticket())
        assert first["tasks"][0]["attempt"] == 1
        before = time.monotonic()
        second = await operation(env, first["next_challenge"])
        assert second["tasks"][0]["attempt"] == 2
        assert time.monotonic() - before >= 0.18


async def test_admin_list_tasks_pagination_filters_retention_and_validation(launch, wall_clock):
    async with launch() as env:
        empty = await env.admin.get(f"{ADMIN_PATH}/tasks")
        assert empty.status_code == 200
        assert empty.json() == {"tasks": [], "next_cursor": None}
        assert empty.headers["x-frame-options"] == "DENY"
        assert empty.headers["referrer-policy"] == "no-referrer"

        t1 = await env.wake(client_id=ROUTER, port=9, ttl_seconds=5)
        wall_clock(0.1)
        t2 = await env.wake(client_id=OTHER, port=7, ttl_seconds=60)
        wall_clock(0.1)
        t3 = await env.wake(client_id=ROUTER, port=9, ttl_seconds=60)
        wall_clock(0.1)
        t4 = await env.wake(client_id=ROUTER, port=7, ttl_seconds=60)

        await operation(env, await env.ticket(), "report", ack_task_ids=[t3["task_id"]])
        wall_clock(6)  # t1 expires

        # Full cursor pagination with limit=2
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        pages = 0
        while True:
            params: dict[str, Any] = {"limit": 2}
            if cursor is not None:
                params["cursor"] = cursor
            page = await env.admin.get(f"{ADMIN_PATH}/tasks", params=params)
            assert page.status_code == 200, page.text
            payload = page.json()
            collected.extend(payload["tasks"])
            cursor = payload["next_cursor"]
            pages += 1
            if cursor is None:
                break
        assert pages == 2
        assert [t["task_id"] for t in collected] == [
            t4["task_id"],
            t3["task_id"],
            t2["task_id"],
            t1["task_id"],
        ]

        # Filter by client_id
        by_other = await env.admin.get(f"{ADMIN_PATH}/tasks", params={"client_id": OTHER})
        assert by_other.status_code == 200
        assert [t["task_id"] for t in by_other.json()["tasks"]] == [t2["task_id"]]
        assert by_other.json()["next_cursor"] is None

        # Filter by status
        acked = await env.admin.get(f"{ADMIN_PATH}/tasks", params={"status": "ACKED"})
        assert [t["task_id"] for t in acked.json()["tasks"]] == [t3["task_id"]]
        expired = await env.admin.get(f"{ADMIN_PATH}/tasks", params={"status": "EXPIRED"})
        assert [t["task_id"] for t in expired.json()["tasks"]] == [t1["task_id"]]
        pending = await env.admin.get(
            f"{ADMIN_PATH}/tasks", params={"client_id": ROUTER, "status": "PENDING"}
        )
        assert [t["task_id"] for t in pending.json()["tasks"]] == [t4["task_id"]]

        # Invalid queries fail closed with 400 invalid_request
        for bad_qs in (
            f"token={ADMIN_TOKEN}",
            "unknown=1",
            "limit=0",
            "limit=101",
            "limit=abc",
            "limit=10&limit=20",
            "status=UNKNOWN",
            "client_id=BadID",
            "cursor=not-valid-base64!!!",
            f"cursor={'a' * 257}",
        ):
            bad = await env.admin.get(f"{ADMIN_PATH}/tasks?{bad_qs}")
            error(bad, 400, "invalid_request")

        # HTTPS enforcement still applies
        error(await env.device.get(f"{ADMIN_PATH}/tasks"), 403, "https_required")

        # Past-retention terminal tasks are excluded
        wall_clock(24 * 3600 + 100)
        after_retention = await env.admin.get(f"{ADMIN_PATH}/tasks")
        assert after_retention.status_code == 200
        assert after_retention.json() == {"tasks": [], "next_cursor": None}


async def test_maintenance_loop_survives_unexpected_errors(launch, monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger="aegiswol"):
        async with launch() as env:
            original = env.runtime.repo.sweep
            calls = 0

            async def flaky(cleanup=False):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("unexpected sweep failure")
                return await original(cleanup)

            monkeypatch.setattr(env.runtime.repo, "sweep", flaky)
            await until(lambda: calls >= 2)
            assert "maintenance_error" in caplog.text
            assert (await env.wake())["task_id"]


async def test_cursor_rejects_mismatched_filters_and_legacy_format(launch):
    async with launch() as env:
        for _ in range(3):
            await env.wake()
        page = await env.admin.get(f"{ADMIN_PATH}/tasks", params={"limit": 1, "client_id": ROUTER})
        assert page.status_code == 200
        cursor = page.json()["next_cursor"]
        assert cursor
        error(
            await env.admin.get(
                f"{ADMIN_PATH}/tasks",
                params={"limit": 1, "client_id": OTHER, "cursor": cursor},
            ),
            400,
            "invalid_request",
        )
        # 旧的两元素游标不再接受：游标是内部契约，不做双格式解析。
        legacy = base64.urlsafe_b64encode(
            json.dumps([time.time() + 10, str(uuid4())], separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        error(
            await env.admin.get(f"{ADMIN_PATH}/tasks", params={"limit": 1, "cursor": legacy}),
            400,
            "invalid_request",
        )


async def test_error_response_send_failure_does_not_escape(launch):
    async with launch() as env:
        request_id.set(None)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def failing_send(message):
            raise OSError("client gone")

        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "scheme": "https",
            "method": "GET",
            "path": f"{ADMIN_PATH}/clients",
            "query_string": b"",
            "headers": [],
            "server": ("admin.test", 443),
            "client": ("203.0.113.31", 40002),
            "root_path": "",
        }
        # 无 Authorization -> 401；发送失败必须被收住，且 ContextVar 已复位
        await env.app(scope, receive, failing_send)
        assert request_id.get() is None


async def test_task_failure_audit_includes_error_code(launch, caplog):
    with caplog.at_level(logging.INFO, logger="aegiswol"):
        async with launch() as env:
            identifier = (await env.wake())["task_id"]
            await operation(
                env,
                await env.ticket(),
                "report",
                failures=[{"task_id": identifier, "error_code": "udp_send_failed"}],
            )
            events = [
                json.loads(record.getMessage())
                for record in caplog.records
                if '"event":"task_failure"' in record.getMessage()
            ]
            assert events
            assert all(event["error_code"] == "udp_send_failed" for event in events)
            assert all(event["task_id"] == identifier for event in events)


async def test_maintenance_expected_failures_are_throttled(launch, monkeypatch, caplog):
    with caplog.at_level(logging.INFO, logger="aegiswol"):
        async with launch() as env:
            calls = 0

            async def unavailable(cleanup=False):
                nonlocal calls
                calls += 1
                raise ClockError()

            monkeypatch.setattr(env.runtime.repo, "sweep", unavailable)
            await until(lambda: calls >= 12)
            events = [
                record.getMessage()
                for record in caplog.records
                if '"event":"maintenance_unavailable"' in record.getMessage()
            ]
            assert len(events) == 1
            assert "ClockError" in events[0]


async def test_uninitialized_app_returns_structured_unavailable():
    # 不进入 lifespan：app.state.runtime 尚未挂载，Boundary 必须返回结构化 503，
    # 而不是把 AttributeError 逃逸到 ASGI 服务器变成裸 500、审计记 499。
    app = create_app()
    async with httpx.AsyncClient(
        base_url="http://probe.test",
        transport=httpx.ASGITransport(app=app, client=("198.51.100.21", 40001)),
    ) as client:
        response = await client.get("/healthz")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "unavailable"
    assert request_id.get() is None


async def test_scoped_admin_token_lifecycle_from_empty_database(launch):
    async with launch(empty=True) as env:
        clients_url = f"{SUPERADMIN_PATH}/clients"
        tokens_url = f"{SUPERADMIN_PATH}/admin-tokens"
        assert (await env.superadmin.get(tokens_url)).json() == {"admin_tokens": []}
        error(await env.admin.get(f"{ADMIN_PATH}/clients"), 401, "unauthorized")
        error(await env.superadmin.get(f"{ADMIN_PATH}/clients"), 401, "unauthorized")
        for cid in (ROUTER, OTHER):
            assert (
                await env.superadmin.post(clients_url, json={"client_id": cid})
            ).status_code == 201

        async def issue(name, cid):
            result = await env.superadmin.post(tokens_url, json={"name": name, "client_ids": [cid]})
            assert result.status_code == 201
            assert result.headers["cache-control"] == "no-store"
            return result.json()

        home = await issue("Home", ROUTER)
        lab = await issue("Lab", OTHER)
        listed = await env.superadmin.get(tokens_url)
        assert home["token"] not in listed.text and lab["token"] not in listed.text

        env.admin.headers["Authorization"] = f"Bearer {home['token']}"
        key = str(uuid4())
        home_task = await env.wake(key=key)
        env.admin.headers["Authorization"] = f"Bearer {lab['token']}"
        assert set(await env.clients()) == {OTHER}
        assert "metrics" not in (await env.admin.get(f"{ADMIN_PATH}/clients")).json()
        error(await env.admin.get(clients_url), 401, "unauthorized")
        error(await env.admin.post(f"{ADMIN_PATH}/clients"), 405, "method_not_allowed")
        error(
            await env.admin.get(f"{ADMIN_PATH}/tasks/{home_task['task_id']}"), 404, "task_not_found"
        )
        error(
            await env.admin.post(
                f"{ADMIN_PATH}/wake", headers={"Idempotency-Key": key}, json=TARGET
            ),
            404,
            "client_not_found",
        )
        lab_task = await env.wake(key=key, client_id=OTHER)
        page = await env.admin.get(f"{ADMIN_PATH}/tasks?limit=1")
        assert [item["task_id"] for item in page.json()["tasks"]] == [lab_task["task_id"]]
        assert page.json()["next_cursor"] is None

        lab_url = f"{tokens_url}/{lab['id']}"
        rotated = await env.superadmin.post(f"{lab_url}/rotate")
        assert rotated.status_code == 200 and rotated.json()["id"] == lab["id"]
        error(await env.admin.get(f"{ADMIN_PATH}/clients"), 401, "unauthorized")
        env.admin.headers["Authorization"] = f"Bearer {rotated.json()['token']}"
        assert (await env.wake(key=key, client_id=OTHER))["task_id"] == lab_task["task_id"]

        changed = await env.superadmin.put(f"{lab_url}/clients", json={"client_ids": []})
        assert changed.status_code == 204
        assert await env.clients() == {}
        error(
            await env.admin.get(f"{ADMIN_PATH}/tasks/{lab_task['task_id']}"), 404, "task_not_found"
        )
        assert (await env.superadmin.delete(lab_url)).status_code == 204
        error(await env.admin.get(f"{ADMIN_PATH}/clients"), 401, "unauthorized")


async def test_admin_grants_reject_a_replaced_registration(launch, monkeypatch):
    async with launch() as env:
        clients_url = f"{SUPERADMIN_PATH}/clients"
        tokens_url = f"{SUPERADMIN_PATH}/admin-tokens"
        update_url = f"{tokens_url}/{ADMIN_ID}/clients"
        previous = (await env.clients())[ROUTER]["etag"]
        update = {"client_ids": [ROUTER], "client_etags": {ROUTER: previous}}

        # Replace the gateway after ETag validation but before the repository transaction.
        original = env.runtime.repo.set_admin_grants

        async def replace_then_update(*args, **kwargs):
            deleted = await env.superadmin.delete(
                f"{clients_url}/{ROUTER}", headers={"If-Match": previous}
            )
            assert deleted.status_code == 204
            recreated = await env.superadmin.post(clients_url, json={"client_id": ROUTER})
            assert recreated.status_code == 201
            await original(*args, **kwargs)

        with monkeypatch.context() as context:
            context.setattr(env.runtime.repo, "set_admin_grants", replace_then_update)
            error(await env.superadmin.put(update_url, json=update), 412, "client_changed")

        assert set(await env.clients()) == {OTHER}
        error(
            await env.superadmin.post(tokens_url, json={"name": "Old selection", **update}),
            412,
            "client_changed",
        )
        error(
            await env.superadmin.put(update_url, json={**update, "client_etags": {}}),
            400,
            "invalid_request",
        )
        assert len((await env.superadmin.get(tokens_url)).json()["admin_tokens"]) == 1

        superadmin_list = (await env.superadmin.get(clients_url)).json()["clients"]
        current = next(row["etag"] for row in superadmin_list if row["client_id"] == ROUTER)
        assert current != previous
        updated = await env.superadmin.put(
            update_url, json={**update, "client_etags": {ROUTER: current}}
        )
        assert updated.status_code == 204
        assert set(await env.clients()) == {ROUTER}
