from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Awaitable, ContextManager, Protocol
from uuid import uuid4

import httpx
import pytest
import yaml

from aegiswol.protocol import (
    Delivery,
    PollResponse,
    b64,
    json_bytes,
    parse_json,
    seal_envelope,
    unb64,
)
from tests.reference_client import ReferenceClient

pytestmark = pytest.mark.system
HOST = "127.0.0.1"
ADMIN = "/api/v1/admin"
SUPERADMIN = "/api/v1/superadmin"
CLIENT = "/api/v1/client"
NGINX_TEMPLATE = Path(__file__).resolve().parents[1] / "deploy" / "nginx" / "aegiswol.conf"
TEST_MAC = "02:ab:cd:ef:12:34"


def available_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((HOST, 0))
        return listener.getsockname()[1]


@contextmanager
def serving(
    command: list[str],
    origin: str,
    log: Path,
    env: dict[str, str] | None = None,
    verify: ssl.SSLContext | bool = True,
) -> Iterator[subprocess.Popen[bytes]]:
    with log.open("wb") as output:
        process = subprocess.Popen(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
        )
        try:
            stop = time.monotonic() + 10
            with httpx.Client(
                base_url=origin, timeout=0.5, verify=verify, trust_env=False
            ) as probe:
                while time.monotonic() < stop and process.poll() is None:
                    with suppress(httpx.HTTPError):
                        if probe.get("/healthz").status_code == 200:
                            break
                    time.sleep(0.02)
                else:
                    pytest.fail(f"service did not start:\n{log.read_text()}")
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


@dataclass
class Relay:
    origin: str
    port: int
    keys: dict[str, bytes]
    token: str
    root_token: str
    process: subprocess.Popen[bytes]
    env: dict[str, str]
    log: Path

    def admin_headers(self, *, forwarded: bool = True, superadmin: bool = False) -> dict[str, str]:
        headers = {"Authorization": "Bearer " + (self.root_token if superadmin else self.token)}
        if forwarded:
            headers["X-Forwarded-Proto"] = "https"
        return headers


class RelayFactory(Protocol):
    def __call__(self, nodes: int = 2, **settings: Any) -> ContextManager[Relay]: ...


@pytest.fixture
def relay_factory() -> RelayFactory:
    @contextmanager
    def run(nodes: int = 2, **settings: Any) -> Iterator[Relay]:
        with tempfile.TemporaryDirectory(prefix=".aegiswol-system-", dir=Path.cwd()) as tmp:
            directory = Path(tmp)
            port = available_port()
            origin = f"http://{HOST}:{port}"
            root_token = secrets.token_hex(32)
            config = directory / "config.yaml"
            config.write_text(
                yaml.safe_dump(
                    {
                        "server": {
                            "bind_host": HOST,
                            "port": port,
                            "data_dir": str(directory / "data"),
                            "server_secret_file": str(directory / "data" / "secret"),
                            "trusted_proxies": [HOST],
                            **settings,
                        },
                    }
                ),
                encoding="utf-8",
            )
            config.chmod(0o600)
            env = {
                **os.environ,
                "AEGISWOL_CONFIG_PATH": str(config),
                "AEGISWOL_SUPERADMIN_TOKEN": root_token,
                "WEB_CONCURRENCY": "1",
            }
            env.pop("AEGISWOL_SERVER_SECRET_FILE", None)
            log = directory / "server.log"
            with serving([sys.executable, "-m", "aegiswol", "serve"], origin, log, env) as process:
                keys = {}
                with httpx.Client(base_url=origin, trust_env=False) as admin:
                    for index in range(nodes):
                        cid = f"router-{index:03}"
                        response = admin.post(
                            f"{SUPERADMIN}/clients",
                            headers={
                                "Authorization": f"Bearer {root_token}",
                                "X-Forwarded-Proto": "https",
                                "X-Forwarded-For": f"192.0.2.{index // 50 + 1}",
                            },
                            json={"client_id": cid},
                        )
                        assert response.status_code == 201, response.text
                        keys[cid] = unb64(response.json()["psk"], 32)
                    issued = admin.post(
                        f"{SUPERADMIN}/admin-tokens",
                        headers={
                            "Authorization": f"Bearer {root_token}",
                            "X-Forwarded-Proto": "https",
                        },
                        json={"name": "System test", "client_ids": list(keys)},
                    )
                    assert issued.status_code == 201, issued.text
                    token = issued.json()["token"]
                yield Relay(origin, port, keys, token, root_token, process, env, log)

    return run


async def eventually(check: Callable[[], Awaitable[bool]], seconds: float = 5) -> bool:
    async with asyncio.timeout(seconds):
        while True:
            value = await check()
            if value:
                return value
            await asyncio.sleep(0.05)


async def wake(
    http: httpx.AsyncClient,
    relay: Relay,
    cid: str,
    *,
    port: int = 9,
    mac: str = TEST_MAC,
    forwarded: bool = True,
) -> str:
    result = await http.post(
        f"{ADMIN}/wake",
        headers={**relay.admin_headers(forwarded=forwarded), "Idempotency-Key": str(uuid4())},
        json={"client_id": cid, "mac": mac, "broadcast_ipv4": "255.255.255.255", "port": port},
    )
    assert result.status_code == 202, result.text
    return str(result.json()["task_id"])


async def query(
    http: httpx.AsyncClient,
    relay: Relay,
    identifier: str,
    *,
    forwarded: bool = True,
) -> dict[str, Any]:
    result = await http.get(
        f"{ADMIN}/tasks/{identifier}", headers=relay.admin_headers(forwarded=forwarded)
    )
    assert result.status_code == 200, result.text
    return result.json()


async def in_progress(
    http: httpx.AsyncClient,
    relay: Relay,
    expected: set[str],
    *,
    waiting: bool = False,
) -> bool:
    result = await http.get(f"{SUPERADMIN}/clients", headers=relay.admin_headers(superadmin=True))
    assert result.status_code == 200, result.text
    payload = result.json()
    if waiting and payload["metrics"]["polls_waiting"] != len(expected):
        return False
    return {
        row["client_id"]
        for row in payload["clients"]
        if row["poll_in_progress"] and row["last_seen_at"] is not None
    } == expected


async def no_datagram(task: Delivery) -> None:
    return None


@asynccontextmanager
async def collecting_datagrams() -> AsyncIterator[tuple[socket.socket, int, str, bytes]]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("0.0.0.0", 0))
        receiver.setblocking(False)
        mac = b"\x02" + secrets.token_bytes(5)
        yield receiver, receiver.getsockname()[1], mac.hex(":"), b"\xff" * 6 + mac * 16


def require_faketime() -> Path:
    override = os.environ.get("AEGISWOL_TEST_FAKETIME")
    if override is not None:
        path = Path(override)
        assert path.is_file(), f"AEGISWOL_TEST_FAKETIME does not exist: {path}"
        return path.resolve()
    candidates = (
        *Path("/usr/lib").glob("*/faketime/libfaketime.so.1"),
        Path("/usr/lib/faketime/libfaketime.so.1"),
        Path("/usr/lib64/faketime/libfaketime.so.1"),
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    pytest.skip("libfaketime is required to give the reference client a real test wall clock")


async def test_http_reference_client_at_unix_epoch_sends_udp_and_acknowledges(
    relay_factory: RelayFactory,
) -> None:
    faketime = require_faketime()
    with relay_factory() as relay:
        cid, key = next(iter(relay.keys.items()))
        async with (
            httpx.AsyncClient(base_url=relay.origin, trust_env=False) as admin,
            collecting_datagrams() as udp,
        ):
            receiver, port, mac, expected = udp
            identifier = await wake(admin, relay, cid, port=port, mac=mac)
            env = {
                **os.environ,
                "LD_PRELOAD": str(faketime),
                "FAKETIME": "@1970-01-01 00:00:00",
                "FAKETIME_DONT_FAKE_MONOTONIC": "1",
                "TZ": "UTC",
                "AEGISWOL_SERVER_URL": relay.origin,
                "AEGISWOL_CLIENT_ID": cid,
                "AEGISWOL_PSK": b64(key),
            }
            child = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                "import datetime, runpy, time; "
                "assert datetime.datetime.now(datetime.timezone.utc).year == 1970; "
                "assert abs(time.time()) < 20; "
                "runpy.run_module('tests.reference_client', run_name='__main__')",
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                received, _ = await asyncio.wait_for(
                    asyncio.get_running_loop().sock_recvfrom(receiver, 2048),
                    5,
                )
                assert received == expected

                async def acked() -> bool:
                    return (await query(admin, relay, identifier))["status"] == "ACKED"

                assert await eventually(acked)
            finally:
                if child.returncode is None:
                    child.terminate()
                try:
                    _, stderr = await asyncio.wait_for(child.communicate(), 5)
                except TimeoutError:
                    child.kill()
                    _, stderr = await child.communicate()
                assert child.returncode in (0, -15), stderr.decode()


@contextmanager
def nginx_proxy(relay: Relay, directory: Path) -> Iterator[tuple[str, str, ssl.SSLContext]]:
    nginx = shutil.which("nginx")
    openssl = shutil.which("openssl")
    if not nginx or not openssl:
        pytest.skip("nginx and openssl are required for the real TLS integration test")
    http_port, https_port = available_port(), available_port()
    while http_port == https_port or relay.port in (http_port, https_port):
        http_port, https_port = available_port(), available_port()
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            openssl,
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            f"subjectAltName=IP:{HOST}",
            "-out",
            str(cert),
            "-keyout",
            str(key),
        ],
        check=True,
        capture_output=True,
        timeout=10,
    )
    template = NGINX_TEMPLATE.read_text(encoding="utf-8")
    assert "proxy_read_timeout 60s;" in template
    assert "proxy_buffering off;" in template
    assert "proxy_cache off;" in template
    prefix = directory / "proxy"
    prefix.mkdir()
    config = prefix / "nginx.conf"
    conf = (
        template.replace("listen 80;", f"listen {HOST}:{http_port};")
        .replace(
            "listen 443 ssl;",
            f"listen {HOST}:{https_port} ssl;",
        )
        .replace("listen [::]:80;", "")
        .replace("listen [::]:443 ssl;", "")
        .replace(
            "127.0.0.1:8080",
            f"{HOST}:{relay.port}",
        )
        .replace("/etc/nginx/tls/wol.fullchain.pem", str(cert))
        .replace(
            "/etc/nginx/tls/wol.key",
            str(key),
        )
    )
    temporary_paths = "\n".join(
        f"{name}_temp_path {prefix / name};"
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config.write_text(
        f"pid {prefix / 'nginx.pid'};\nworker_processes 1;\ndaemon off;\n"
        f"error_log stderr;\nevents {{ worker_connections 1024; }}\n"
        f"http {{ {temporary_paths}\n{conf}\n}}",
        encoding="utf-8",
    )
    base_cmd = [nginx, "-p", f"{prefix}/", "-c", str(config), "-e", "stderr"]
    validated = subprocess.run(
        [*base_cmd, "-t"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert validated.returncode == 0, validated.stderr
    tls = ssl.create_default_context(cafile=str(cert))
    secure, insecure = f"https://{HOST}:{https_port}", f"http://{HOST}:{http_port}"
    with serving(base_cmd, secure, prefix / "proxy.log", verify=tls):
        yield secure, insecure, tls


async def test_nginx_rejects_plaintext_admin_and_serves_real_tls(
    relay_factory: RelayFactory,
    tmp_path: Path,
) -> None:
    with relay_factory() as relay, nginx_proxy(relay, tmp_path) as (secure, insecure, tls):
        cid, key = next(iter(relay.keys.items()))
        async with (
            httpx.AsyncClient(base_url=secure, verify=tls, trust_env=False) as https,
            httpx.AsyncClient(base_url=insecure, trust_env=False) as http,
            collecting_datagrams() as udp,
        ):
            rejected = await http.get(f"{ADMIN}/clients", headers={"X-Forwarded-Proto": "https"})
            assert rejected.status_code in (403, 404)
            assert "location" not in rejected.headers
            rejected_root = await http.get(
                f"{SUPERADMIN}/clients", headers={"X-Forwarded-Proto": "https"}
            )
            assert rejected_root.status_code in (403, 404)
            root_view = await https.get(
                f"{SUPERADMIN}/clients",
                headers=relay.admin_headers(forwarded=False, superadmin=True),
            )
            assert root_view.status_code == 200 and "metrics" in root_view.json()
            assert (await https.get("/openapi.json")).status_code == 404
            assert (await https.get("/docs")).status_code == 404
            for origin in (http, https):
                challenge = await origin.get(f"{CLIENT}/challenge", params={"client_id": cid})
                assert challenge.status_code == 200
                assert challenge.headers["cache-control"] == "no-store"
                assert challenge.headers["x-content-type-options"] == "nosniff"

            receiver, port, mac, expected = udp
            identifier = await wake(https, relay, cid, port=port, mac=mac, forwarded=False)
            device = ReferenceClient(https, cid, key)
            delivery = await device.cycle()
            assert isinstance(delivery, PollResponse)
            assert [task.task_id for task in delivery.tasks] == [identifier]
            received, _ = await asyncio.wait_for(
                asyncio.get_running_loop().sock_recvfrom(receiver, 2048),
                2,
            )
            assert received == expected
            assert (await device.cycle()).ack_received == [identifier]
            assert (await query(https, relay, identifier, forwarded=False))["status"] == "ACKED"


async def test_default_noop_and_retry_timer(relay_factory: RelayFactory) -> None:
    with relay_factory() as relay:
        idle_id, retry_id = relay.keys
        async with httpx.AsyncClient(base_url=relay.origin, trust_env=False, timeout=35) as http:
            quiet = ReferenceClient(http, idle_id, relay.keys[idle_id], send=no_datagram)
            challenge = await http.get(f"{CLIENT}/challenge", params={"client_id": idle_id})
            quiet.challenge = challenge.json()["challenge"]
            initial = quiet.challenge

            async def noop() -> tuple[Any, float]:
                start = time.monotonic()
                result = await quiet.cycle()
                return result, time.monotonic() - start

            async with asyncio.TaskGroup() as group:
                pending = group.create_task(noop())
                identifier = await wake(http, relay, retry_id)
                first = ReferenceClient(http, retry_id, relay.keys[retry_id], send=no_datagram)
                chosen = await first.cycle()
                assert isinstance(chosen, PollResponse)
                assert [(task.task_id, task.attempt) for task in chosen.tasks] == [(identifier, 1)]
                first_dispatch = (await query(http, relay, identifier))["last_dispatched_at"]
                second = ReferenceClient(http, retry_id, relay.keys[retry_id], send=no_datagram)
                started = time.monotonic()
                resent = await second.cycle()
                retry_elapsed = time.monotonic() - started
                assert 4.8 <= retry_elapsed < 6.0, retry_elapsed
                assert isinstance(resent, PollResponse)
                assert [(task.task_id, task.attempt) for task in resent.tasks] == [(identifier, 2)]
                second_dispatch = (await query(http, relay, identifier))["last_dispatched_at"]
                cooldown = datetime.fromisoformat(second_dispatch) - datetime.fromisoformat(
                    first_dispatch
                )
                assert cooldown.total_seconds() >= 4.99, cooldown
            result, elapsed = pending.result()
            assert 24 <= elapsed <= 26, elapsed
            assert isinstance(result, PollResponse) and result.tasks == []
            assert result.next_challenge != initial
            issued = parse_json(unb64(result.next_challenge.split(".")[0], 1, 4096), 4096)
            assert issued["exp"] - issued["iat"] == 30
            assert 0 <= int(time.time()) - issued["iat"] <= 2
            await quiet.cycle("report")
            print(f"default noop: {elapsed:.3f} s; retry: {retry_elapsed:.3f} s")


def rss_kib(pid: int) -> int:
    status = Path(f"/proc/{pid}/status").read_text()
    return next(int(line.split()[1]) for line in status.splitlines() if line.startswith("VmRSS:"))


async def test_200_held_tcp_polls_meet_rss_and_event_latency(relay_factory: RelayFactory) -> None:
    if not sys.platform.startswith("linux") or not Path("/proc/self/status").is_file():
        pytest.skip("Linux /proc and distinct loopback IPv4 addresses are required")
    with relay_factory(nodes=200) as relay:
        ssl_context = ssl.create_default_context()
        async with httpx.AsyncClient(base_url=relay.origin, trust_env=False) as admin:

            async def poll(cid: str, key: bytes, offset: int) -> tuple[PollResponse, float]:
                transport = httpx.AsyncHTTPTransport(
                    local_address=f"127.0.0.{offset + 2}",
                    verify=ssl_context,
                    trust_env=False,
                )
                async with httpx.AsyncClient(
                    base_url=relay.origin,
                    transport=transport,
                    trust_env=False,
                    timeout=35,
                ) as http:
                    result = await ReferenceClient(http, cid, key, send=no_datagram).cycle()
                    received = time.monotonic()
                    assert isinstance(result, PollResponse)
                    return result, received

            polls = {
                cid: asyncio.create_task(poll(cid, key, offset))
                for offset, (cid, key) in enumerate(relay.keys.items())
            }
            try:
                assert await eventually(
                    lambda: in_progress(admin, relay, set(polls), waiting=True), seconds=8
                )
                assert all(not task.done() for task in polls.values())
                resident = rss_kib(relay.process.pid)
                assert resident * 1024 < 256_000_000, resident
                cid = next(reversed(polls))
                before = time.monotonic()
                identifier = await wake(admin, relay, cid)
                result, received = await asyncio.wait_for(polls[cid], 2)
                elapsed = received - before
                assert elapsed < 0.100, elapsed
                assert [task.task_id for task in result.tasks] == [identifier]
                assert sum(not task.done() for task in polls.values()) == 199
                print(
                    f"200 TCP polls: RSS {resident / 1024:.1f} MiB; wake to receipt {elapsed * 1000:.1f} ms"
                )
            finally:
                for task in polls.values():
                    task.cancel()
                await asyncio.gather(*polls.values(), return_exceptions=True)


async def test_tcp_disconnect_partial_body_and_graceful_stop_release_resources(
    relay_factory: RelayFactory,
) -> None:
    with relay_factory(max_polls=1, body_timeout_seconds=0.25) as relay:
        cid, second = relay.keys
        partial = (
            f"POST {CLIENT}/poll HTTP/1.1\r\nHost: {HOST}\r\n"
            "Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
        ).encode()
        reader, writer = await asyncio.open_connection(HOST, relay.port)
        try:
            writer.write(partial)
            await writer.drain()
            headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            assert headers.split(b"\r\n")[0].split()[1] == b"408"
        finally:
            writer.close()
            await writer.wait_closed()

        _, writer = await asyncio.open_connection(HOST, relay.port)
        writer.write(partial)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

        async with (
            httpx.AsyncClient(base_url=relay.origin, trust_env=False) as admin,
            httpx.AsyncClient(base_url=relay.origin, trust_env=False) as http,
        ):
            device = ReferenceClient(http, cid, relay.keys[cid], send=no_datagram)
            hanging = asyncio.create_task(device.cycle())
            try:
                assert await eventually(lambda: in_progress(admin, relay, {cid}))
            finally:
                hanging.cancel()
                await asyncio.gather(hanging, return_exceptions=True)
            assert await eventually(lambda: in_progress(admin, relay, set()))

            duplicate = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "aegiswol",
                "serve",
                env=relay.env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                output, _ = await asyncio.wait_for(duplicate.communicate(), 5)
            except TimeoutError:
                duplicate.kill()
                await duplicate.communicate()
                pytest.fail("second relay did not reject concurrent startup")
            assert duplicate.returncode != 0
            assert b"another instance holds" in output

            identifier = await wake(admin, relay, second)
            device = ReferenceClient(http, second, relay.keys[second], send=no_datagram)
            result = await device.cycle()
            assert isinstance(result, PollResponse)
            assert [task.task_id for task in result.tasks] == [identifier]
            fresh = await http.get(f"{CLIENT}/challenge", params={"client_id": cid})
            encrypted = build_poll(cid, relay.keys[cid], fresh.json()["challenge"])
            waiting = asyncio.create_task(http.post(f"{CLIENT}/poll", json=encrypted, timeout=5))
            try:
                assert await eventually(lambda: in_progress(admin, relay, {cid}))
                relay.process.terminate()
                stopped = await asyncio.wait_for(waiting, 3)
                assert stopped.status_code == 503
                assert stopped.json()["error"]["code"] == "shutting_down"
                await asyncio.to_thread(relay.process.wait, 5)
                assert '"event":"shutdown"' in relay.log.read_text()
            finally:
                waiting.cancel()
                await asyncio.gather(waiting, return_exceptions=True)


def build_poll(cid: str, key: bytes, challenge: str) -> dict[str, Any]:
    return seal_envelope(
        key,
        cid,
        "poll",
        "request",
        json_bytes(
            {
                "v": 1,
                "kind": "poll",
                "challenge": challenge,
                "req_nonce": b64(secrets.token_bytes(16)),
                "ack_task_ids": [],
            }
        ),
    )


async def test_real_truncated_gateway_response_preserves_ack_without_executing() -> None:
    handled = asyncio.Event()

    async def truncate(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            headers = await reader.readuntil(b"\r\n\r\n")
            length = next(
                line.split(b":", 1)[1]
                for line in headers.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            )
            await reader.readexactly(int(length))
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                b'Content-Length: 100\r\nConnection: close\r\n\r\n{"v":1'
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()
            handled.set()

    async def forbidden(task: Delivery) -> None:
        pytest.fail(f"truncated response executed task {task.task_id}")

    listener = await asyncio.start_server(truncate, HOST, 0)
    async with listener:
        port = listener.sockets[0].getsockname()[1]
        async with httpx.AsyncClient(base_url=f"http://{HOST}:{port}", trust_env=False) as http:
            reference = ReferenceClient(http, "router", secrets.token_bytes(32), send=forbidden)
            reference.challenge = "opaque"
            identifier = str(uuid4())
            reference.pending[identifier] = None
            with pytest.raises(httpx.RemoteProtocolError):
                await reference.cycle()
            assert reference.challenge is None
            assert list(reference.pending) == [identifier]
            assert await asyncio.wait_for(handled.wait(), 2)
