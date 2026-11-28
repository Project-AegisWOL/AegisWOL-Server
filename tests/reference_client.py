import asyncio
import hmac
import os
import random
import re
import secrets
import socket
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from aegiswol.protocol import (
    ACK_LIMIT,
    ENVELOPE_LIMIT,
    PLAINTEXT_LIMIT,
    AuthError,
    ChallengeResponse,
    Delivery,
    DeviceResponse,
    Envelope,
    Failure,
    Operation,
    PollResponse,
    ProtocolError,
    ReportResponse,
    b64,
    client_id,
    json_bytes,
    open_envelope,
    parse_json,
    seal_envelope,
    unb64,
)

READ_TIMEOUT = 35
DEVICE_PATH = "/api/v1/client"
Sender = Callable[[Delivery], Awaitable[None]]


class NetworkError(Exception):
    def __init__(self, status: int, retry: float = 0):
        self.status = status
        self.retry = retry


async def send_wol(task: Delivery) -> None:
    mac = bytes.fromhex(task.mac.replace(":", ""))
    payload = b"\xff" * 6 + mac * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        udp.setblocking(False)
        sent = udp.sendto(payload, (task.broadcast_ipv4, task.port))
        if sent != len(payload):
            raise OSError("incomplete UDP datagram")


class ReferenceClient:
    def __init__(self, http: httpx.AsyncClient, cid: str, key: bytes, send: Sender = send_wol):
        self.http = http
        self.cid = client_id(cid)
        if len(key) != 32:
            raise ProtocolError("invalid PSK size")
        self.key = key
        self.send = send
        self.challenge: str | None = None
        self.pending: dict[str, None] = {}
        self.history: deque[str] = deque(maxlen=32)
        self.failures: dict[str, Failure] = {}
        self.backoff = 1.0
        self.operation_lock = asyncio.Lock()

    async def json_request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        async with asyncio.timeout(READ_TIMEOUT):
            async with self.http.stream(
                method,
                DEVICE_PATH + path,
                follow_redirects=False,
                headers={"Accept-Encoding": "identity"},
                **kwargs,
            ) as result:
                if result.status_code != 200:
                    retry = result.headers.get("retry-after", "")
                    delay = min(30, max(1, int(retry))) if re.fullmatch(r"[0-9]{1,9}", retry) else 0
                    raise NetworkError(result.status_code, delay)
                if (
                    not re.fullmatch(
                        r'application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?',
                        result.headers.get("content-type", ""),
                        re.I,
                    )
                    or result.headers.get("content-encoding", "identity").lower() != "identity"
                ):
                    raise ProtocolError("invalid response media")
                if result.is_stream_consumed:
                    return parse_json(result.content, ENVELOPE_LIMIT)
                data = bytearray()
                async for piece in result.aiter_raw():
                    if len(data) + len(piece) > ENVELOPE_LIMIT:
                        raise ProtocolError("response too large")
                    data.extend(piece)
                return parse_json(bytes(data), ENVELOPE_LIMIT)

    def validate_response(
        self,
        data: dict[str, Any],
        operation: Operation,
        nonce: str,
        sent: list[str],
    ) -> DeviceResponse:
        envelope = Envelope.model_validate(data)
        if envelope.client_id != self.cid:
            raise AuthError("response_identity")
        decoded = parse_json(
            open_envelope(self.key, envelope, operation, "response"), PLAINTEXT_LIMIT
        )
        model = PollResponse if operation == "poll" else ReportResponse
        result = model.model_validate(decoded)
        if not hmac.compare_digest(result.req_nonce, nonce):
            raise AuthError("response_nonce")
        if not set(result.ack_received).issubset(sent):
            raise ProtocolError("unexpected ACK receipt")
        return result

    async def cycle(self, operation: Operation | None = None) -> DeviceResponse:
        async with self.operation_lock:
            selected: Operation = operation or (
                "report" if len(self.pending) == ACK_LIMIT else "poll"
            )
            try:
                if self.challenge is None:
                    issued = await self.json_request(
                        "GET", "/challenge", params={"client_id": self.cid}
                    )
                    self.challenge = ChallengeResponse.model_validate(issued).challenge
                nonce = b64(secrets.token_bytes(16))
                sent = list(self.pending)
                body = seal_envelope(
                    self.key,
                    self.cid,
                    selected,
                    "request",
                    json_bytes(
                        {
                            "v": 1,
                            "kind": selected,
                            "challenge": self.challenge,
                            "req_nonce": nonce,
                            "ack_task_ids": sent,
                            "failures": [item.model_dump() for item in self.failures.values()],
                        }
                    ),
                )
                start = time.monotonic()
                outer = await self.json_request("POST", "/" + selected, json=body)
                result = self.validate_response(outer, selected, nonce, sent)
            except (
                asyncio.CancelledError,
                AuthError,
                ValueError,
                OSError,
                httpx.HTTPError,
                TimeoutError,
                NetworkError,
            ):
                self.challenge = None
                raise
            self.backoff = 1.0
            self.challenge = result.next_challenge
            for identifier in result.ack_received:
                self.pending.pop(identifier, None)
            self.failures.clear()
            if isinstance(result, PollResponse):
                await self.execute(result.tasks, start)
            return result

    async def execute(self, tasks: list[Delivery], start: float) -> None:
        for task in tasks:
            if len(self.pending) >= ACK_LIMIT:
                break
            if task.task_id not in self.history and task.task_id not in self.pending:
                if task.execute_within_ms <= (time.monotonic() - start) * 1000:
                    continue
                try:
                    await self.send(task)
                except OSError:
                    self.failures[task.task_id] = Failure(
                        task_id=task.task_id,
                        error_code="udp_send_failed",
                    )
                    continue
                self.history.append(task.task_id)
            self.pending[task.task_id] = None

    async def run(self) -> None:
        while True:
            try:
                await self.cycle()
            except (
                AuthError,
                ValueError,
                OSError,
                httpx.HTTPError,
                TimeoutError,
                NetworkError,
            ) as exc:
                retry = exc.retry if isinstance(exc, NetworkError) else 0.0
                print(f"device operation failed ({type(exc).__name__}); retrying", file=sys.stderr)
                delay = min(30, max(retry, self.backoff * random.uniform(0.75, 1.25)))
                self.backoff = min(self.backoff * 2, 30)
                await asyncio.sleep(delay)


async def run_from_environment() -> None:
    url = httpx.URL(os.environ["AEGISWOL_SERVER_URL"])
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.path != "/"
        or url.username
        or url.password
        or url.query
        or url.fragment
    ):
        raise ProtocolError("expected an explicit HTTP(S) origin")
    key = unb64(os.environ["AEGISWOL_PSK"], 32)
    transport = httpx.AsyncHTTPTransport(retries=0)
    async with httpx.AsyncClient(
        base_url=url,
        transport=transport,
        timeout=READ_TIMEOUT,
        follow_redirects=False,
        trust_env=False,
    ) as http:
        await ReferenceClient(http, os.environ["AEGISWOL_CLIENT_ID"], key).run()


def main() -> int:
    try:
        asyncio.run(run_from_environment())
    except KeyboardInterrupt:
        return 0
    except (KeyError, ValueError, httpx.InvalidURL):
        print("invalid AEGISWOL_SERVER_URL, AEGISWOL_CLIENT_ID or AEGISWOL_PSK", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
