import base64
import heapq
import hmac
import json
import math
import re
import secrets
from ipaddress import IPv4Address
from typing import Annotated, Any, Literal, Self

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

CLIENT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
TASK_RE = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.ASCII)
ERROR_RE = re.compile(r"[a-zA-Z0-9_.-]{1,64}", re.ASCII)
TOKEN_LIMIT = 4096
# 整个 Envelope JSON 的字节上限（请求体与响应体共用）。密文字节上限由它推导：
# base64 展开率是 4/3，能通过请求体限制的密文最多只有 3/4 的字节数。
ENVELOPE_LIMIT = 65536
CIPHERTEXT_LIMIT = (ENVELOPE_LIMIT // 4) * 3
PLAINTEXT_LIMIT = 16384
ADMIN_LIMIT = 32768
ACK_LIMIT = 64
BATCH_LIMIT = 16
REQ_NONCE_MAX = 7168
Version = Annotated[int, Field(ge=1, le=1)]
Port = Annotated[int, Field(ge=1, le=65535)]
Operation = Literal["poll", "report"]
Direction = Literal["request", "response"]


class ProtocolError(ValueError):
    pass


class AuthError(Exception):
    pass


class CapacityError(Exception):
    def __init__(
        self,
        reason: Literal[
            "task_queue", "database_wait", "ticket_cache", "poll_slots", "client_registry"
        ],
    ):
        self.reason = reason


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value: str, minimum: int, maximum: int | None = None) -> bytes:
    maximum = minimum if maximum is None else maximum
    if not 4 * ((minimum + 2) // 3) <= len(value) <= 4 * ((maximum + 2) // 3):
        raise ProtocolError("invalid base64 size")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ProtocolError("invalid base64") from None
    if not minimum <= len(raw) <= maximum or b64(raw) != value:
        raise ProtocolError("noncanonical base64")
    return raw


def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate key")
        result[key] = value
    return result


def finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ProtocolError("nonfinite number")
    return number


def json_bytes(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def parse_json(data: bytes, limit: int) -> dict[str, Any]:
    if len(data) > limit:
        raise ProtocolError("message too large")
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique_pairs,
            parse_constant=finite_float,
            parse_float=finite_float,
        )
        if not isinstance(obj, dict):
            raise ProtocolError("expected object")
        # 结果刻意丢弃：json.loads 会接受 JSON 转义里的孤立代理项（如 "\ud800"），
        # 而 ensure_ascii=False 的序列化在 .encode("utf-8") 时会抛
        # UnicodeEncodeError（ValueError 子类），从而在这里统一拒绝。
        # 这是输入侧的代理项校验，不要当成无用代码删掉。
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise ProtocolError("invalid JSON") from None
    return obj


def client_id(value: str) -> str:
    if not CLIENT_RE.fullmatch(value):
        raise ProtocolError("invalid client ID")
    return value


def task_id(value: str) -> str:
    if not TASK_RE.fullmatch(value):
        raise ProtocolError("invalid task ID")
    return value


def canonical_mac(value: str) -> str:
    if not re.fullmatch(
        r"(?:[0-9a-fA-F]{12}|[0-9a-fA-F]{2}(?P<sep>[:-])"
        r"(?:[0-9a-fA-F]{2}(?P=sep)){4}[0-9a-fA-F]{2})",
        value,
    ):
        raise ProtocolError("invalid MAC")
    raw = bytes.fromhex(value.replace(":", "").replace("-", ""))
    if not any(raw) or raw[0] & 1:
        raise ProtocolError("invalid unicast MAC")
    return raw.hex(":")


def broadcast(value: str) -> str:
    # 只保证是末字节为 255 的 IPv4 地址；服务端不掌握 LAN 拓扑，无法判断
    # 它是否是该 LAN 的真实定向广播，255.255.255.255 也按既有契约放行。
    # 收紧这里会破坏文档示例、系统测试与已部署客户端，属于协议版本变更。
    if len(value) > 15:
        raise ProtocolError("invalid broadcast address")
    address = IPv4Address(value)
    if address.packed[-1] != 255 or address.is_loopback or address.is_multicast:
        raise ProtocolError("invalid broadcast address")
    return str(address)


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


ClientID = Annotated[str, AfterValidator(client_id)]


class Envelope(StrictModel):
    v: Version
    client_id: ClientID
    nonce: str
    ciphertext: str

    @field_validator("nonce")
    @classmethod
    def nonce_size(cls, value: str) -> str:
        unb64(value, 12)
        return value

    @field_validator("ciphertext")
    @classmethod
    def ciphertext_size(cls, value: str) -> str:
        unb64(value, 17, CIPHERTEXT_LIMIT)
        return value


def aad(cid: str, operation: Operation, direction: Direction) -> bytes:
    return f"AEGISWOL1\0client-{operation}-{direction}\0{client_id(cid)}".encode("ascii")


def seal_envelope(
    key: bytes,
    cid: str,
    operation: Operation,
    direction: Direction,
    plaintext: bytes,
    *,
    nonce: bytes | None = None,
) -> dict[str, Any]:
    if not 1 <= len(plaintext) <= PLAINTEXT_LIMIT:
        raise ProtocolError("invalid plaintext size")
    nonce = secrets.token_bytes(12) if nonce is None else nonce
    if len(nonce) != 12:
        raise ProtocolError("invalid nonce size")
    encrypted = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad(cid, operation, direction))
    return {"v": 1, "client_id": cid, "nonce": b64(nonce), "ciphertext": b64(encrypted)}


def open_envelope(
    key: bytes,
    envelope: Envelope,
    operation: Operation,
    direction: Direction,
) -> bytes:
    try:
        result = ChaCha20Poly1305(key).decrypt(
            unb64(envelope.nonce, 12),
            unb64(envelope.ciphertext, 17, CIPHERTEXT_LIMIT),
            aad(envelope.client_id, operation, direction),
        )
    except InvalidTag:
        raise AuthError("invalid_tag") from None
    if len(result) > PLAINTEXT_LIMIT:
        raise ProtocolError("plaintext too large")
    return result


class Challenge(StrictModel):
    v: Version
    cid: str
    iat: Annotated[int, Field(ge=0)]
    exp: Annotated[int, Field(ge=0)]
    jti: str
    bid: str


def issue_challenge(
    secret: bytes,
    boot: bytes,
    cid: str,
    now: int,
    ttl: int,
    *,
    jti: bytes | None = None,
) -> str:
    segment = b64(
        json_bytes(
            {
                "v": 1,
                "cid": cid,
                "iat": now,
                "exp": now + ttl,
                "jti": b64(secrets.token_bytes(16) if jti is None else jti),
                "bid": b64(boot),
            }
        )
    )
    return segment + "." + b64(challenge_mac(secret, segment))


def challenge_mac(secret: bytes, segment: str) -> bytes:
    return hmac.digest(secret, b"AEGISWOL1-CHALLENGE\0" + segment.encode("ascii"), "sha256")


def verify_challenge(
    secret: bytes,
    boot: bytes,
    cid: str,
    token: str,
    now: int,
    ttl: int,
) -> tuple[bytes, int]:
    try:
        if len(token) > TOKEN_LIMIT:
            raise ProtocolError("token too long")
        segment, signature = token.split(".")
        signature_bytes = unb64(signature, 32)
        if not hmac.compare_digest(challenge_mac(secret, segment), signature_bytes):
            raise AuthError("challenge_signature")
        claim = Challenge.model_validate(parse_json(unb64(segment, 1, TOKEN_LIMIT), TOKEN_LIMIT))
        if unb64(claim.bid, 16) != boot or claim.cid != cid:
            raise AuthError("challenge_binding")
        if not claim.iat <= now < claim.exp or claim.exp != claim.iat + ttl:
            raise AuthError("challenge_time")
        return unb64(claim.jti, 16), claim.exp
    except ValueError:
        raise AuthError("challenge_format") from None


class UsedTickets:
    def __init__(self, capacity: int):
        self.capacity = capacity
        self.entries: set[bytes] = set()
        self.deadlines: list[tuple[int, bytes]] = []

    def clean(self, now: int) -> None:
        while self.deadlines and self.deadlines[0][0] <= now:
            _, key = heapq.heappop(self.deadlines)
            self.entries.remove(key)

    def ensure_unused(self, jti: bytes, exp: int, now: int) -> None:
        if now >= exp or jti in self.entries:
            raise AuthError("challenge_replay_or_expired")

    def consume(self, jti: bytes, exp: int, now: int) -> None:
        self.clean(now)
        self.ensure_unused(jti, exp, now)
        if len(self.entries) >= self.capacity:
            raise CapacityError("ticket_cache")
        self.entries.add(jti)
        heapq.heappush(self.deadlines, (exp + 5, jti))


TaskID = Annotated[str, Field(min_length=36, max_length=36), AfterValidator(task_id)]
Ticket = Annotated[str, Field(min_length=1, max_length=TOKEN_LIMIT)]


class Failure(StrictModel):
    task_id: TaskID
    error_code: str

    @field_validator("error_code")
    @classmethod
    def valid_code(cls, value: str) -> str:
        if not ERROR_RE.fullmatch(value):
            raise ProtocolError("invalid error code")
        return value


class Nonced(StrictModel):
    v: Version
    req_nonce: str

    @field_validator("req_nonce")
    @classmethod
    def fresh_nonce(cls, value: str) -> str:
        unb64(value, 16, REQ_NONCE_MAX)
        return value


def task_ids(values: list[str]) -> list[str]:
    if len(set(values)) != len(values):
        raise ProtocolError("duplicate task ID")
    return [task_id(value) for value in values]


class DeviceRequest(Nonced):
    kind: Operation
    challenge: Ticket
    ack_task_ids: Annotated[list[TaskID], Field(max_length=ACK_LIMIT)]
    failures: Annotated[list[Failure], Field(max_length=ACK_LIMIT)] = Field(default_factory=list)

    _task_ids = field_validator("ack_task_ids")(task_ids)

    @model_validator(mode="after")
    def disjoint(self) -> Self:
        failures = task_ids([item.task_id for item in self.failures])
        if set(failures).intersection(self.ack_task_ids):
            raise ProtocolError("overlapping ACK and failure")
        return self


class Target(StrictModel):
    mac: str
    broadcast_ipv4: str
    port: Port

    _mac = field_validator("mac")(canonical_mac)
    _broadcast = field_validator("broadcast_ipv4")(broadcast)


class Delivery(Target):
    task_id: TaskID
    action: Literal["wake"]
    attempt: Annotated[int, Field(ge=1)]
    execute_within_ms: Annotated[int, Field(ge=0, le=300000)]

    @field_validator("mac", mode="before")
    @classmethod
    def canonical(cls, value: Any) -> Any:
        if isinstance(value, str) and canonical_mac(value) != value:
            raise ProtocolError("noncanonical MAC")
        return value


class DeviceResponse(Nonced):
    kind: Literal["poll_response", "report_response"]
    next_challenge: Ticket
    ack_received: Annotated[list[TaskID], Field(max_length=ACK_LIMIT)]

    _task_ids = field_validator("ack_received")(task_ids)


class PollResponse(DeviceResponse):
    kind: Literal["poll_response"]
    tasks: Annotated[list[Delivery], Field(max_length=BATCH_LIMIT)]

    @model_validator(mode="after")
    def check_tasks(self) -> Self:
        ids = task_ids([entry.task_id for entry in self.tasks])
        if set(ids).intersection(self.ack_received):
            raise ProtocolError("ACK also delivered")
        return self


class ReportResponse(DeviceResponse):
    kind: Literal["report_response"]


class ChallengeResponse(StrictModel):
    challenge: Ticket
    expires_in: Annotated[int, Field(ge=1)]
