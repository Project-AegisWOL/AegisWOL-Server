import asyncio
import hashlib
import hmac
import secrets
import sqlite3
import time
from collections import Counter, OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

from fastapi import Request

from ..audit import audit
from ..config import MAX_CLIENTS, Clock, ClockError, ServerConfig
from ..protocol import CapacityError, UsedTickets, issue_challenge, verify_challenge
from ..storage import InvalidAdminToken, Repository, Row
from .boundary import APIError

METRIC_NAMES = (
    "device_auth_failed",
    "admin_auth_failed",
    "rate_limited",
    "poll_noop",
    "capacity_poll_slots",
    "capacity_ticket_cache",
    "capacity_task_queue",
    "capacity_client_registry",
    "capacity_database_wait",
    "sqlite_unavailable",
    "clock_unavailable",
)


def normalize_peer(peer: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    if isinstance(peer, IPv6Address) and peer.ipv4_mapped is not None:
        return peer.ipv4_mapped
    return peer


class SlidingLimit:
    def __init__(self, quota: int, max_keys: int):
        self.quota = quota
        self.max_keys = max_keys
        self.history: OrderedDict[str, deque[float]] = OrderedDict()

    def clean(self, now: float) -> None:
        cutoff = now - 60
        while self.history:
            _, queue = next(iter(self.history.items()))
            if queue and queue[-1] > cutoff:
                break
            self.history.popitem(last=False)

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - 60
        queue = self.history.get(key)
        if queue is None:
            if len(self.history) >= self.max_keys:
                self.clean(now)
                if len(self.history) >= self.max_keys:
                    # 桶满时拒绝新键而非 LRU 淘汰旧桶：淘汰会让攻击者用新 IP
                    # 持续重置配额，这里刻意保持 fail-closed。
                    raise APIError(429, "rate_limited", retry=1)
            self.history[key] = deque((now,))
            return
        while queue and queue[0] <= cutoff:
            queue.popleft()
        if len(queue) >= self.quota:
            raise APIError(429, "rate_limited", retry=max(1, int(queue[0] + 61 - now)))
        queue.append(now)
        self.history.move_to_end(key)


@dataclass
class Poll:
    replaced: asyncio.Event = field(default_factory=asyncio.Event)
    waiting: bool = False


@dataclass
class Node:
    key: bytes = field(repr=False)
    registration_id: str
    event: asyncio.Event = field(default_factory=asyncio.Event)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    active: Poll | None = None
    last_tick: float | None = None


class Runtime:
    def __init__(
        self,
        settings: ServerConfig,
        token: bytes,
        secret: bytes,
        clock: Clock,
        repo: Repository,
        clients: Sequence[Row],
    ):
        self.settings = settings
        self.superadmin_digest = hashlib.sha256(token).digest()
        self.secret = secret
        self.clock = clock
        self.repo = repo
        self.boot = secrets.token_bytes(16)
        self.dummy = secrets.token_bytes(32)
        self.nodes = {row["id"]: Node(row["psk"], row["registration_id"]) for row in clients}
        self.trusted = [ip_network(value) for value in settings.trusted_proxies]
        self.tickets = UsedTickets(self.settings.used_jti_capacity)
        self.stop = asyncio.Event()
        self.poll_count = 0
        self.metrics: Counter[str] = Counter({name: 0 for name in METRIC_NAMES})
        keys = self.settings.ip_buckets
        self.challenge_limit = SlidingLimit(self.settings.challenge_per_ip, keys)
        self.post_limit = SlidingLimit(self.settings.device_per_ip, keys)
        self.admin_limit = SlidingLimit(self.settings.admin_per_ip, keys)
        self.bad_admin_limit = SlidingLimit(self.settings.admin_failures_per_ip, keys)
        self.node_limit = SlidingLimit(self.settings.device_per_client, MAX_CLIENTS)
        self.limiters = (
            self.challenge_limit,
            self.post_limit,
            self.admin_limit,
            self.bad_admin_limit,
            self.node_limit,
        )

    def ensure_poll_capacity(self, node: Node) -> None:
        if node.active is None and self.poll_count >= self.settings.max_polls:
            raise CapacityError("poll_slots")

    def start_poll(self, node: Node) -> Poll:
        poll = Poll()
        if node.active is not None:
            node.active.replaced.set()
        else:
            self.poll_count += 1
        node.active = poll
        return poll

    def release_poll(self, node: Node, poll: Poll) -> None:
        if node.active is poll:
            node.active = None
            self.poll_count -= 1

    def client_etag(self, cid: str, key: bytes) -> str:
        message = b"client-registration\0" + cid.encode("ascii") + b"\0" + key
        return f'"{hmac.digest(self.secret, message, "sha256")[:16].hex()}"'

    def remove_node(self, cid: str) -> None:
        node = self.nodes.pop(cid)
        self.node_limit.history.pop(cid, None)
        if poll := node.active:
            self.release_poll(node, poll)
            poll.replaced.set()

    def network(self, request: Request) -> tuple[str, bool]:
        try:
            peer = ip_address(request.client.host if request.client else "")
        except ValueError:
            return "unknown", request.scope["scheme"] == "https"
        peer = normalize_peer(peer)
        secure = request.scope["scheme"] == "https"
        if not any(peer in network for network in self.trusted):
            return str(peer), secure
        forwarded_proto = request.headers.getlist("x-forwarded-proto")
        secure = secure or ([value.lower() for value in forwarded_proto] == ["https"])
        candidates = request.headers.getlist("x-forwarded-for")
        if not candidates:
            candidates = request.headers.getlist("x-real-ip")
        if len(candidates) == 1 and len(candidates[0]) <= 64 and "%" not in candidates[0]:
            try:
                peer = normalize_peer(ip_address(candidates[0]))
            except ValueError:
                pass
        return str(peer), secure

    async def authenticate_management(
        self, request: Request, ip: str, secure: bool, *, superadmin: bool
    ) -> None:
        if not secure and not self.settings.allow_insecure_plain_http_debug:
            audit("admin_https_rejected", ip=ip)
            raise APIError(403, "https_required")
        self.admin_limit.check(ip)
        auth = request.headers.getlist("authorization")
        entry = auth[0] if len(auth) == 1 else ""
        scheme, _, value = entry.partition(" ")
        candidate = value.encode("ascii") if 32 <= len(value) <= 512 and value.isascii() else b""
        digest = hashlib.sha256(candidate).digest()
        root_match = hmac.compare_digest(digest, self.superadmin_digest)
        if scheme.lower() != "bearer" or not candidate or root_match != superadmin:
            raise InvalidAdminToken
        if not superadmin:
            request.state.admin = await self.repo.authenticate_admin(digest)

    def reject_management(self, ip: str) -> None:
        self.metrics["admin_auth_failed"] += 1
        audit("admin_auth_failed", ip=ip)
        self.bad_admin_limit.check(ip)
        raise APIError(401, "unauthorized")

    def issue(self, cid: str, *, ip: str) -> str:
        token = issue_challenge(
            self.secret, self.boot, cid, int(self.clock.now()), self.settings.challenge_ttl_seconds
        )
        audit("challenge_issued", client_id=cid, ip=ip)
        return token

    def check_ticket(self, cid: str, token: str) -> tuple[bytes, int]:
        return verify_challenge(
            self.secret,
            self.boot,
            cid,
            token,
            int(self.clock.now()),
            self.settings.challenge_ttl_seconds,
        )

    def online(self, cid: str, row: Row | None = None, *, wall: float | None = None) -> bool:
        node = self.nodes.get(cid)
        if node is None:
            return False
        window = self.settings.online_seconds
        if node.active or (
            node.last_tick is not None and time.monotonic() - node.last_tick <= window
        ):
            return True
        return row is not None and wall is not None and 0 <= wall - row["last_seen_at"] <= window

    async def maintain(self) -> None:
        cleanup = time.monotonic() + 300
        failures = 0
        while not self.stop.is_set():
            try:
                now = int(self.clock.now())
                self.tickets.clean(now)
                tick = time.monotonic()
                for limiter in self.limiters:
                    limiter.clean(tick)
                await self.repo.sweep(tick >= cleanup)
                if tick >= cleanup:
                    cleanup = tick + 300
                failures = 0
            except (CapacityError, ClockError, sqlite3.OperationalError) as exc:
                # 预期内的可用性故障同样要节流：持续 ClockError / SQLite 锁时
                # 每轮无条件写一条审计会淹没日志。与下面的未预期异常共用
                # failures 计数，恢复后由 try 末尾重置。
                failures += 1
                if failures == 1 or failures % 64 == 0:
                    audit(
                        "maintenance_unavailable",
                        type=type(exc).__name__,
                        failures=failures,
                    )
            except Exception as exc:
                # 维护任务没有外部监管：任何未预期异常都必须在这里收住，
                # 否则后台循环会永久停摆（任务不再过期、票据与限流桶不再清理），
                # 而 /healthz 与 /readyz 仍会显示健康。
                failures += 1
                if failures == 1 or failures % 64 == 0:
                    audit("maintenance_error", type=type(exc).__name__, failures=failures)
            try:
                await asyncio.wait_for(self.stop.wait(), self.settings.expiry_scan_seconds)
            except TimeoutError:
                continue
