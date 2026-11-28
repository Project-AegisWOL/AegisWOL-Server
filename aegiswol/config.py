import os
import secrets
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import Field, ValidationError, field_validator, model_validator
from yaml.nodes import MappingNode

from .protocol import BATCH_LIMIT, ClientID, Port, StrictModel, unb64

MIN_UTC = 1735689600
Network = IPv4Network | IPv6Network


class ConfigError(Exception):
    pass


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        self.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ConfigError("YAML keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


class ServerConfig(StrictModel):
    bind_host: str = "127.0.0.1"
    port: Port = 8080
    data_dir: str = "./data"
    server_secret_file: str = "./data/server_secret"
    trusted_proxies: list[str] = Field(default_factory=list)
    allow_insecure_plain_http_debug: bool = False
    workers: Annotated[int, Field(ge=1, le=1)] = 1
    challenge_ttl_seconds: Annotated[int, Field(ge=5, le=300)] = 30
    poll_hold_seconds: Annotated[float, Field(gt=0, le=25)] = 25
    retry_interval_seconds: Annotated[float, Field(gt=0)] = 5
    # 以下两项只用于启动时的超时阶梯校验，不会改写客户端或 Nginx 的实际读超时。
    client_expected_read_timeout: Annotated[float, Field(gt=0, le=600)] = 35
    proxy_read_timeout: Annotated[float, Field(ge=60, le=600)] = 60
    default_task_ttl_seconds: Annotated[int, Field(ge=5, le=300)] = 60
    max_task_ttl_seconds: Annotated[int, Field(ge=5, le=300)] = 300
    dispatch_min_remaining_ms: Annotated[int, Field(ge=1, lt=5000)] = 1000
    max_tasks_per_response: Annotated[int, Field(ge=1, le=BATCH_LIMIT)] = BATCH_LIMIT
    default_port: Port = 9
    terminal_retention_hours: Annotated[int, Field(ge=24, le=8760)] = 24
    idempotency_retention_hours: Annotated[int, Field(ge=24, le=8760)] = 24
    expiry_scan_seconds: Annotated[float, Field(ge=0.05, le=5)] = 1
    online_seconds: Annotated[int, Field(ge=1, le=3600)] = 90
    used_jti_capacity: Annotated[int, Field(ge=1, le=262144)] = 65536
    max_polls: Annotated[int, Field(ge=1, le=8192)] = 1024
    max_active_tasks: Annotated[int, Field(ge=1, le=65536)] = 4096
    max_client_tasks: Annotated[int, Field(ge=1, le=4096)] = 128
    ip_buckets: Annotated[int, Field(ge=1, le=65536)] = 4096
    challenge_per_ip: Annotated[int, Field(ge=1, le=1024)] = 20
    device_per_ip: Annotated[int, Field(ge=1, le=8192)] = 120
    device_per_client: Annotated[int, Field(ge=1, le=256)] = 12
    admin_per_ip: Annotated[int, Field(ge=1, le=1024)] = 60
    admin_failures_per_ip: Annotated[int, Field(ge=1, le=1024)] = 10
    body_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 5
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    @model_validator(mode="after")
    def relations(self) -> Self:
        if (
            not 0
            < self.retry_interval_seconds
            < self.poll_hold_seconds
            < (self.client_expected_read_timeout)
            < self.proxy_read_timeout
        ):
            raise ValueError("invalid timeout ladder")
        if self.default_task_ttl_seconds > self.max_task_ttl_seconds:
            raise ValueError("default TTL exceeds maximum")
        if self.default_port not in {7, 9}:
            raise ValueError("default port must be 7 or 9")
        if self.idempotency_retention_hours < self.terminal_retention_hours:
            raise ValueError("idempotency retention below terminal retention")
        if self.max_client_tasks > self.max_active_tasks:
            raise ValueError("per-client queue exceeds global queue")
        for value in self.trusted_proxies:
            if ip_network(value).prefixlen == 0:
                raise ValueError("trusting all forwarders is prohibited")
        return self


class AdminConfig(StrictModel):
    token_env: str = "AEGISWOL_ADMIN_TOKEN"
    token_file: str | None = None


class ClientConfig(StrictModel):
    id: ClientID
    description: Annotated[str, Field(max_length=256)] = ""
    enabled: bool = True
    psk: str = Field(repr=False)

    @field_validator("psk")
    @classmethod
    def valid_psk(cls, value: str) -> str:
        unb64(value, 32)
        return value


class Config(StrictModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    admin: AdminConfig = Field(default_factory=AdminConfig)
    clients: Annotated[list[ClientConfig], Field(max_length=8192)] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_clients(self) -> Self:
        if len(self.clients) != len({client.id for client in self.clients}):
            raise ValueError("duplicate client ID")
        if len(self.clients) != len({client.psk for client in self.clients}):
            raise ValueError("duplicate PSK")
        return self


def config_path() -> Path:
    return Path(os.environ.get("AEGISWOL_CONFIG_PATH", "config.yaml"))


def private_mode(info: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"not a regular file: {path}")
    if os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o600:
        raise ConfigError(f"requires permissions 0600: {path}")


def private_directory(path: Path) -> None:
    # 文件本身 0600 还不够：同机其他用户若能写父目录，就能替换或取消链接
    # 凭据/数据库条目。只拒绝可写位，0755 等可读目录不属于这个边界。
    try:
        info = path.stat()
    except OSError as exc:
        raise ConfigError(f"credential directory unavailable: {path}") from exc
    if os.name == "posix" and stat.S_IMODE(info.st_mode) & 0o022:
        raise ConfigError(f"directory must not be group/world writable: {path}")


def private_read(path: Path, limit: int) -> bytes:
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(descriptor, "rb") as reader:
        private_mode(os.fstat(reader.fileno()), path)
        data = reader.read(limit + 1)
    if len(data) > limit:
        raise ConfigError(f"file exceeds size limit: {path}")
    return data


def sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def atomic_write(path: Path, data: bytes, *, replace: bool) -> None:
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as writer:
            writer.write(data)
            writer.flush()
            os.fsync(writer.fileno())
        if replace:
            temp.replace(path)
        else:
            os.link(temp, path)
        sync_directory(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def load_config(path: Path, *, missing_ok: bool = False, overrides: bool = True) -> Config:
    try:
        raw = private_read(path, 2 * 1024 * 1024)
    except FileNotFoundError:
        if missing_ok:
            return Config()
        raise
    try:
        data = yaml.load(raw, Loader=UniqueLoader)
        config = Config.model_validate(data)
        if overrides:
            if override := os.environ.get("AEGISWOL_SERVER_SECRET_FILE"):
                config.server.server_secret_file = override
            if os.environ.get("WEB_CONCURRENCY", "1") != "1":
                raise ConfigError("WEB_CONCURRENCY must be 1")
        return config
    except (ValueError, yaml.YAMLError, RecursionError) as exc:
        if isinstance(exc, ValidationError):
            fields = ", ".join(
                ".".join(map(str, item["loc"])) or "configuration"
                for item in exc.errors(include_input=False, include_context=False)[:12]
            )
            raise ConfigError(f"invalid configuration fields: {fields}") from None
        raise ConfigError("invalid YAML configuration") from None


def admin_token(config: AdminConfig) -> bytes:
    env = os.environ.get("AEGISWOL_ADMIN_TOKEN", os.environ.get(config.token_env))
    token = env.encode("utf-8") if env is not None else b""
    if env is None and config.token_file:
        path = Path(config.token_file)
        private_directory(path.parent)
        token = private_read(path, 4096).rstrip(b"\r\n")
    if not 32 <= len(token) <= 512 or not all(33 <= character < 127 for character in token):
        raise ConfigError("Admin Token must contain 32–512 visible ASCII characters")
    return token


def server_secret(path: Path) -> bytes:
    try:
        key = private_read(path, 32)
    except FileNotFoundError:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        try:
            atomic_write(path, secrets.token_bytes(32), replace=False)
        except FileExistsError:
            pass
        key = private_read(path, 32)
    private_directory(path.parent)
    if len(key) != 32:
        raise ConfigError("SERVER_SECRET must contain exactly 32 raw bytes")
    return key


def validate_credentials(config: Config, token: bytes, secret: bytes) -> None:
    keys = {unb64(client.psk, 32) for client in config.clients}
    keys.add(secret)
    forms = {token}
    for decode in (bytes.fromhex, lambda value: unb64(value, 32)):
        try:
            forms.add(decode(token.decode("ascii")))
        except ValueError:
            pass
    if len(keys) != len(config.clients) + 1 or keys.intersection(forms):
        raise ConfigError("long-term credentials must be independent")


def prepare_data_dir(value: str) -> Path:
    path = Path(value).resolve()
    # 常见可写临时/易失位置；/dev、/proc、/sys 与 macOS 临时目录一并排除。
    # 只做路径前缀比较，非 POSIX 上的这些绝对路径不会误伤正常目录。
    transient = (
        Path("/tmp"),
        Path("/var/tmp"),
        Path("/run"),
        Path("/dev/shm"),
        Path("/dev"),
        Path("/proc"),
        Path("/sys"),
        Path("/private/tmp"),
        Path("/var/folders"),
    )
    if any(path.is_relative_to(root) for root in transient):
        raise ConfigError("data_dir must not be in a transient directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_directory(path)
    return path


@contextmanager
def instance_lock(directory: Path, name: str = "instance.lock") -> Iterator[None]:
    import fcntl

    path = directory / name
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        private_mode(os.fstat(descriptor), path)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ConfigError(f"another instance holds {path}") from None
        yield
    finally:
        os.close(descriptor)


class Clock:
    def __init__(self) -> None:
        self.wall = time.time()
        self.anchor_wall, self.anchor_monotonic = self.wall, time.monotonic()
        if self.wall < MIN_UTC:
            raise ConfigError("untrusted UTC: synchronize the server clock before startup")

    def now(self) -> float:
        wall, tick = time.time(), time.monotonic()
        # 锚点固定在启动时刻。若每次 now() 都把锚点更新成本次观测，检测窗口
        # 就只剩「相邻两次调用之间」：一系列 <2 秒的小幅前跳能无限累积偏移而
        # 完全不被发现，expire() 仍会把 TTL 内任务误标为 EXPIRED。维护循环每秒
        # 调用 now()，等于持续替这种渐进漂移刷新锚点，所以必须固定。
        expected = self.anchor_wall + tick - self.anchor_monotonic
        # self.wall 只作为「上次观测」用于回拨检测，不参与 expected 的计算。
        # 两个方向都要拒绝：回拨会复活已终态任务，前跳会作废 TTL 内的任务与
        # 已签发的 Challenge。2 秒容差用于吸收正常的小幅 NTP 校正。
        if wall < MIN_UTC or wall < self.wall or abs(wall - expected) > 2.0:
            raise ClockError
        self.wall = wall
        return wall


class ClockError(Exception):
    pass
