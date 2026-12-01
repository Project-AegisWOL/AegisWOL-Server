import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

import aegiswol.config as config_module
from aegiswol.config import (
    Clock,
    ClockError,
    ConfigError,
    SuperadminConfig,
    load_config,
    prepare_data_dir,
    reserved_psks,
    server_secret,
    superadmin_token,
)
from aegiswol.protocol import b64, unb64


def private_file(path: Path, payload: bytes) -> Path:
    path.write_bytes(payload)
    path.chmod(0o600)
    return path


@pytest.mark.parametrize(
    "config",
    [
        {"server": {"retry_interval_seconds": 25}},
        {"server": {"client_expected_read_timeout": 60}},
        {"server": {"proxy_read_timeout": 50}},
        {"server": {"workers": 2}},
        {"server": {"workers": True}},
        {"server": {"default_port": 7.0}},
        {"server": {"default_task_ttl_seconds": 61, "max_task_ttl_seconds": 60}},
        {"server": {"terminal_retention_hours": 25}},
        {"server": {"trusted_proxies": ["0.0.0.0/0"]}},
        {"server": {"allow_insecure_plain_http_debug": "true"}},
        {"server": {"allow_insecure_plain_http_debug": 1}},
        {"clients": []},
        {"superadmin": {"token": "not-allowed-inline"}},
    ],
)
def test_invalid_config_fails_closed(tmp_path, config):
    path = private_file(tmp_path / "config.yaml", yaml.safe_dump(config).encode())
    with pytest.raises(ConfigError):
        load_config(path)


def test_allow_insecure_plain_http_debug_default_and_explicit(tmp_path):
    default_path = private_file(tmp_path / "default.yaml", b"{}\n")
    assert load_config(default_path).server.allow_insecure_plain_http_debug is False
    debug_path = private_file(
        tmp_path / "debug.yaml",
        yaml.safe_dump({"server": {"allow_insecure_plain_http_debug": True}}).encode(),
    )
    assert load_config(debug_path).server.allow_insecure_plain_http_debug is True


def test_yaml_duplicates_and_permissions(tmp_path, monkeypatch):
    path = private_file(tmp_path / "config.yaml", b"server:\n  port: 8080\n  port: 8081\n")
    with pytest.raises(ConfigError, match="unique"):
        load_config(path)
    private_file(path, b"{}")
    if os.name == "posix":
        path.chmod(0o644)
        with pytest.raises(ConfigError, match="0600"):
            load_config(path)
    path.chmod(0o600)
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    with pytest.raises(ConfigError, match="WEB_CONCURRENCY"):
        load_config(path)


def test_secret_and_token_environment_overrides_and_separation(tmp_path, monkeypatch):
    path = private_file(tmp_path / "config.yaml", b"{}")
    token_file = private_file(tmp_path / "token", b"i" * 64 + b"\n")
    secret_file = tmp_path / "permanent.key"
    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.setenv("AEGISWOL_SERVER_SECRET_FILE", str(secret_file))
    monkeypatch.delenv("AEGISWOL_SUPERADMIN_TOKEN", raising=False)
    config = load_config(path)
    assert config.server.server_secret_file == str(secret_file)
    first = server_secret(secret_file)
    assert len(first) == 32
    assert server_secret(secret_file) == first
    assert secret_file.stat().st_mode & 0o777 == 0o600
    credentials = SuperadminConfig(token_file=str(token_file), token_env="CUSTOM_TEST_TOKEN")
    monkeypatch.delenv("CUSTOM_TEST_TOKEN", raising=False)
    assert superadmin_token(credentials) == b"i" * 64
    monkeypatch.setenv("CUSTOM_TEST_TOKEN", "j" * 64)
    assert superadmin_token(credentials) == b"j" * 64
    monkeypatch.setenv("AEGISWOL_SUPERADMIN_TOKEN", "k" * 64)
    assert superadmin_token(credentials) == b"k" * 64
    assert first in reserved_psks(superadmin_token(credentials), first)
    with pytest.raises(ConfigError, match="independent"):
        reserved_psks(first.hex().encode(), first)
    monkeypatch.setenv("AEGISWOL_SUPERADMIN_TOKEN", "short")
    with pytest.raises(ConfigError, match="32–512"):
        superadmin_token(credentials)


def test_transient_system_directory_must_not_contain_database():
    with pytest.raises(ConfigError, match="transient"):
        prepare_data_dir("/tmp/aegiswol-placeholder")
    with pytest.raises(ConfigError, match="transient"):
        prepare_data_dir("/dev/aegiswol-placeholder")


def test_clock_rejects_forward_and_backward_jumps(monkeypatch):
    clock = Clock()
    baseline = clock.now()
    for offset in (-20.0, 20.0):
        monkeypatch.setattr(
            config_module,
            "time",
            SimpleNamespace(time=lambda value=offset: baseline + value, monotonic=time.monotonic),
        )
        with pytest.raises(ClockError):
            clock.now()
    # 与单调时钟同步推进的正常时间流逝必须被接受。
    monkeypatch.setattr(
        config_module,
        "time",
        SimpleNamespace(time=lambda: baseline + 3600, monotonic=lambda: time.monotonic() + 3600),
    )
    assert clock.now() >= baseline + 3600


def test_clock_rejects_gradual_forward_drift(monkeypatch):
    clock = Clock()
    base_wall, base_mono = clock.anchor_wall, clock.anchor_monotonic
    drift = {"value": 0.0}
    # 单调时钟原地不动，墙钟被一系列 <2 秒的小幅前跳偷偷推进。
    # 若 now() 每次把锚点刷新成本次观测，这种渐进漂移可以无限累积。
    monkeypatch.setattr(
        config_module,
        "time",
        SimpleNamespace(
            time=lambda: base_wall + drift["value"],
            monotonic=lambda: base_mono,
        ),
    )
    accepted = 0
    with pytest.raises(ClockError):
        for _ in range(20):
            drift["value"] += 0.5
            clock.now()
            accepted += 1
    assert accepted == 4  # 0.5..2.0 在容差内，累积到 2.5 必须拒绝
    assert drift["value"] == 2.5


def test_clock_accepts_synchronized_passage_over_many_calls(monkeypatch):
    clock = Clock()
    base_wall, base_mono = clock.anchor_wall, clock.anchor_monotonic
    offset = {"value": 0.0}
    monkeypatch.setattr(
        config_module,
        "time",
        SimpleNamespace(
            time=lambda: base_wall + offset["value"],
            monotonic=lambda: base_mono + offset["value"],
        ),
    )
    # 固定锚点不能把正常的长期时间流逝误判成漂移（累计 6000 秒）。
    for _ in range(200):
        offset["value"] += 30.0
        assert clock.now() == base_wall + offset["value"]


def test_credential_parent_directory_must_not_be_writable(tmp_path, monkeypatch):
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o777)
    secret = private_file(loose / "server_secret", b"k" * 32)
    token = private_file(loose / "superadmin-token", b"t" * 64)
    monkeypatch.delenv("AEGISWOL_SUPERADMIN_TOKEN", raising=False)
    monkeypatch.delenv("CUSTOM_TEST_TOKEN", raising=False)
    with pytest.raises(ConfigError, match="group/world writable"):
        server_secret(secret)
    with pytest.raises(ConfigError, match="group/world writable"):
        superadmin_token(SuperadminConfig(token_file=str(token), token_env="CUSTOM_TEST_TOKEN"))


def test_cli_key_generation_and_single_registration(tmp_path, monkeypatch):
    config_path = tmp_path / "aegiswol.yaml"
    monkeypatch.setenv("AEGISWOL_CONFIG_PATH", str(config_path))
    monkeypatch.setenv("WEB_CONCURRENCY", "1")
    monkeypatch.delenv("AEGISWOL_SERVER_SECRET_FILE", raising=False)

    def cli(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "aegiswol", *args], capture_output=True, text=True, timeout=10
        )

    key = cli("keygen")
    assert key.returncode == 0 and len(unb64(key.stdout.strip(), 32)) == 32
    token = cli("gen-superadmin-token")
    assert token.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}", token.stdout.strip())
    monkeypatch.setenv("AEGISWOL_SUPERADMIN_TOKEN", token.stdout.strip())
    with tempfile.TemporaryDirectory(prefix=".aegiswol-cli-", dir=Path.cwd()) as directory:
        path = Path(directory)
        config = yaml.safe_dump(
            {"server": {"data_dir": directory, "server_secret_file": str(path / "secret")}}
        ).encode()
        private_file(config_path, config)
        added = cli("addclient", "--name", "test-router", "--description", "test")
        assert added.returncode == 0, added.stderr
        with closing(sqlite3.connect(path / "aegiswol.sqlite3")) as db:
            [(cid, description, psk)] = db.execute("SELECT id,description,psk FROM clients")
        assert (cid, description) == ("test-router", "test")
        assert added.stdout.count(b64(psk)) == 1
        assert b64(psk) != key.stdout.strip()
        duplicate = cli("addclient", "--name", "test-router")
        assert duplicate.returncode != 0
        assert b64(psk) not in duplicate.stdout + duplicate.stderr
        with config_module.instance_lock(path):
            blocked = cli("addclient", "--name", "second-router")
        assert blocked.returncode != 0 and "another instance" in blocked.stderr
        assert config_path.read_bytes() == config
        assert cli("check-config").returncode == 0
        monkeypatch.setenv("AEGISWOL_SUPERADMIN_TOKEN", psk.hex())
        checked = cli("check-config")
        assert checked.returncode != 0 and "must be independent" in checked.stderr


def test_listen_port_argument_validation():
    import argparse

    from aegiswol.__main__ import listen_port

    assert listen_port("8081") == 8081
    for value in ("0", "65536", "http"):
        with pytest.raises(argparse.ArgumentTypeError):
            listen_port(value)


def test_bind_failure_message_is_actionable():
    from aegiswol.__main__ import listen_address_error

    message = str(listen_address_error("127.0.0.1", 18080))
    assert "already in use" in message
    assert "18080" in message
    assert "--port" in message
