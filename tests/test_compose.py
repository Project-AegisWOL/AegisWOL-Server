"""Compose must pass every .env variable into the server container."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_loads_all_dotenv_variables() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["aegiswol"]

    assert svc["env_file"] == [{"path": ".env", "required": False}]
    env = svc["environment"]
    assert "AEGISWOL_CONFIG_PATH=${AEGISWOL_CONFIG_PATH:-/etc/aegiswol/config.yaml}" in env
    assert (
        "AEGISWOL_SERVER_SECRET_FILE=${AEGISWOL_SERVER_SECRET_FILE:-/var/lib/aegiswol/server_secret}"
        in env
    )
    assert "AEGISWOL_SERVER_PORT=${AEGISWOL_SERVER_PORT:-8080}" in env


def test_compose_port_override_stays_consistent() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["aegiswol"]

    assert svc["command"] == ["serve", "--port", "${AEGISWOL_SERVER_PORT:-8080}"]
    assert "os.environ['AEGISWOL_SERVER_PORT']" in svc["healthcheck"]["test"][3]


def test_dotenv_example_lists_every_supported_variable() -> None:
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name in (
        "AEGISWOL_SERVER_PORT",
        "AEGISWOL_CONFIG_PATH",
        "AEGISWOL_SERVER_SECRET_FILE",
        "AEGISWOL_SUPERADMIN_TOKEN",
        "WEB_CONCURRENCY",
    ):
        assert f"# {name}=" in example


def test_compose_init_chowns_to_image_uid_with_required_capabilities() -> None:
    script = ROOT / "scripts" / "compose-init.sh"
    text = script.read_text(encoding="utf-8")

    assert "--user root" in text
    assert "--cap-add CHOWN --cap-add DAC_READ_SEARCH" in text
    assert "--entrypoint chown" in text
    assert "-R 10001:10001" in text

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
