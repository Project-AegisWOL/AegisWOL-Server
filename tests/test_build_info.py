"""The release version stays single-sourced, clean and traceable to Git."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from aegiswol import __version__, build_info, version_info, version_line
from aegiswol.storage import SCHEMA_VERSION

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _clear_git_cache():
    build_info._git_identity.cache_clear()
    yield
    build_info._git_identity.cache_clear()


def test_declared_version_matches_installed_distribution() -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        declared = tomllib.load(handle)["project"]["version"]
    assert __version__ == declared


def test_release_version_has_no_dev_local_segment() -> None:
    # Git/dev identity lives in version_line(), never in the PEP 440 version.
    assert "dev." not in __version__
    assert "+unknown" not in __version__
    assert version_line().split(" (")[0] == f"{build_info.PROG_NAME} {__version__}"


def test_version_line_format() -> None:
    pattern = (
        rf"{re.escape(build_info.PROG_NAME)} \S+ "
        r"\(git [^\s()]+, python=\d+\.\d+\.\d+\)"
    )
    assert re.fullmatch(pattern, version_line())


def test_version_info_fields() -> None:
    info = version_info()
    assert info["name"] == build_info.PROG_NAME
    assert info["version"] == __version__
    assert isinstance(info["git_dirty"], bool)
    assert re.fullmatch(r"\d+\.\d+\.\d+", str(info["python"]))


def test_env_overrides_pin_git_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(build_info.ENV_GIT_REV, "deadbeef1234")
    monkeypatch.setenv(build_info.ENV_GIT_DIRTY, "true")
    assert build_info.git_rev() == "deadbeef1234"
    assert build_info.git_dirty() is True
    assert build_info.git_label() == "deadbeef1234-dirty"
    assert "git deadbeef1234-dirty" in version_line()


def test_clean_token_strips_unsafe_input() -> None:
    assert build_info._clean_token("09c5a5b'") == "09c5a5b"
    assert build_info._clean_token("!!!") == build_info.UNKNOWN_REV


def test_compat_declares_current_schema() -> None:
    text = (ROOT / "compat.yaml").read_text(encoding="utf-8")
    schema = re.search(r"^schema:\s*(\d+)", text, re.M)
    assert schema is not None
    assert int(schema.group(1)) == SCHEMA_VERSION
