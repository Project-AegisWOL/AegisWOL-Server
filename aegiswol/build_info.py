"""Runtime build identity for AegisWOL Server.

The release version has exactly one source of truth: ``version`` in
``pyproject.toml``.  This module only reads it back through installed
distribution metadata and adds optional Git information for development
builds.  It never writes or derives the release version, so dev builds keep a
clean PEP 440 version in wheels, packages and image tags.

Git metadata is intentionally separate from ``__version__`` (see
``version_line``).  Priority: environment overrides > lazy probe of a local
checkout > ``unknown``.  Production images have no ``.git``; release builds
can pin ``AEGISWOL_GIT_REV`` / ``AEGISWOL_GIT_DIRTY`` instead, mirroring the
Rust client's ``build.rs``.
"""

from __future__ import annotations

import functools
import os
import platform
import shutil
import subprocess
from importlib import metadata
from pathlib import Path
from typing import Any

DIST_NAME = "aegiswol"
PROG_NAME = "aegiswol"

ENV_GIT_REV = "AEGISWOL_GIT_REV"
ENV_GIT_DIRTY = "AEGISWOL_GIT_DIRTY"
UNKNOWN_REV = "unknown"


def _installed_version() -> str:
    try:
        return metadata.version(DIST_NAME)
    except metadata.PackageNotFoundError:
        # A source checkout used without installing the distribution.
        return "0+unknown"


__version__ = _installed_version()


def _clean_token(raw: str, limit: int = 64) -> str:
    """Keep a single safe token so Git output cannot inject into logs."""
    token = "".join(c for c in raw if c.isascii() and (c.isalnum() or c in ".-_+/@"))[:limit]
    return token or UNKNOWN_REV


def _truthy(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "dirty"}


def _find_git_root() -> Path | None:
    here = Path(__file__).resolve().parent
    for candidate in (here, *here.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _probe_git(root: Path) -> tuple[str, bool] | None:
    git_bin = shutil.which("git")
    if git_bin is None:
        return None
    try:
        rev = subprocess.run(  # noqa: S603
            [git_bin, "rev-parse", "--short=12", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if rev.returncode != 0 or not rev.stdout.strip():
            return None
        status = subprocess.run(  # noqa: S603
            [git_bin, "status", "--porcelain", "--untracked-files=no"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return _clean_token(rev.stdout.strip()), (
            status.returncode == 0 and bool(status.stdout.strip())
        )
    except (OSError, subprocess.SubprocessError):
        return None


@functools.lru_cache(maxsize=1)
def _git_identity() -> tuple[str, bool]:
    # 1. Explicit overrides (reproducible / container builds).
    env_rev = os.environ.get(ENV_GIT_REV, "").strip()
    if env_rev:
        return _clean_token(env_rev), _truthy(os.environ.get(ENV_GIT_DIRTY, ""))

    # 2. Lazy probe of a local checkout. Result is cached: production images
    #    have no .git, and a request handler must never shell out repeatedly.
    root = _find_git_root()
    if root is not None:
        probed = _probe_git(root)
        if probed is not None:
            return probed
    return UNKNOWN_REV, False


def git_rev() -> str:
    """Short HEAD revision, or ``unknown`` outside a Git checkout."""
    return _git_identity()[0]


def git_dirty() -> bool:
    """Whether tracked files were modified when the build was made."""
    return _git_identity()[1]


def git_label() -> str:
    """Human-readable revision with a ``-dirty`` suffix."""
    rev, dirty = _git_identity()
    if rev == UNKNOWN_REV:
        return UNKNOWN_REV
    return f"{rev}-dirty" if dirty else rev


def version_info() -> dict[str, Any]:
    """Machine-readable build identity (safe to expose after authentication)."""
    rev, dirty = _git_identity()
    return {
        "name": PROG_NAME,
        "version": __version__,
        "git_rev": rev,
        "git_dirty": dirty,
        "python": platform.python_version(),
    }


def version_line() -> str:
    """One-line output for the ``version`` CLI command and startup logs."""
    info = version_info()
    return f"{info['name']} {info['version']} (git {git_label()}, python={info['python']})"
