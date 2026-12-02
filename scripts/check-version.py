#!/usr/bin/env python3
"""Assert that every place carrying the release version agrees."""

from __future__ import annotations

import re
import sys
import tomllib
from importlib import import_module, metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    name, declared = project["name"], project["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+[0-9A-Za-z.+-]*", declared):
        print(f"error: invalid version in pyproject.toml: {declared!r}", file=sys.stderr)
        return 1

    compat = ROOT / "compat.yaml"
    if compat.is_file():
        match = re.search(r"^release:\s*(\S+)", compat.read_text(encoding="utf-8"), re.M)
        if match is None:
            print("error: compat.yaml has no release: field", file=sys.stderr)
            return 1
        if match.group(1) != declared:
            print(
                f"error: compat.yaml release {match.group(1)} != pyproject.toml {declared}",
                file=sys.stderr,
            )
            return 1

    try:
        installed = metadata.version(name)
    except metadata.PackageNotFoundError:
        print(f"warning: {name} is not installed; skipped metadata check")
    else:
        if installed != declared:
            print(
                f"error: installed {installed} != pyproject.toml {declared}; reinstall the package",
                file=sys.stderr,
            )
            return 1

    print(f"OK: {declared}")
    try:
        build_info = import_module(f"{name.replace('-', '_')}.build_info")
    except ImportError:
        # A bare interpreter without the package installed can still validate
        # pyproject.toml against compat.yaml; CI installs the package first.
        print("warning: package not importable here; skipped version_line()")
    else:
        print(build_info.version_line())
    return 0


if __name__ == "__main__":
    sys.exit(main())
