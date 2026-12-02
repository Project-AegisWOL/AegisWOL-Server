#!/usr/bin/env bash
# Bump the release version. pyproject.toml is the single source of truth;
# compat.yaml.release is kept in sync. Git metadata is NEVER derived here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
    echo "usage: $0 <new-version>" >&2
    echo "  e.g. $0 1.1.0" >&2
    exit 2
}

[ $# -eq 1 ] || usage
NEW="$1"

if ! [[ "$NEW" =~ ^[0-9]+\.[0-9]+\.[0-9]+([0-9A-Za-z.+-]*)?$ ]]; then
    echo "error: '$NEW' is not a valid version (expected X.Y.Z with optional suffix)" >&2
    exit 1
fi

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "error: working tree has uncommitted changes; commit or stash them first" >&2
    exit 1
fi

python3 - "$NEW" <<'PY'
import re
import sys
from pathlib import Path

new = sys.argv[1]
path = Path("pyproject.toml")
lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
in_project = False
replaced = 0
for i, line in enumerate(lines):
    if line.strip() == "[project]":
        in_project = True
        continue
    if line.startswith("["):
        in_project = False
    if in_project and re.match(r'^version\s*=\s*"[^"]+"', line):
        lines[i] = re.sub(r'^version\s*=\s*"[^"]+"', f'version = "{new}"', line, count=1)
        replaced += 1
if replaced != 1:
    raise SystemExit(f"error: expected exactly one [project].version line, found {replaced}")
path.write_text("".join(lines), encoding="utf-8")
print(f"pyproject.toml: version = {new}")
PY

if [ -f compat.yaml ]; then
    python3 - "$NEW" <<'PY'
import re
import sys
from pathlib import Path

new = sys.argv[1]
path = Path("compat.yaml")
text = path.read_text(encoding="utf-8")
updated, count = re.subn(r"^(release:\s*)\S+", rf"\g<1>{new}", text, count=1, flags=re.M)
if count != 1:
    raise SystemExit("error: compat.yaml has no release: field")
path.write_text(updated, encoding="utf-8")
print(f"compat.yaml: release = {new}")
PY
fi

echo
echo "Next: review the diff, reinstall the package, run 'make version-check', commit."
echo "Then: git tag -a v$NEW -m 'Release v$NEW'"
