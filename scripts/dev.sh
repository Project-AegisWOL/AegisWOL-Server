#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
umask 077

if [ ! -x .venv/bin/python ]; then
    "${PYTHON:-python3}" -m venv .venv
fi
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps -e .

case "${AEGISWOL_CONFIG_PATH:-config.yaml}" in
    config.yaml|./config.yaml) config_path=config.yaml ;;
    *) config_path=${AEGISWOL_CONFIG_PATH} ;;
esac

if [ "$config_path" = config.yaml ] && [ ! -e config.yaml ]; then
    mkdir -p data
    if [ ! -e data/admin-token ]; then
        admin_token=$(.venv/bin/python -m aegiswol gen-admin-token)
        (set -C; printf '%s\n' "$admin_token" > data/admin-token)
        unset admin_token
    fi
    (set -C; cat > config.yaml <<'EOF'
server:
  data_dir: "./data"
  server_secret_file: "./data/server_secret"
admin:
  token_file: "./data/admin-token"
clients: []
EOF
    )
fi

exec .venv/bin/python -m aegiswol serve
