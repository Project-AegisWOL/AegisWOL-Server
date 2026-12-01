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
    if [ ! -e data/superadmin-token ]; then
        superadmin_token=$(.venv/bin/python -m aegiswol gen-superadmin-token)
        (set -C; printf '%s\n' "$superadmin_token" > data/superadmin-token)
        unset superadmin_token
    fi
    (set -C; cat > config.yaml <<'EOF'
server:
  data_dir: "./data"
  server_secret_file: "./data/server_secret"
superadmin:
  token_file: "./data/superadmin-token"
EOF
    )
fi

exec .venv/bin/python -m aegiswol serve
