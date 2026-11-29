#!/usr/bin/env bash
# Prepare the private bind mount used by docker-compose.yml.
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."
config_dir="docker-config"

install -d -m 0700 "$config_dir"

if [[ ! -f "$config_dir/config.yaml" ]]; then
    install -m 0600 deploy/docker/config.example.yaml "$config_dir/config.yaml"
    echo "created $config_dir/config.yaml"
fi

if [[ ! -s "$config_dir/admin-token" ]]; then
    # Build first so build logs cannot contaminate the redirected token.
    docker compose build
    output=$(docker compose run --rm aegiswol gen-admin-token)
    # Compose may print volume/network status lines; keep only the token.
    token=$(printf '%s\n' "$output" | grep -Eo '^[0-9a-f]{64}$' | tail -n 1 || true)
    if [[ -z $token ]]; then
        echo "failed to generate a valid admin token" >&2
        exit 1
    fi
    printf '%s\n' "$token" > "$config_dir/admin-token"
    chmod 0600 "$config_dir/admin-token"
    echo "generated $config_dir/admin-token"
fi

# Set ownership from inside the image so rootless / UID-remapped Docker works.
# The image ENTRYPOINT is `aegiswol`, so filesystem tools need an override.
# cap_drop: ALL leaves this run with no capabilities. Besides CAP_CHOWN (the
# chown(2) itself), recursive chown must readdir/traverse the 0700 bind mount
# owned by the invoking host user; on rootful dockerd (CI runners) container
# root is a different uid, so CAP_DAC_READ_SEARCH is required as well.
docker compose run --rm --user root --cap-add CHOWN --cap-add DAC_READ_SEARCH \
    --entrypoint chown aegiswol -R 10001:10001 /etc/aegiswol

echo
echo "Next steps:"
echo "  docker compose run --rm aegiswol addclient --name home-router-01"
echo "  docker compose up -d --build"
echo "  # deploy the host nginx reverse proxy, then add the Admin Token to WebUI"
