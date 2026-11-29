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
    docker compose run --rm aegiswol gen-admin-token > "$config_dir/admin-token"
    chmod 0600 "$config_dir/admin-token"
    echo "generated $config_dir/admin-token"
fi

# Set ownership from inside the image so rootless / UID-remapped Docker works.
docker compose run --rm --user root --cap-add CHOWN aegiswol chown -R 10001:10001 /etc/aegiswol

echo
echo "Next steps:"
echo "  docker compose run --rm aegiswol addclient --name home-router-01"
echo "  docker compose up -d --build"
echo "  # deploy the host nginx reverse proxy, then add the Admin Token to WebUI"
