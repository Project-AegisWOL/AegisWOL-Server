import argparse
import logging
import os
import secrets
import sys
from pathlib import Path
from types import FrameType

import uvicorn
import yaml
from fastapi import FastAPI

from .config import (
    ClientConfig,
    Clock,
    ConfigError,
    admin_token,
    atomic_write,
    config_path,
    instance_lock,
    load_config,
    prepare_data_dir,
    server_secret,
    validate_credentials,
)
from .protocol import b64, client_id
from .server import Runtime, create_app


class GracefulServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, app: FastAPI):
        super().__init__(config)
        self.app = app

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        runtime: Runtime | None = getattr(self.app.state, "runtime", None)
        if runtime is not None:
            runtime.stop.set()
        super().handle_exit(sig, frame)


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegiswol")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    commands.add_parser("check-config")
    commands.add_parser("keygen")
    commands.add_parser("gen-admin-token")
    add = commands.add_parser("addclient")
    add.add_argument("--name", required=True)
    add.add_argument("--description", default="")
    args = parser.parse_args()
    if args.command == "keygen":
        print(b64(secrets.token_bytes(32)))
        return 0
    if args.command == "gen-admin-token":
        print(secrets.token_hex(32))
        return 0
    path = config_path()
    try:
        if args.command == "addclient":
            cid = client_id(args.name)
            if len(args.description) > 256:
                raise ConfigError("description must contain at most 256 characters")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with instance_lock(path.parent, "." + path.name + ".edit.lock"):
                config = load_config(path, missing_ok=True, overrides=False)
                if any(entry.id == cid for entry in config.clients):
                    raise ConfigError("client already exists")
                if len(config.clients) >= 8192:
                    raise ConfigError("client configuration capacity reached")
                key = b64(secrets.token_bytes(32))
                config.clients.append(ClientConfig(id=cid, description=args.description, psk=key))
                atomic_write(
                    path,
                    yaml.safe_dump(
                        config.model_dump(),
                        sort_keys=False,
                        allow_unicode=True,
                    ).encode(),
                    replace=True,
                )
            print(
                f"Save to your client immediately, this will be shown only once:\nclient_id={cid}\npsk={key}"
            )
            return 0

        config = load_config(path)
        if args.command == "check-config":
            Clock()
            data = prepare_data_dir(config.server.data_dir)
            if not os.access(data, os.W_OK | os.X_OK):
                raise ConfigError(f"data_dir not writable: {data}")
            token = admin_token(config.admin)
            secret = server_secret(Path(config.server.server_secret_file))
            validate_credentials(config, token, secret)
            print("configuration valid")
            return 0

        logging.basicConfig(
            level=config.server.log_level, format="%(asctime)s %(levelname)s %(message)s"
        )
        app = create_app(path)
        runner = GracefulServer(
            uvicorn.Config(
                app,
                host=config.server.bind_host,
                port=config.server.port,
                workers=config.server.workers,
                reload=False,
                proxy_headers=False,
                access_log=False,
                timeout_keep_alive=5,
                timeout_graceful_shutdown=10,
                limit_concurrency=2 * config.server.max_polls + 64,
                log_level=config.server.log_level.lower(),
            ),
            app,
        )
        runner.run()
        return 0 if runner.started else 1
    except (ConfigError, OSError):
        print(f"configuration or startup error: {sys.exc_info()[1]}", file=sys.stderr)
    except ValueError:
        print("invalid command configuration", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
