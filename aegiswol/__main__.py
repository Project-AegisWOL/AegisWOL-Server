import argparse
import asyncio
import logging
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from types import FrameType

import uvicorn
from fastapi import FastAPI

from .build_info import version_line
from .config import (
    Clock,
    Config,
    ConfigError,
    config_path,
    instance_lock,
    load_config,
    prepare_data_dir,
    reserved_psks,
    server_secret,
    superadmin_token,
)
from .protocol import CapacityError, b64
from .server import Runtime, create_app
from .storage import (
    ClientAlreadyExists,
    ClientCreate,
    ClientHasActiveTasks,
    Repository,
    check_credentials,
)


def listen_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a port number, got {value!r}") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port must be between 1 and 65535, got {port}")
    return port


def listen_address_error(host: str, port: int) -> ConfigError:
    return ConfigError(
        f"listen address {host}:{port} is already in use; "
        "change server.port in config.yaml (or pass serve --port), "
    )


class GracefulServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, app: FastAPI):
        super().__init__(config)
        self.app = app

    def handle_exit(self, sig: int, frame: FrameType | None) -> None:
        runtime: Runtime | None = getattr(self.app.state, "runtime", None)
        if runtime is not None:
            runtime.stop.set()
        super().handle_exit(sig, frame)


async def add_client(config: Config, client: ClientCreate) -> bytes:
    directory = prepare_data_dir(config.server.data_dir)
    try:
        with instance_lock(directory):
            token = superadmin_token(config.superadmin)
            secret = server_secret(Path(config.server.server_secret_file))
            repo = await Repository.open(
                directory / "aegiswol.sqlite3", config.server, Clock(), reserved_psks(token, secret)
            )
            try:
                return await repo.register_client(client)
            finally:
                await repo.connection.close()
    except ClientAlreadyExists:
        raise ConfigError("client already exists") from None
    except ClientHasActiveTasks:
        raise ConfigError("wait for this client's previous tasks to expire") from None
    except CapacityError as exc:
        raise ConfigError(f"client registry unavailable: {exc.reason}") from None
    except sqlite3.Error:
        raise ConfigError("cannot update the SQLite client registry") from None


def main() -> int:
    parser = argparse.ArgumentParser(prog="aegiswol")
    parser.add_argument("--version", action="version", version=version_line())
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="Show the installed version and build identity")
    serve = commands.add_parser("serve")
    serve.add_argument(
        "--port",
        type=listen_port,
        help="Override server.port when the default is occupied by another service",
    )
    commands.add_parser("check-config")
    commands.add_parser("keygen")
    commands.add_parser("gen-superadmin-token")
    add = commands.add_parser("addclient")
    add.add_argument("--name", required=True)
    add.add_argument("--description", default="")
    args = parser.parse_args()
    if args.command == "version":
        print(version_line())
        return 0
    if args.command == "keygen":
        print(b64(secrets.token_bytes(32)))
        return 0
    if args.command == "gen-superadmin-token":
        print(secrets.token_hex(32))
        return 0
    path = config_path()
    try:
        config = load_config(path)
        if args.command == "addclient":
            client = ClientCreate(client_id=args.name, description=args.description)
            key = b64(asyncio.run(add_client(config, client)))
            print(
                f"Save to your client immediately, this will be shown only once:\n"
                f"client_id={client.client_id}\npsk={key}"
            )
            return 0

        if args.command == "serve" and args.port is not None:
            config.server.port = args.port
        if args.command == "check-config":
            Clock()
            data = prepare_data_dir(config.server.data_dir)
            if not os.access(data, os.W_OK | os.X_OK):
                raise ConfigError(f"data_dir not writable: {data}")
            token = superadmin_token(config.superadmin)
            secret = server_secret(Path(config.server.server_secret_file))
            asyncio.run(check_credentials(data / "aegiswol.sqlite3", reserved_psks(token, secret)))
            print("configuration valid")
            return 0

        logging.basicConfig(
            level=config.server.log_level, format="%(asctime)s %(levelname)s %(message)s"
        )
        logging.info("%s", version_line())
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
        try:
            runner.run()
        except SystemExit as exit_status:
            # uvicorn converts a bind failure into sys.exit(1). Keep the
            # instance-lock error from process startup ahead of this one.
            if exit_status.code == 1 and not runner.started:
                raise listen_address_error(config.server.bind_host, config.server.port) from None
            raise
        return 0 if runner.started else 1
    except (ConfigError, OSError):
        print(f"configuration or startup error: {sys.exc_info()[1]}", file=sys.stderr)
    except ValueError:
        print("invalid command configuration", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
