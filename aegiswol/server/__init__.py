import asyncio
import hmac
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.exceptions import HTTPException
from starlette.responses import Response

from ..audit import audit, logger
from ..config import (
    Clock,
    config_path,
    instance_lock,
    load_config,
    prepare_data_dir,
    reserved_psks,
    server_secret,
    superadmin_token,
)
from ..storage import Repository
from .admin_api import router as admin_router
from .admin_api import superadmin_router
from .boundary import APIError, Boundary, http_error_response, response
from .client_api import router as client_router
from .runtime import Runtime

# hmac / instance_lock / prepare_data_dir 主要是为测试提供 monkeypatch 入口，
# 属于内部实现细节，不应被外部代码当作公共 API 依赖。
__all__ = ["Runtime", "create_app", "hmac", "instance_lock", "prepare_data_dir"]


def create_app(path: Path | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        selected = path or config_path()
        cfg = await asyncio.to_thread(load_config, selected)
        # 审计事件是 INFO 级且必须始终写出；log_level 只调节框架日志。
        # 不要因为 root logger 被设为 WARNING 而静默丢掉审计。
        logger.setLevel(logging.INFO)
        audit("configuration_loaded")
        clock = Clock()
        directory = await asyncio.to_thread(prepare_data_dir, cfg.server.data_dir)
        with instance_lock(directory):
            token = await asyncio.to_thread(superadmin_token, cfg.superadmin)
            secret = await asyncio.to_thread(server_secret, Path(cfg.server.server_secret_file))
            repo = await Repository.open(
                directory / "aegiswol.sqlite3", cfg.server, clock, reserved_psks(token, secret)
            )
            try:
                clients = await repo.all("SELECT id,psk,registration_id FROM clients")
                runtime = app.state.runtime = Runtime(
                    cfg.server, token, secret, clock, repo, clients
                )
                if cfg.server.allow_insecure_plain_http_debug:
                    logger.warning(
                        "allow_insecure_plain_http_debug is enabled; management API accepts plain HTTP"
                    )
                    audit("insecure_plain_http_debug_enabled", bind_host=cfg.server.bind_host)
                audit("startup", configured_clients=len(clients))
                maintenance = asyncio.create_task(runtime.maintain())
                try:
                    yield
                finally:
                    runtime.stop.set()
                    await maintenance
            finally:
                async with repo.lock:
                    await repo.connection.close()
                audit("shutdown")

    app = FastAPI(
        lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False
    )
    app.add_middleware(Boundary, owner=app)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> Response:
        return http_error_response(exc)

    @app.get("/healthz")
    async def health() -> Response:
        return response({"status": "ok"})

    @app.get("/readyz")
    async def ready(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        if runtime.stop.is_set():
            raise APIError(503, "shutting_down")
        runtime.clock.now()
        if not await runtime.repo.is_ready():
            raise APIError(503, "unavailable")
        return response({"status": "ok"})

    app.include_router(client_router)
    app.include_router(admin_router)
    app.include_router(superadmin_router)
    return app
