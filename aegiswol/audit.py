import json
import logging
from contextvars import ContextVar
from typing import Any

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
logger = logging.getLogger("aegiswol")


def audit(event: str, **fields: Any) -> None:
    if identifier := request_id.get():
        fields["request_id"] = identifier
    logger.info(json.dumps({"event": event, **fields}, ensure_ascii=True, separators=(",", ":")))
