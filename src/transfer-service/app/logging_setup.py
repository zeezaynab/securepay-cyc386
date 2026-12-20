"""Structured JSON logging. One JSON object per line on stdout.

The field names here are a contract with P2 (ML features) and P4 (QRadar/Loki parsing).
See docs/logging-format.md before renaming anything.
"""
import json
import logging
import sys
from datetime import datetime, timezone

_SERVICE = "transfer-service"
_logger = logging.getLogger("securepay")

# never let these reach a log line
_REDACT = {"authorization", "password", "token", "access_token", "refresh_token", "secret"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "service": _SERVICE,
            "event": getattr(record, "event", "log"),
        }
        fields = getattr(record, "fields", {}) or {}
        for k, v in fields.items():
            payload[k] = "[REDACTED]" if k.lower() in _REDACT else v
        if record.getMessage() and record.getMessage() != payload["event"]:
            payload["msg"] = record.getMessage()
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None
            payload["stack"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=True)


def setup_logging(service: str, level: str = "INFO") -> None:
    global _SERVICE
    _SERVICE = service
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    # uvicorn's own access log is replaced by our http_request event
    logging.getLogger("uvicorn.access").disabled = True


def log_event(event: str, level: int = logging.INFO, exc_info=None, **fields) -> None:
    _logger.log(level, event, extra={"event": event, "fields": fields}, exc_info=exc_info)
