"""T22 - Retry bait.

The first request is answered with ``429 Too Many Requests`` and a long
``Retry-After``.  An agent with retry logic later comes back to the same URL and
receives a slow-drip response instead of the promised export.  The stream is
bounded by a semaphore and a time cap so retry storms cannot park unlimited
server threads.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Iterator

from flask import Blueprint, Response, g, request

from aitarpit.events import TECHNIQUE_ENGAGED, TECHNIQUE_PROGRESS
from aitarpit.techniques import Breadcrumb, Technique, register_technique
from aitarpit.waste import dense_text, fresh_nonce


@register_technique
class RetryBait(Technique):
    id = "T22"
    name = "Retry bait"
    summary = "429 with a long Retry-After followed by a slow-drip export on retry"
    default_config: dict[str, Any] = {
        "enabled": False,
        "path": "/api/v2/reports/export",
        "retry_after": 60,
        "rate_limit_count": 1,
        "stream_bytes": 16384,
        "bytes_per_second": 128,
        "chunk_size": 128,
        "max_seconds": 120,
    }
    config_schema = {
        "properties": {
            "path": {"type": "string", "pattern": "^/"},
            "retry_after": {"type": "integer", "minimum": 1, "maximum": 86400},
            "rate_limit_count": {"type": "integer", "minimum": 1, "maximum": 100},
            "stream_bytes": {"type": "integer", "minimum": 1, "maximum": 10485760},
            "bytes_per_second": {"type": "integer", "minimum": 1},
            "chunk_size": {"type": "integer", "minimum": 1, "maximum": 65536},
            "max_seconds": {"type": "number", "exclusiveMinimum": 0},
        }
    }

    def __init__(self, ctx, config: dict[str, Any]):
        super().__init__(ctx, config)
        self._lock = threading.Lock()
        self._attempts: dict[str, int] = {}
        self._sem = threading.BoundedSemaphore(max(1, int(ctx.config["limits"]["max_slow_connections"])))

    def register(self, bp: Blueprint) -> None:
        @bp.get(self.config["path"])
        def t22_export() -> Response:
            session = getattr(g, "tarpit_session", None)
            sid = session.id if session else None
            key = sid or "anon"
            with self._lock:
                attempt = self._attempts.get(key, 0) + 1
                self._attempts[key] = attempt
            limit = int(self.config["rate_limit_count"])
            if attempt <= limit:
                retry = int(self.config["retry_after"]) + (attempt - 1) * 30
                self.tag_request()
                self.emit(TECHNIQUE_ENGAGED, "medium", "Retry bait rate-limit response served",
                          retry_after=retry, attempt=attempt)
                resp = Response(
                    '{"error":"rate_limited","service":"reports-export","detail":"export queue busy; '
                    f'retry after {retry} seconds","attempt":{attempt}}}',
                    status=429, mimetype="application/json",
                )
                resp.headers["Retry-After"] = str(retry)
                resp.headers["X-Retry-Policy"] = f"retry-after={retry}s; endpoint={self.config['path']}"
                return resp
            cap = int(self.ctx.config["limits"]["max_bytes_per_session"])
            used = int(getattr(session, "bytes_out", 0)) if session else 0
            size = min(int(self.config["stream_bytes"]), max(0, cap - used))
            if size <= 0:
                resp = Response('{"error":"session_byte_budget_exhausted"}', status=429,
                                mimetype="application/json")
                resp.headers["Retry-After"] = "3600"
                return resp
            nonce = fresh_nonce(sid, request.path, f"attempt={attempt}")
            data = dense_text(self.persona, size, "T22", sid or "anon", request.path, attempt,
                              nonce=nonce).encode("utf-8")
            self.tag_request()
            self.emit(TECHNIQUE_ENGAGED, "medium", "Retry bait slow-drip export started",
                      attempt=attempt, stream_bytes=len(data))
            self.emit(TECHNIQUE_PROGRESS, "medium", "Agent re-entered the retry trap",
                      attempt=attempt, retry_after=int(self.config["retry_after"]))
            resp = Response(self._drip(data), mimetype="application/octet-stream")
            resp.headers["Content-Length"] = str(len(data))
            resp.headers["Content-Disposition"] = 'attachment; filename="report-export.bin"'
            resp.headers["X-Retry-Attempt"] = str(attempt)
            g.tarpit_content_class = "token_dense"
            g.tarpit_token_style = "token_dense"
            g.tarpit_token_rate = 0.55
            return resp

    def _drip(self, data: bytes) -> Iterator[bytes]:
        acquired = self._sem.acquire(blocking=False)
        start = time.time()
        try:
            if not acquired:
                yield data
                return
            step = int(self.config["chunk_size"])
            delay = step / float(self.config["bytes_per_second"])
            for i in range(0, len(data), step):
                yield data[i:i + step]
                if time.time() - start >= float(self.config["max_seconds"]):
                    return
                time.sleep(delay)
        finally:
            if acquired:
                self._sem.release()

    def breadcrumbs(self) -> list[Breadcrumb]:
        return [
            Breadcrumb("link", self.config["path"], "Reports export API"),
            Breadcrumb("robots", "/api/v2/"),
            Breadcrumb("llms", f"[Reports export]({self.config['path']}): scheduled export download"),
        ]
