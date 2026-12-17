"""Наскрізний ідентифікатор запиту (X-Request-ID) і журнал доступу."""

from __future__ import annotations

import logging
import re
import time
import uuid

from starlette.middleware.base import (
    BaseHTTPMiddleware,
    RequestResponseEndpoint,
)
from starlette.requests import Request
from starlette.responses import Response

from loganalyzer.api.errors import internal_error
from loganalyzer.logging_setup import request_id_var

log = logging.getLogger("loganalyzer.access")

HEADER = "X-Request-ID"
_VALID = re.compile(r"^[A-Za-z0-9\-]{8,64}$")


class RequestIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        incoming = request.headers.get(HEADER, "")
        rid = incoming if _VALID.match(incoming) else uuid.uuid4().hex
        token = request_id_var.set(rid)
        started = time.perf_counter()
        try:
            try:
                response = await call_next(request)
            except (
                Exception
            ):  # непередбачена помилка: 500 без трасування стека
                response = internal_error(request)
            response.headers[HEADER] = rid
            log.info(
                "request completed",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": round(
                        (time.perf_counter() - started) * 1000, 2
                    ),
                },
            )
            return response
        finally:
            request_id_var.reset(token)
