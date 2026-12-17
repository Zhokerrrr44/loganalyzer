"""Перетворення винятків на відповіді application/problem+json (RFC 9457)."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from loganalyzer.api.schemas import Problem
from loganalyzer.domain.errors import (
    AppError,
    AuthenticationError,
    ConflictError,
    InvalidInputError,
    NotFoundError,
    PayloadTooLargeError,
    PermissionDeniedError,
    SourceUnavailableError,
)
from loganalyzer.logging_setup import request_id_var

log = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"

STATUS_BY_ERROR: dict[type[AppError], int] = {
    AuthenticationError: 401,
    PermissionDeniedError: 403,
    NotFoundError: 404,
    ConflictError: 409,
    PayloadTooLargeError: 413,
    InvalidInputError: 422,
    SourceUnavailableError: 502,
}


def problem(
    status: int,
    code: str,
    title: str,
    detail: str,
    request: Request,
    *,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"/problems/{code}",
        "title": title,
        "status": status,
        "detail": detail,
        "instance": request.url.path,
        "request_id": request_id_var.get(),
        **extra,
    }
    return JSONResponse(
        jsonable_encoder(body),
        status_code=status,
        media_type=PROBLEM_JSON,
        headers=headers,
    )


def internal_error(request: Request) -> JSONResponse:
    """Відповідь 500 без трасування стека: деталі — лише в журналі за
    request_id.
    """
    log.exception("unhandled error")
    return problem(
        500,
        "internal-error",
        "Внутрішня помилка",
        "сталася непередбачена помилка; зверніться до підтримки з request_id",
        request,
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError) -> JSONResponse:
        status = next(
            (s for cls, s in STATUS_BY_ERROR.items() if isinstance(exc, cls)),
            500,
        )
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        return problem(
            status, exc.code, exc.title, exc.detail, request, headers=headers
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = [
            {
                "loc": list(e.get("loc", ())),
                "msg": e.get("msg", ""),
                "type": e.get("type", ""),
            }
            for e in exc.errors()
        ]
        return problem(
            422,
            "validation-error",
            "Помилка валідації",
            "вхідні дані не відповідають схемі",
            request,
            errors=errors,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = {404: "not-found", 405: "method-not-allowed"}.get(
            exc.status_code, "http-error"
        )
        return problem(
            exc.status_code, code, "Помилка HTTP", str(exc.detail), request
        )


type OpenApiResponses = dict[int | str, dict[str, Any]]


def responses(*codes: int, ok_200: str | None = None) -> OpenApiResponses:
    """Опис помилок для специфікації OpenAPI з прикладами."""
    examples = {
        401: (
            "unauthorized",
            "Потрібна автентифікація",
            "недійсний або прострочений токен",
        ),
        403: (
            "forbidden",
            "Недостатньо прав",
            "операція доступна лише адміністратору",
        ),
        404: ("not-found", "Ресурс не знайдено", "інцидент 42 не знайдено"),
        409: (
            "conflict",
            "Конфлікт стану ресурсу",
            "інцидент 42 вже закрито з іншою причиною",
        ),
        413: (
            "payload-too-large",
            "Файл перевищує допустимий розмір",
            "файл більший за 200 МБ",
        ),
        422: (
            "validation-error",
            "Помилка валідації",
            "вхідні дані не відповідають схемі",
        ),
        503: ("unavailable", "Сервіс недоступний", "база даних недоступна"),
    }
    out: OpenApiResponses = (
        {} if ok_200 is None else {200: {"description": ok_200}}
    )
    for c in codes:
        code, title, detail = examples[c]
        out[c] = {
            "model": Problem,
            "content": {
                PROBLEM_JSON: {
                    "example": {
                        "type": f"/problems/{code}",
                        "title": title,
                        "status": c,
                        "detail": detail,
                        "instance": "/api/v1/...",
                        "request_id": "3f2b9c1e6a7d4c0e",
                    }
                }
            },
        }
    return out
