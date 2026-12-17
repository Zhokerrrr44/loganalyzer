"""Фабрика застосунку FastAPI."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from loganalyzer import __version__
from loganalyzer.api.errors import install_error_handlers
from loganalyzer.api.middleware import RequestIdMiddleware
from loganalyzer.api.routes import (
    auth,
    incidents,
    logfiles,
    requests,
    rules,
    stats,
    tags,
)
from loganalyzer.api.schemas import HealthOut
from loganalyzer.bootstrap import Container, build_container
from loganalyzer.config import get_settings
from loganalyzer.logging_setup import configure_logging

DESCRIPTION = """
Аналізатор логів вебсервера: завантаження файлів access.log (combined format),
перегляд запитів із серверною фільтрацією, правила виявлення аномалій,
журнал інцидентів та аналітика.

Помилки повертаються у форматі **application/problem+json** (RFC 9457).
Кожна відповідь містить заголовок **X-Request-ID**.
"""


def create_app(container: Container | None = None) -> FastAPI:
    if container is None:
        settings = get_settings()
        configure_logging(settings.log_level)
        container = build_container(settings)

    app = FastAPI(
        title="Log Analyzer API",
        version=__version__,
        description=DESCRIPTION,
        contact={"name": "Ніколенко Є.О., КН-4.01"},
    )
    app.state.container = container
    app.add_middleware(RequestIdMiddleware)
    install_error_handlers(app)
    for module in (auth, logfiles, requests, rules, incidents, tags, stats):
        app.include_router(module.router)

    @app.get(
        "/healthz",
        response_model=HealthOut,
        tags=["health"],
        summary="Перевірка працездатності",
        responses={
            503: {"model": HealthOut, "description": "База даних недоступна"}
        },
    )
    def healthz() -> JSONResponse:
        """Перевірка працездатності: процес відповідає, БД доступна."""
        ok = container.db_ok()
        body = HealthOut(
            status="ok" if ok else "degraded",
            database="ok" if ok else "unavailable",
            version=__version__,
        )
        return JSONResponse(body.model_dump(), status_code=200 if ok else 503)

    return app
