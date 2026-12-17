"""Автоматична перевірка напряму залежностей між шарами (аналіз імпортів через ast)."""

import ast
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[2] / "src" / "loganalyzer"

FORBIDDEN: dict[str, tuple[str, ...]] = {
    # Домен — чистий Python: жодних бібліотек доступу до даних, мережі чи сусідніх шарів.
    "domain": (
        "sqlalchemy",
        "alembic",
        "fastapi",
        "starlette",
        "httpx",
        "pydantic",
        "psycopg",
        "loganalyzer.services",
        "loganalyzer.storage",
        "loganalyzer.sources",
        "loganalyzer.api",
        "loganalyzer.cli",
    ),
    # Сервіси залежать лише від домену та власних протоколів.
    "services": (
        "sqlalchemy",
        "fastapi",
        "httpx",
        "psycopg",
        "loganalyzer.storage",
        "loganalyzer.sources",
        "loganalyzer.api",
        "loganalyzer.cli",
        "loganalyzer.bootstrap",
    ),
    # Адаптери не знають про інтерфейсний шар.
    "storage": (
        "fastapi",
        "loganalyzer.api",
        "loganalyzer.cli",
        "loganalyzer.sources",
    ),
    "sources": (
        "fastapi",
        "sqlalchemy",
        "loganalyzer.api",
        "loganalyzer.storage",
    ),
}


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


@pytest.mark.parametrize("layer", sorted(FORBIDDEN))
def test_layer_dependencies(layer: str) -> None:
    violations = []
    for file in (PKG / layer).rglob("*.py"):
        if "migrations" in file.parts:
            continue
        for name in _imports(file):
            if any(
                name == f or name.startswith(f + ".") for f in FORBIDDEN[layer]
            ):
                violations.append(f"{file.relative_to(PKG)} -> {name}")
    assert not violations, "\n".join(violations)
