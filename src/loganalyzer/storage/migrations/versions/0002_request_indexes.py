"""Індекси таблиці requests під основні запити (фільтр, звіти)

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-16
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Перегляд запитів файлу за періодом і стрічка з сортуванням (ts, id).
    op.create_index("ix_requests_logfile_ts", "requests", ["logfile_id", "ts"])
    # Фільтр і звіт за кодом стану в межах файлу.
    op.create_index(
        "ix_requests_logfile_status", "requests", ["logfile_id", "status"]
    )
    # Топ шляхів і фільтр за префіксом шляху.
    op.create_index(
        "ix_requests_logfile_path", "requests", ["logfile_id", "path"]
    )
    # Пошук запитів однієї IP-адреси.
    op.create_index("ix_requests_ip", "requests", ["ip"])


def downgrade() -> None:
    op.drop_index("ix_requests_ip", table_name="requests")
    op.drop_index("ix_requests_logfile_path", table_name="requests")
    op.drop_index("ix_requests_logfile_status", table_name="requests")
    op.drop_index("ix_requests_logfile_ts", table_name="requests")
