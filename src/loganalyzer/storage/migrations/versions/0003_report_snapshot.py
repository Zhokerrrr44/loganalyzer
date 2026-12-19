"""Матеріалізований звіт за файлом (log_files.report_json)

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Агрегати звіту обчислюються один раз після обробки файлу.
    with op.batch_alter_table("log_files") as batch:
        batch.add_column(sa.Column("report_json", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("log_files") as batch:
        batch.drop_column("report_json")
