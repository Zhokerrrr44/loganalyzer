"""Початкова схема: користувачі, файли, запити, правила, теги, інциденти

Revision ID: 0001
Revises:
Create Date: 2026-11-02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from loganalyzer.storage.orm import UtcDateTime

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BigId = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("password_hash", sa.String(200), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("created_at", UtcDateTime(), nullable=False),
        sa.CheckConstraint("role IN ('user', 'admin')", name="ck_users_role"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_table(
        "log_files",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "owner_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("stored_path", sa.String(500), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("lines_processed", sa.Integer(), nullable=False),
        sa.Column("lines_rejected", sa.Integer(), nullable=False),
        sa.Column("error", sa.String(200)),
        sa.Column("uploaded_at", UtcDateTime(), nullable=False),
        sa.Column("processed_at", UtcDateTime()),
        sa.UniqueConstraint(
            "owner_id", "checksum", name="uq_log_files_owner_checksum"
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'processed', 'failed')",
            name="ck_log_files_status",
        ),
        sa.CheckConstraint(
            "lines_rejected <= lines_processed",
            name="ck_log_files_rejected_le_processed",
        ),
    )
    op.create_index("ix_log_files_owner_id", "log_files", ["owner_id"])
    op.create_table(
        "requests",
        sa.Column("id", BigId, primary_key=True, autoincrement=True),
        sa.Column(
            "logfile_id",
            sa.Integer(),
            sa.ForeignKey("log_files.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ts", UtcDateTime(), nullable=False),
        sa.Column("ip", sa.String(45), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(2048), nullable=False),
        sa.Column("status", sa.SmallInteger(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("duration_ms", sa.Float()),
        sa.Column("user_agent", sa.String(512), nullable=False),
        sa.CheckConstraint(
            "status BETWEEN 100 AND 599", name="ck_requests_status_range"
        ),
    )
    op.create_table(
        "tags",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(32), nullable=False),
        sa.Column("description", sa.String(200), nullable=False),
        sa.UniqueConstraint("name", name="uq_tags_name"),
    )
    op.create_table(
        "rules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "owner_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("threshold", sa.Integer(), nullable=False),
        sa.Column("window_s", sa.Integer(), nullable=False),
        sa.Column("slow_ms", sa.Integer()),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", UtcDateTime(), nullable=False),
        sa.UniqueConstraint("owner_id", "name", name="uq_rules_owner_name"),
        sa.CheckConstraint(
            "threshold >= 1", name="ck_rules_threshold_positive"
        ),
        sa.CheckConstraint(
            "window_s BETWEEN 10 AND 86400", name="ck_rules_window_range"
        ),
        sa.CheckConstraint(
            "kind IN ('server_errors', 'client_errors', 'ip_burst', 'slow_requests')",
            name="ck_rules_kind",
        ),
    )
    op.create_index("ix_rules_owner_id", "rules", ["owner_id"])
    op.create_table(
        "rule_tags",
        sa.Column(
            "rule_id",
            sa.Integer(),
            sa.ForeignKey("rules.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "tag_id",
            sa.Integer(),
            sa.ForeignKey("tags.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "rule_id",
            sa.Integer(),
            sa.ForeignKey("rules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "logfile_id",
            sa.Integer(),
            sa.ForeignKey("log_files.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("window_start", UtcDateTime(), nullable=False),
        sa.Column("window_end", UtcDateTime(), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("opened_at", UtcDateTime(), nullable=False),
        sa.Column("closed_at", UtcDateTime()),
        sa.Column("close_reason", sa.String(500)),
        sa.Column(
            "closed_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.UniqueConstraint(
            "rule_id",
            "logfile_id",
            "window_start",
            "key",
            name="uq_incidents_window",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'closed')", name="ck_incidents_status"
        ),
        sa.CheckConstraint(
            "(status = 'open' AND closed_at IS NULL) OR "
            "(status = 'closed' AND closed_at IS NOT NULL AND close_reason IS NOT NULL)",
            name="ck_incidents_closed_consistency",
        ),
    )
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_rule_id", "incidents", ["rule_id"])
    op.create_index("ix_incidents_logfile_id", "incidents", ["logfile_id"])


def downgrade() -> None:
    op.drop_table("incidents")
    op.drop_table("rule_tags")
    op.drop_table("rules")
    op.drop_table("tags")
    op.drop_table("requests")
    op.drop_table("log_files")
    op.drop_table("users")
