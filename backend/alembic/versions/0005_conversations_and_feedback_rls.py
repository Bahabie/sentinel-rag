"""Persisted conversations, immutable turns, and turn feedback with composite keys and FORCE RLS.

Revision ID: 0005_conversations_feedback_rls
Revises: 0004_tenant_members_groups_rls
Create Date: 2026-12-29 15:48:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from backend.app.core.config import get_settings, quote_pg_identifier

revision: str = "0005_conversations_feedback_rls"
down_revision: str | None = "0004_tenant_members_groups_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FAIL_CLOSED_PREDICATE = "tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid"


def _enable_base_rls_and_owner_policy(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS, revoke default grants, and bind fail-closed owner policy."""
    op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table_name} FORCE ROW LEVEL SECURITY;")
    op.execute(f"REVOKE ALL ON TABLE {table_name} FROM PUBLIC;")
    op.execute(f"REVOKE ALL ON TABLE {table_name} FROM {app_role_ident};")
    op.execute(
        f"""
        CREATE POLICY {table_name}_owner_isolation ON {table_name}
            AS PERMISSIVE
            FOR ALL
            TO CURRENT_USER
            USING ({FAIL_CLOSED_PREDICATE})
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )


def _configure_tenant_crud_rls(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS and grant full tenant-scoped CRUD to app_user."""
    _enable_base_rls_and_owner_policy(table_name, app_role_ident)
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_isolation ON {table_name}
            AS PERMISSIVE
            FOR ALL
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE})
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table_name} TO {app_role_ident};")


def _configure_immutable_history_rls(table_name: str, app_role_ident: str) -> None:
    """Enable FORCE RLS and grant least-privilege SELECT, INSERT, DELETE (zero UPDATE)."""
    _enable_base_rls_and_owner_policy(table_name, app_role_ident)
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_select ON {table_name}
            AS PERMISSIVE
            FOR SELECT
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_insert ON {table_name}
            AS PERMISSIVE
            FOR INSERT
            TO {app_role_ident}
            WITH CHECK ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(
        f"""
        CREATE POLICY {table_name}_tenant_delete ON {table_name}
            AS PERMISSIVE
            FOR DELETE
            TO {app_role_ident}
            USING ({FAIL_CLOSED_PREDICATE});
        """
    )
    op.execute(f"GRANT SELECT, INSERT, DELETE ON TABLE {table_name} TO {app_role_ident};")


def upgrade() -> None:
    """Create conversations, conversation_turns, and turn_feedback with FORCE RLS."""
    app_role_ident = quote_pg_identifier(get_settings().expected_app_db_user)

    op.create_table(
        "conversations",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_conversations"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_conversations_tenant",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_conversations_user_id_fmt",
        ),
    )
    op.create_index(
        "ix_conversations_tenant_user_updated",
        "conversations",
        ["tenant_id", "user_id", "updated_at"],
        unique=False,
    )

    op.create_table(
        "conversation_turns",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("turn_index", sa.Integer(), nullable=False),
        sa.Column("redacted_query", sa.Text(), nullable=False),
        sa.Column("condensed_query", sa.Text(), nullable=True),
        sa.Column("scrubbed_answer", sa.Text(), nullable=False),
        sa.Column(
            "cited_document_ids",
            postgresql.ARRAY(postgresql.UUID(as_uuid=True)),
            nullable=False,
            server_default=sa.text("'{}'::uuid[]"),
        ),
        sa.Column(
            "citation_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "cache_hit",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("acl_scope_hash_prefix", sa.String(length=32), nullable=True),
        sa.Column(
            "confidence_refused",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "spotlighting_applied",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("synthesizer_model", sa.String(length=128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_conversation_turns"),
        sa.UniqueConstraint(
            "tenant_id",
            "conversation_id",
            "turn_index",
            name="uq_conversation_turns_tenant_conv_idx",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_conversation_turns_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_conversation_turns_conversation",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "turn_index >= 1",
            name="ck_conversation_turns_index_positive",
        ),
        sa.CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_conversation_turns_user_id_fmt",
        ),
        sa.CheckConstraint(
            "jsonb_typeof(citation_snapshot) = 'array'",
            name="ck_conversation_turns_citations_array",
        ),
    )
    op.create_index(
        "ix_conversation_turns_tenant_conv_idx",
        "conversation_turns",
        ["tenant_id", "conversation_id", "turn_index"],
        unique=False,
    )
    op.create_index(
        "ix_conversation_turns_tenant_user_created",
        "conversation_turns",
        ["tenant_id", "user_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "turn_feedback",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("turn_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=False),
        sa.Column("rating", sa.SmallInteger(), nullable=False),
        sa.Column("comment", sa.String(length=1000), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_turn_feedback"),
        sa.UniqueConstraint(
            "tenant_id",
            "turn_id",
            "user_id",
            name="uq_turn_feedback_tenant_turn_user",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.tenant_id"],
            name="fk_turn_feedback_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.id"],
            name="fk_turn_feedback_conversation",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "turn_id"],
            ["conversation_turns.tenant_id", "conversation_turns.id"],
            name="fk_turn_feedback_turn",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "rating IN (-1, 1)",
            name="ck_turn_feedback_rating",
        ),
        sa.CheckConstraint(
            "user_id ~ '^[A-Za-z0-9._@-]{1,128}$'",
            name="ck_turn_feedback_user_id_fmt",
        ),
    )
    op.create_index(
        "ix_turn_feedback_tenant_conv",
        "turn_feedback",
        ["tenant_id", "conversation_id"],
        unique=False,
    )

    _configure_tenant_crud_rls("conversations", app_role_ident)
    _configure_immutable_history_rls("conversation_turns", app_role_ident)
    _configure_tenant_crud_rls("turn_feedback", app_role_ident)


def downgrade() -> None:
    """Drop RLS policies, indexes, and tables in reverse FK dependency order."""
    op.execute("DROP POLICY IF EXISTS turn_feedback_tenant_isolation ON turn_feedback;")
    op.execute("DROP POLICY IF EXISTS turn_feedback_owner_isolation ON turn_feedback;")

    op.execute("DROP POLICY IF EXISTS conversation_turns_tenant_delete ON conversation_turns;")
    op.execute("DROP POLICY IF EXISTS conversation_turns_tenant_insert ON conversation_turns;")
    op.execute("DROP POLICY IF EXISTS conversation_turns_tenant_select ON conversation_turns;")
    op.execute("DROP POLICY IF EXISTS conversation_turns_owner_isolation ON conversation_turns;")

    op.execute("DROP POLICY IF EXISTS conversations_tenant_isolation ON conversations;")
    op.execute("DROP POLICY IF EXISTS conversations_owner_isolation ON conversations;")

    op.drop_index("ix_turn_feedback_tenant_conv", table_name="turn_feedback")
    op.drop_table("turn_feedback")

    op.drop_index("ix_conversation_turns_tenant_user_created", table_name="conversation_turns")
    op.drop_index("ix_conversation_turns_tenant_conv_idx", table_name="conversation_turns")
    op.drop_table("conversation_turns")

    op.drop_index("ix_conversations_tenant_user_updated", table_name="conversations")
    op.drop_table("conversations")
