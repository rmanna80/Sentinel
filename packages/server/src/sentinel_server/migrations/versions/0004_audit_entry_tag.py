"""audit entry authentication tag

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-03 02:00:00.000000

Adds ``audit_log.auth``: an HMAC written with each new audit row. Rows sealed before this migration have no
tag and do not need one (they are covered by the chain); rows written afterwards are only sealed if their tag
is valid.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('audit_log')}
    if 'auth' in columns:  # a database created directly from the models already has it
        return
    with op.batch_alter_table('audit_log', schema=None) as batch_op:
        batch_op.add_column(sa.Column('auth', sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('audit_log', schema=None) as batch_op:
        batch_op.drop_column('auth')
