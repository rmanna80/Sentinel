"""sensor status reported by Sentinel X

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-03 16:00:00.000000

Adds ``devices.sensor_status`` and ``devices.sensor_status_at``. Both are nullable; existing rows are untouched.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

import sentinel_server.models

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('devices')}
    with op.batch_alter_table('devices', schema=None) as batch_op:
        if 'sensor_status' not in columns:  # a database created directly from the models already has it
            batch_op.add_column(sa.Column('sensor_status', sa.JSON(), nullable=True))
        if 'sensor_status_at' not in columns:
            batch_op.add_column(sa.Column('sensor_status_at', sentinel_server.models.UTCDateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('devices', schema=None) as batch_op:
        batch_op.drop_column('sensor_status_at')
        batch_op.drop_column('sensor_status')
