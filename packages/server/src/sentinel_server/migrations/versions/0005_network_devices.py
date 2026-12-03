"""network devices seen in the neighbour table

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-03 12:00:00.000000

Adds ``network_devices``: one row per (observing computer, MAC address). Nothing existing is changed, so the
downgrade only removes the new table.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

import sentinel_server.models

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    if 'network_devices' in set(sa.inspect(op.get_bind()).get_table_names()):
        return  # a database created directly from the models already has it
    op.create_table('network_devices',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=False),
    sa.Column('mac', sa.String(length=17), nullable=False),
    sa.Column('ips', sa.JSON(), nullable=False),
    sa.Column('interface', sa.String(length=64), nullable=True),
    sa.Column('state', sa.String(length=32), nullable=True),
    sa.Column('is_gateway', sa.Boolean(), nullable=False),
    sa.Column('randomized', sa.Boolean(), nullable=False),
    sa.Column('in_baseline', sa.Boolean(), nullable=False),
    sa.Column('label', sa.String(length=120), nullable=True),
    sa.Column('trusted', sa.Boolean(), nullable=False),
    sa.Column('first_seen', sentinel_server.models.UTCDateTime(), nullable=False),
    sa.Column('last_seen', sentinel_server.models.UTCDateTime(), nullable=False),
    sa.Column('times_seen', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('device_id', 'mac')
    )
    with op.batch_alter_table('network_devices', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_network_devices_device_id'), ['device_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_network_devices_last_seen'), ['last_seen'], unique=False)


def downgrade() -> None:
    op.drop_table('network_devices')
