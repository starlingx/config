#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""add numa_node_active to i_node

Revision ID: ff5aae922c1b
Revises: feca3165b46b
Create Date: 2026-11-23 16:00:00.000000

"""
import json
from typing import Sequence
from typing import Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'ff5aae922c1b'
down_revision: Union[str, None] = 'feca3165b46b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    columns = [c['name'] for c in inspector.get_columns('i_node')]

    # server_default fills existing rows and any insert that omits the
    # column (e.g. N-1 code during upgrade/rollback); NULL cannot occur.
    if 'numa_node_active' not in columns:
        op.add_column('i_node',
                      sa.Column('numa_node_active', sa.Boolean(),
                                nullable=False, server_default=sa.true()))

    # Backfill numa_node_active from the capabilities JSON is_active key.
    # Rows with no is_active key predate the field and are treated as active.
    meta = sa.MetaData()
    i_node = sa.Table('i_node', meta, autoload_with=connection)
    for row in connection.execute(i_node.select()).fetchall():
        caps_dict = {}
        if row.capabilities:
            try:
                caps_dict = json.loads(row.capabilities)
            except (ValueError, TypeError):
                pass
        connection.execute(
            i_node.update()
            .where(i_node.c.id == row.id)
            .values(numa_node_active=caps_dict.get('is_active', True)))


def downgrade() -> None:
    # Downgrade is unsupported in this release.
    raise NotImplementedError('SysInv database downgrade is unsupported.')
