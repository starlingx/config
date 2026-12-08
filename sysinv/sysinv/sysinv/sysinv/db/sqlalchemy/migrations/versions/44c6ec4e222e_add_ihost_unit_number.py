#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""add ihost unit number

Revision ID: 44c6ec4e222e
Revises: ff5aae922c1b
Create Date: 2026-10-31 17:30:00.000000

"""
from typing import Sequence
from typing import Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '44c6ec4e222e'
down_revision: Union[str, None] = 'ff5aae922c1b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Controller unit number (controller-N -> N), unique and immutable once
    # assigned. NULL for non-controllers.
    op.add_column('i_host', sa.Column('unit_number', sa.Integer()))

    # Populate it for controllers that already exist, so a system upgraded
    # from a release without the column has it set as well.
    i_host = sa.table('i_host',
                      sa.column('id', sa.Integer),
                      sa.column('hostname', sa.String),
                      sa.column('personality', sa.String),
                      sa.column('unit_number', sa.Integer))
    connection = op.get_bind()
    rows = connection.execute(
        sa.select(i_host.c.id, i_host.c.hostname).where(
            i_host.c.personality == 'controller')).fetchall()
    for host_id, hostname in rows:
        suffix = (hostname or '').rpartition('controller-')[2]
        if hostname and hostname.startswith('controller-') and \
                suffix.isdecimal():
            connection.execute(
                i_host.update().where(i_host.c.id == host_id).values(
                    unit_number=int(suffix)))

    op.create_unique_constraint('u_ihost_unit_number', 'i_host',
                                ['unit_number'])


def downgrade() -> None:
    op.drop_constraint('u_ihost_unit_number', 'i_host', type_='unique')
    op.drop_column('i_host', 'unit_number')
