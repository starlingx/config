# vim: tabstop=4 shiftwidth=4 softtabstop=4
#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import json

from sqlalchemy import Boolean, Column, MetaData, Table
from sqlalchemy import true


def upgrade(migrate_engine):
    meta = MetaData()
    meta.bind = migrate_engine

    i_node = Table('i_node', meta, autoload=True)
    if 'numa_node_active' not in i_node.c:
        # server_default fills existing rows and any insert that omits the
        # column (e.g. N-1 code during upgrade/rollback); NULL cannot occur.
        i_node.create_column(Column('numa_node_active', Boolean, nullable=False,
                                    server_default=true()))

    # Backfill numa_node_active from capabilities JSON for legacy rows.
    # Rows with no is_active key in capabilities predate the field entirely
    # and are treated as active.
    conn = migrate_engine.connect()
    rows = conn.execute(i_node.select()).fetchall()
    for row in rows:
        caps = row['capabilities']
        caps_dict = {}
        if caps:
            try:
                caps_dict = json.loads(caps)
            except (ValueError, TypeError):
                pass
        conn.execute(
            i_node.update()
            .where(i_node.c.id == row['id'])
            .values(numa_node_active=caps_dict.get('is_active', True))
        )
    conn.close()


def downgrade(migrate_engine):
    # Downgrade is unsupported in this release.
    raise NotImplementedError('SysInv database downgrade is unsupported.')
