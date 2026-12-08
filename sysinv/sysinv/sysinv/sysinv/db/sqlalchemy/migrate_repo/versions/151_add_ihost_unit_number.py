# vim: tabstop=4 shiftwidth=4 softtabstop=4
#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from sqlalchemy import Column, Index, MetaData, Integer, Table


def upgrade(migrate_engine):
    meta = MetaData()
    meta.bind = migrate_engine

    # Controller unit number (controller-N -> N), unique and immutable once
    # assigned. NULL for non-controllers.
    i_host = Table('i_host', meta, autoload=True)
    i_host.create_column(Column('unit_number', Integer))

    # Populate it for controllers that already exist.
    rows = migrate_engine.execute(
        i_host.select().where(i_host.c.personality == 'controller'))
    for row in rows:
        hostname = row['hostname'] or ''
        suffix = hostname.rpartition('controller-')[2]
        if hostname.startswith('controller-') and suffix.isdecimal():
            migrate_engine.execute(
                i_host.update().where(i_host.c.id == row['id']).values(
                    unit_number=int(suffix)))

    Index('u_ihost_unit_number', i_host.c.unit_number,
          unique=True).create(migrate_engine)


def downgrade(migrate_engine):
    # Downgrade is unsupported in this release.
    raise NotImplementedError('SysInv database downgrade is unsupported.')
