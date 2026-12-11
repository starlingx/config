#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from sysinv.common import constants
from sysinv.puppet import ovs
from sysinv.tests.db import base as dbbase
from sysinv.tests.db import utils as dbutils
from sysinv.tests.puppet import base


class OVSPuppetSocketMemTestCase(base.PuppetTestCaseMixin,
                                 dbbase.BaseHostTestCase):
    """Validate the positional vswitch::dpdk::socket_mem ordering."""

    def setUp(self):
        super(OVSPuppetSocketMemTestCase, self).setUp()
        # numa_nodes=0: the test creates its own inode/imemory rows so it
        # controls the primary-key order of the imemory table.
        self.host = self._create_test_host(constants.WORKER, numa_nodes=0)
        self.ovs_puppet = ovs.OVSPuppet(self.operator)

    def _create_node_memory(self, numa_node, size_mib, pages):
        node = self.dbapi.inode_create(
            self.host.id,
            dbutils.get_test_node(numa_node=numa_node,
                                  forihostid=self.host.id))
        self.dbapi.imemory_create(
            self.host.id,
            dbutils.get_test_imemory(forinodeid=node.id,
                                     vswitch_hugepages_size_mib=size_mib,
                                     vswitch_hugepages_reqd=None,
                                     vswitch_hugepages_nr=pages))

    def test_socket_mem_follows_numa_node_order(self):
        """Entry i of socket_mem carries NUMA node i's size_mib x pages.

        The NUMA node 1 row is created before the NUMA node 0 row, so the
        primary-key order of the imemory rows is the reverse of the node
        order. The per-node products differ so a wrong order is visible.
        """
        # id order: node 1 first, node 0 second
        self._create_node_memory(numa_node=1, size_mib=2, pages=256)  # 512
        self._create_node_memory(numa_node=0, size_mib=2, pages=512)  # 1024

        config = self.ovs_puppet._get_memory_config(self.host)

        socket_mem = str(config['vswitch::dpdk::socket_mem']).split(',')
        self.assertEqual(2, len(socket_mem))
        self.assertEqual(['1024', '512'], socket_mem)


HUGEPAGE_DIR = 'platform::vswitch::params::hugepage_dir'


class OVSPuppetHugepageDirTestCase(base.PuppetTestCaseMixin,
                                   dbbase.BaseHostTestCase):
    """Validate the host-level hugepage_dir collapsed over NUMA nodes.

    hugepage_dir is a single value for the host. The 2M directory is
    emitted only when every node that reserves vswitch pages uses 2M
    pages; otherwise the key is omitted and the 1G default applies.
    """

    def setUp(self):
        super(OVSPuppetHugepageDirTestCase, self).setUp()
        # numa_nodes=0: the test creates its own inode/imemory rows.
        self.host = self._create_test_host(constants.WORKER, numa_nodes=0)
        self.ovs_puppet = ovs.OVSPuppet(self.operator)

    def _create_node_memory(self, numa_node, size_mib, pages):
        node = self.dbapi.inode_create(
            self.host.id,
            dbutils.get_test_node(numa_node=numa_node,
                                  forihostid=self.host.id))
        return self.dbapi.imemory_create(
            self.host.id,
            dbutils.get_test_imemory(forinodeid=node.id,
                                     vswitch_hugepages_size_mib=size_mib,
                                     vswitch_hugepages_reqd=None,
                                     vswitch_hugepages_nr=pages))

    def _set_node_memory(self, memory, size_mib, pages):
        self.dbapi.imemory_update(
            memory.uuid,
            {'vswitch_hugepages_size_mib': size_mib,
             'vswitch_hugepages_nr': pages})

    def _get_hugepage_dir(self):
        config = self.ovs_puppet._get_memory_config(self.host)
        return config.get(HUGEPAGE_DIR)

    def test_hugepage_dir_heterogeneous_sizes(self):
        """Mixed 2M and 1G nodes give the 1G default in any arrangement.

        In the first arrangement the 2M node is the highest NUMA node,
        which is the row the old last-row code used, so that code emitted
        the 2M directory. Swapping the page sizes between the nodes must
        not change the collapsed value.
        """
        mem0 = self._create_node_memory(numa_node=0,
                                        size_mib=constants.MIB_1G, pages=1)
        mem1 = self._create_node_memory(numa_node=1,
                                        size_mib=constants.MIB_2M, pages=512)
        first = self._get_hugepage_dir()

        self._set_node_memory(mem0, size_mib=constants.MIB_2M, pages=512)
        self._set_node_memory(mem1, size_mib=constants.MIB_1G, pages=1)
        second = self._get_hugepage_dir()

        self.assertIsNone(first)
        self.assertEqual(first, second)

    def test_hugepage_dir_homogeneous_2m(self):
        """All nodes on 2M pages give the 2M directory."""
        self._create_node_memory(numa_node=0,
                                 size_mib=constants.MIB_2M, pages=512)
        self._create_node_memory(numa_node=1,
                                 size_mib=constants.MIB_2M, pages=256)

        self.assertEqual('/mnt/huge-2048kB', self._get_hugepage_dir())

    def test_hugepage_dir_homogeneous_1g(self):
        """All nodes on 1G pages leave hugepage_dir at the 1G default."""
        self._create_node_memory(numa_node=0,
                                 size_mib=constants.MIB_1G, pages=2)
        self._create_node_memory(numa_node=1,
                                 size_mib=constants.MIB_1G, pages=1)

        self.assertIsNone(self._get_hugepage_dir())
