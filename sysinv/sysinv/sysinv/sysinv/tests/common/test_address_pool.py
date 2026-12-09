#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""Tests for controller interface address assignment."""

import mock

from sysinv.common import address_pool
from sysinv.common import constants
from sysinv.tests import base


class ControllerInterfaceAddressTestCase(base.TestCase):
    """A controller's addresses come from the pool's dedicated fields only
    when it is one of the Service Manager pair; any other controller is
    allocated by name, as other hosts are.
    """

    def setUp(self):
        super(ControllerInterfaceAddressTestCase, self).setUp()
        self.dbapi = mock.Mock()
        self.dbapi.isystem_get_one.return_value = mock.Mock(
            system_mode=constants.SYSTEM_MODE_MULTIPLEX)
        self.network = mock.Mock(type=constants.NETWORK_TYPE_CLUSTER_HOST,
                                 pool_uuid='pool-uuid')
        self.addrpool = mock.Mock(uuid='pool-uuid')
        p = mock.patch.object(address_pool,
                              '_assign_addresses_to_non_controller_iface')
        self.mock_by_name = p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def _controller(hostname, unit):
        return mock.Mock(hostname=hostname, unit_number=unit,
                         personality=constants.CONTROLLER, uuid='host-uuid')

    def _assign(self, host):
        address_pool._assign_addresses_to_controller_iface(
            host, 'iface-id', self.network, [self.addrpool], self.dbapi)

    def test_controller_beyond_the_pair_is_allocated_by_name(self):
        host = self._controller('controller-2', 2)

        self._assign(host)

        self.mock_by_name.assert_called_once_with(
            host, 'iface-id', self.network, [self.addrpool], self.dbapi)
        self.dbapi.address_update.assert_not_called()

    def test_pair_controller_uses_the_dedicated_pool_field(self):
        host = self._controller('controller-1', 1)
        setattr(self.addrpool, address_pool.CONTROLLER1_ADDRESS_ID, 7)

        self._assign(host)

        self.mock_by_name.assert_not_called()
        self.dbapi.address_update.assert_called_once_with(
            7, {'interface_id': 'iface-id'})

    def test_hostname_without_a_pool_field_is_allocated_by_name(self):
        # A controller whose unit number cannot be derived is treated as
        # part of the pair, but its hostname has no dedicated pool field.
        host = self._controller('controller-x', None)

        self._assign(host)

        self.mock_by_name.assert_called_once_with(
            host, 'iface-id', self.network, [self.addrpool], self.dbapi)
        self.dbapi.address_update.assert_not_called()
