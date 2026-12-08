#
# SPDX-License-Identifier: Apache-2.0
#

import mock

from sysinv.common import constants
from sysinv.puppet import ldap as puppet_ldap
from sysinv.tests.db import base as dbbase

SERVER_ID = 'platform::ldap::params::server_id'
PROVIDER_URI = 'platform::ldap::params::provider_uri'
BIND_ANONYMOUS = 'platform::ldap::params::bind_anonymous'
SERVER_HOST = 'platform::ldap::params::ldapserver_host'


class LdapMultiplexHostConfigTestCase(dbbase.DbTestCase):
    """LDAP hieradata handed to each controller on a multiplex system.

    The LDAP server runs on controller-0 and controller-1 only; controller-2
    and up are clients of the floating address.
    """

    def _config(self, hostname, unit_number, system_mode):
        plugin = puppet_ldap.LdapPuppet(mock.Mock())
        plugin._distributed_cloud_role = lambda: None
        plugin._region_config = lambda: False
        plugin._get_system = lambda: mock.Mock(system_mode=system_mode)
        host = mock.Mock(hostname=hostname,
                         personality=constants.CONTROLLER,
                         unit_number=unit_number)
        return plugin.get_host_config(host)

    def test_sm_pair_carries_a_server_id_and_a_provider(self):
        mx = constants.SYSTEM_MODE_MULTIPLEX
        c0 = self._config('controller-0', 0, mx)
        c1 = self._config('controller-1', 1, mx)
        self.assertEqual('001', c0[SERVER_ID])
        self.assertEqual('002', c1[SERVER_ID])
        self.assertEqual('ldaps://controller-1', c0[PROVIDER_URI])
        self.assertEqual('ldaps://controller-0', c1[PROVIDER_URI])
        self.assertFalse(c0[BIND_ANONYMOUS])

    def test_controller_past_the_pair_has_no_server_id(self):
        for unit in (2, 3, 7, 12):
            config = self._config('controller-%d' % unit, unit,
                                  constants.SYSTEM_MODE_MULTIPLEX)
            self.assertNotIn(SERVER_ID, config)
            self.assertNotIn(PROVIDER_URI, config)

    def test_controller_past_the_pair_is_a_client_of_the_floating_address(
            self):
        config = self._config('controller-2', 2,
                              constants.SYSTEM_MODE_MULTIPLEX)
        self.assertEqual(constants.CONTROLLER, config[SERVER_HOST])
        self.assertTrue(config[BIND_ANONYMOUS])
        self.assertFalse(
            config['platform::ldap::params::ldapserver_remote'])

    def test_unit_number_decides_not_the_host_name(self):
        # The recorded unit number is authoritative once it is set.
        config = self._config('controller-5', 5,
                              constants.SYSTEM_MODE_MULTIPLEX)
        self.assertNotIn(SERVER_ID, config)
