# vim: tabstop=4 shiftwidth=4 softtabstop=4
# -*- encoding: utf-8 -*-
#
#
# Copyright (c) 2013-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the API /ihosts/ methods.
"""
import datetime
import mock
import requests
import webtest.app
import wsme
from six.moves import http_client

from oslo_utils import uuidutils
from sysinv.common import constants
from sysinv.common import utils as cutils
from sysinv.common import device
from sysinv.common import helper
from sysinv.common import kubernetes
from sysinv.common.usm_service import UsmUpgrade

from cephclient import wrapper as ceph

from sysinv.api.controllers.v1 import host as host_controller
from sysinv.tests.api import base
from sysinv.tests.db import base as dbbase
from sysinv.tests.db import utils as dbutils


class FakeConductorAPI(object):

    def __init__(self, dbapi):
        self.dbapi = dbapi
        self.create_controller_filesystems = mock.MagicMock()
        self.configure_ihost = mock.MagicMock()
        self.unconfigure_ihost = mock.MagicMock()
        self.remove_host_config = mock.MagicMock()
        self.delete_barbican_secret = mock.MagicMock()
        self.iplatform_update_by_ihost = mock.MagicMock()
        self.evaluate_apps_reapply = mock.MagicMock()
        self.evaluate_app_reapply = mock.MagicMock()
        self.update_clock_synchronization_config = mock.MagicMock()
        self.store_default_config = mock.MagicMock()
        self.kube_upgrade_control_plane = mock.MagicMock()
        self.kube_upgrade_kubelet = mock.MagicMock()
        self.create_barbican_secret = mock.MagicMock()
        self.mtc_action_apps_semantic_checks = mock.MagicMock()
        self.update_host_max_cpu_mhz_configured = mock.MagicMock()

    def create_ihost(self, context, values):
        # Create the host in the DB as the code under test expects this
        ihost = self.dbapi.ihost_create(values)
        return ihost


class TestHost(base.FunctionalTest, dbbase.BaseHostTestCase):

    def setUp(self):
        super(TestHost, self).setUp()

        # Mock the conductor API
        self.fake_conductor_api = FakeConductorAPI(self.dbapi)
        p = mock.patch('sysinv.conductor.rpcapiproxy.ConductorAPI')
        self.mock_conductor_api = p.start()
        self.mock_conductor_api.return_value = self.fake_conductor_api
        self.addCleanup(p.stop)

        # Mock the maintenance API
        p = mock.patch('sysinv.api.controllers.v1.mtce_api.host_add')
        self.mock_mtce_api_host_add = p.start()
        self.mock_mtce_api_host_add.return_value = {'status': 'pass'}
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.api.controllers.v1.mtce_api.host_modify')
        self.mock_mtce_api_host_modify = p.start()
        self.mock_mtce_api_host_modify.return_value = {'status': 'pass'}
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.api.controllers.v1.mtce_api.host_delete')
        self.mock_mtce_api_host_delete = p.start()
        self.mock_mtce_api_host_delete.return_value = {'status': 'pass'}
        self.addCleanup(p.stop)

        # Mock the VIM API
        p = mock.patch('sysinv.api.controllers.v1.vim_api.vim_host_add')
        self.mock_vim_api_host_add = p.start()
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.api.controllers.v1.vim_api.vim_host_delete')
        self.mock_vim_api_host_delete = p.start()
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.api.controllers.v1.vim_api.vim_host_action')
        self.mock_vim_api_host_action = p.start()
        self.addCleanup(p.stop)

        # Mock the SM API
        p = mock.patch('sysinv.api.controllers.v1.sm_api.lock_pre_check')
        self.mock_sm_api_lock_pre_check = p.start()
        self.mock_sm_api_lock_pre_check.return_value = {'error_code': '0'}
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.api.controllers.v1.sm_api.swact_pre_check')
        self.mock_sm_api_swact_pre_check = p.start()
        self.mock_sm_api_swact_pre_check.return_value = {'error_code': '0'}
        self.addCleanup(p.stop)

        # Mock the USM API
        p = mock.patch('sysinv.common.usm_service.UsmHostUpgrade.get_by_hostname')
        self.mock_usm_service_get_by_hostname = p.start()
        self.mock_usm_service_get_by_hostname.return_value = None
        self.addCleanup(p.stop)
        p = mock.patch('tsconfig.tsconfig.SW_VERSION', "0.0")
        self.mock_tsconfig_sw_version = p.start()
        self.addCleanup(p.stop)

        # Behave as if the API is running on controller-0
        p = mock.patch('socket.gethostname')
        self.mock_socket_gethostname = p.start()
        self.mock_socket_gethostname.return_value = 'controller-0'
        self.addCleanup(p.stop)

        # Behave as if running on a virtual system
        p = mock.patch('sysinv.common.utils.is_virtual')
        self.mock_utils_is_virtual = p.start()
        self.mock_utils_is_virtual.return_value = True
        self.addCleanup(p.stop)

        # Mock cephclient API calls
        response = requests.Response()
        response.status_code = requests.codes.ok
        response.reason = "OK"

        p = mock.patch.object(ceph.CephWrapper, 'health')
        self.mock_ceph_health = p.start()
        output = {u'checks': {}, u'status': u'HEALTH_OK'}

        self.mock_ceph_health.return_value = response, dict(output=output)
        self.addCleanup(p.stop)

        p = mock.patch.object(ceph.CephWrapper, 'osd_tree')
        self.mock_ceph_osd_tree = p.start()
        output = \
            {u'nodes':
                 [{u'children': [-2], u'id': -1, u'name': u'storage-tier',
                   u'type': u'root'},
                  {u'children': [-3, -4], u'id': -2, u'name': u'group-0',
                   u'type': u'chassis'},
                  {u'children': [0], u'id': -4, u'name': u'controller-0',
                   u'type': u'host'},
                  {u'id': 0, u'name': u'osd.0', u'type': u'osd'},
                  {u'children': [1], u'id': -3, u'name': u'controller-1',
                   u'type': u'host'},
                  {u'id': 1, u'name': u'osd.1', u'type': u'osd'}]}

        self.mock_ceph_osd_tree.return_value = response, dict(output=output)
        self.addCleanup(p.stop)

    def _create_controller_0(self, subfunction=None, numa_nodes=1, **kw):
        return self._create_test_host(
            personality=constants.CONTROLLER,
            subfunction=subfunction,
            numa_nodes=numa_nodes,
            unit=0,
            **kw)

    def _create_controller_1(self, subfunction=None, numa_nodes=1, **kw):
        return self._create_test_host(
            personality=constants.CONTROLLER,
            subfunction=subfunction,
            numa_nodes=numa_nodes,
            unit=1,
            **kw)

    def _create_worker(self, unit=0, numa_nodes=1, **kw):
        return self._create_test_host(
            personality=constants.WORKER,
            numa_nodes=numa_nodes,
            unit=unit,
            **kw)

    def _patch_host_action(
            self, hostname, action, user_agent, expect_errors=False):
        return self.patch_json('/ihosts/%s' % hostname,
                               [{'path': '/action',
                                 'value': action,
                                 'op': 'replace'}],
                               headers={'User-Agent': user_agent},
                               expect_errors=expect_errors)

    def _patch_host(self, hostname, patch, user_agent, expect_errors=False):
        return self.patch_json('/ihosts/%s' % hostname,
                               patch,
                               headers={'User-Agent': user_agent},
                               expect_errors=expect_errors)

    def _change_oam_to_ipv6(self):
        network = self._find_network_by_type(constants.NETWORK_TYPE_OAM)
        self.dbapi.network_destroy(network.id)
        self._create_test_addresses([constants.CONTROLLER_GATEWAY,
                                     constants.CONTROLLER_HOSTNAME,
                                     constants.CONTROLLER_0_HOSTNAME],
                                    [dbbase.OAM_SUBNET_IPV6], constants.NETWORK_TYPE_OAM)
        self._create_test_network('oam', constants.NETWORK_TYPE_OAM, [dbbase.OAM_SUBNET_IPV6],
                                  link_addresses=True)


class TestPostFirstController(TestHost):

    def test_create_host_controller_0(self):
        # Test creation of controller-0
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            mgmt_ip=None,
                                            serialid='serial1')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the root filesystem was created
        self.fake_conductor_api.create_controller_filesystems.\
            assert_called_with(mock.ANY, ndict['rootfs_device'])
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was created and some basic attributes match
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['personality'], result['personality'])
        self.assertEqual(ndict['serialid'], result['serialid'])

    def test_create_host_valid_extra(self):
        # Test creation of host with a valid location
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            location={'Country': 'Canada',
                                                      'City': 'Ottawa'})
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was created with the specified location
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['location'], result['location'])

    def test_create_host_invalid_extra(self):
        # Test creation of host with an invalid location
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            location={'foo': 0.123})
        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_invalid_bm_username_length(self):
        # Test creation of host with bm_username > 16 characters
        longusername = "this_is_a_really_long_username"
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            bm_ip='10.10.10.100',
                                            bm_type=constants.HOST_BM_TYPE_IPMI,
                                            bm_username=longusername)
        ndict['bm_password'] = "password"
        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_invalid_bm_username_whitespace(self):
        # Test creation of host with bm_username with whitespace
        codeinjection = "root; reboot&"
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            bm_ip='10.10.10.100',
                                            bm_type=constants.HOST_BM_TYPE_IPMI,
                                            bm_username=codeinjection)
        ndict['bm_password'] = "password"
        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_invalid_bm_password_whitespace(self):
        # Test creation of host with bm_password with whitespace
        codeinjection = "password; reboot&"
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            bm_ip='10.10.10.100',
                                            bm_type=constants.HOST_BM_TYPE_IPMI,
                                            bm_username="root")
        ndict['bm_password'] = codeinjection
        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def _test_create_host_invalid_bm_ip_wrong_version(self, invalidip):
        # Test creation of host with bm_ip with different version from OAM primary IP
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            bm_ip=invalidip,
                                            bm_type=constants.HOST_BM_TYPE_IPMI,
                                            bm_username="root")
        ndict['bm_password'] = "password"
        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_invalid_bm_ip_wrong_version_ipv4(self):
        self._test_create_host_invalid_bm_ip_wrong_version("fd01::77")

    def test_create_host_invalid_bm_ip_wrong_version_ipv6(self):
        self._change_oam_to_ipv6()
        self._test_create_host_invalid_bm_ip_wrong_version("10.10.10.100")


class TestControllerUnitNumber(base.FunctionalTest):

    def test_controller_unit_number_from_hostname(self):
        f = cutils.get_controller_unit_from_hostname
        self.assertEqual(0, f('controller-0'))
        self.assertEqual(6, f('controller-6'))
        self.assertIsNone(f('controller-x'))
        self.assertIsNone(f('controller-\u00b2'))
        self.assertIsNone(f('storage-0'))
        self.assertIsNone(f(None))


class TestPostControllerMixin(object):

    def setUp(self):
        super(TestPostControllerMixin, self).setUp()

    def test_create_host_controller_1(self):
        # Test creation of controller-1
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.194")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the root filesystem was not created
        self.fake_conductor_api.create_controller_filesystems.\
            assert_not_called()
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was added to maintenance
        self.mock_mtce_api_host_add.assert_called_once()
        # Verify that the host was added to the VIM
        self.mock_vim_api_host_add.assert_called_once()
        # Verify that the host was created and some basic attributes match
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['personality'], result['personality'])
        self.assertEqual(ndict['serialid'], result['serialid'])

    def test_create_host_controller_1_sets_unit_number(self):
        # The unit number is recorded in every system mode, not only on
        # multiplex, so a duplex system converted to multiplex already has
        # it for both controllers.
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.194")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})
        host = self.dbapi.ihost_get_by_hostname('controller-1')
        self.assertEqual(1, host.unit_number)

    def test_host_list_includes_unit_number(self):
        # 'system host-show <hostname>' resolves the host through the list
        # API, so the field has to be part of the list response too.
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.194")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})
        hosts = self.get_json('/ihosts')['ihosts']
        listed = [h for h in hosts if h['hostname'] == 'controller-1']
        self.assertEqual(1, listed[0]['unit_number'])

    def test_create_host_evaluate_apps_reapply(self):
        self.skipTest("Need to allow tests to run from UNPROVISIONED"
                      " to reach host-add evaluate")

        c1 = self._create_controller_1(
            invprovision=constants.UNPROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        self._create_test_host_platform_interface(c1)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c1.id,
                               pv_state='provisioned')

        # Unlock
        _ = self._patch_host(c1['hostname'],
                             [{'path': '/action',
                               'value': constants.UNLOCK_ACTION,
                               'op': 'replace'},
                              {'path': '/operational',
                               'value': constants.OPERATIONAL_ENABLED,
                               'op': 'replace'},
                              {'path': '/availability',
                               'value': constants.AVAILABILITY_ONLINE,
                               'op': 'replace'}],
                             'mtce')

        # Verify that the apps reapply was called
        # once for unlock and once for host-add
        assert(self.fake_conductor_api.evaluate_apps_reapply.call_count == 2)

    def test_create_host_missing_mgmt_mac(self):
        # Test creation of a second node with missing management MAC
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            personality='controller',
                                            subfunctions=None,
                                            mgmt_mac=None,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")

        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_invalid_mgmt_mac_format(self):
        # Test creation of a second node with an invalid management MAC format
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            personality='controller',
                                            subfunctions=None,
                                            mgmt_mac='52:54:00:59:02:9',
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")

        self.assertRaises(webtest.app.AppError,
                          self.post_json, '/ihosts', ndict,
                          headers={'User-Agent': 'sysinv-test'})

    def test_create_host_mgmt_mac_case_insensitive(self):
        # Test host creation to check mgmt_mac accepted and stored as lowercase
        host_mgmt_mac = 'A1:B2:C3:D4:E5:F6'
        ndict = dbutils.post_get_test_ihost(hostname='controller-1',
                                            personality='controller',
                                            subfunctions=None,
                                            mgmt_mac=host_mgmt_mac,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")

        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        result = self.get_json('/ihosts/%s' % ndict['hostname'])

        host_mgmt_mac_lower = host_mgmt_mac.lower()
        self.assertEqual(host_mgmt_mac_lower, result['mgmt_mac'])


class TestPostWorkerMixin(object):

    def setUp(self):
        super(TestPostWorkerMixin, self).setUp()

    def test_create_host_worker(self):
        # Test creation of worker
        self._create_test_host_addresses('worker-0')
        ndict = dbutils.post_get_test_ihost(hostname='worker-0',
                                            personality='worker',
                                            subfunctions=None,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the root filesystem was not created
        self.fake_conductor_api.create_controller_filesystems.\
            assert_not_called()
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was added to maintenance
        self.mock_mtce_api_host_add.assert_called_once()
        # Verify that the host was added to the VIM
        self.mock_vim_api_host_add.assert_called_once()
        # Verify that the host was created and some basic attributes match
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['personality'], result['personality'])
        self.assertEqual(ndict['serialid'], result['serialid'])


class TestPostEdgeworkerMixin(object):

    def setUp(self):
        super(TestPostEdgeworkerMixin, self).setUp()

    def test_create_host_worker(self):
        # Test creation of worker
        self._create_test_host_addresses('edgeworker-0')
        ndict = dbutils.post_get_test_ihost(hostname='edgeworker-0',
                                            personality='edgeworker',
                                            subfunctions=None,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was created and some basic attributes match
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['personality'], result['personality'])
        self.assertEqual(ndict['serialid'], result['serialid'])


class TestPostKubeUpgrades(TestHost):

    def setUp(self):
        super(TestPostKubeUpgrades, self).setUp()

        # Mock the KubeOperator
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.1',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        def mock_kube_get_control_plane_versions(obj):
            return self.kube_get_control_plane_versions_result
        self.mocked_kube_get_control_plane_versions = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_control_plane_versions',
            mock_kube_get_control_plane_versions)
        self.mocked_kube_get_control_plane_versions.start()
        self.addCleanup(self.mocked_kube_get_control_plane_versions.stop)

        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.1',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        def mock_kube_get_kubelet_versions(obj):
            return self.kube_get_kubelet_versions_result
        self.mocked_kube_get_kubelet_versions = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_kubelet_versions',
            mock_kube_get_kubelet_versions)
        self.mocked_kube_get_kubelet_versions.start()
        self.addCleanup(self.mocked_kube_get_kubelet_versions.stop)

        # Mock the KubeVersion
        self.get_kube_versions_result = [
            {'version': 'v1.42.1',
             'upgrade_from': [],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
            {'version': 'v1.42.2',
             'upgrade_from': ['v1.42.1'],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
        ]

        def mock_get_kube_versions():
            return self.get_kube_versions_result
        self.mocked_get_kube_versions = mock.patch(
            'sysinv.common.kubernetes.get_kube_versions',
            mock_get_kube_versions)
        self.mocked_get_kube_versions.start()
        self.addCleanup(self.mocked_get_kube_versions.stop)

    def test_kube_upgrade_control_plane_controller_0(self):
        # Test upgrading kubernetes control plane on controller-0

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_FIRST_MASTER)

    def test_kube_upgrade_control_plane_controller_0_skew_fail(self):
        # Test upgrading kubernetes control plane on controller-0

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Make the control plane upgrade fail, one node has large kubelet skew,
        # e.g., 42 - 38 = 4 (>3 tolerance)
        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.1',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.38.5'}

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertRegex(result.json['error_message'],
            r"Update kubelet on.*before updating control plane again")

    def test_kube_upgrade_control_plane_controller_0_after_failure(self):
        # Test upgrading kubernetes control plane on controller-0 after a
        # failure

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_FIRST_MASTER_FAILED,
        )

        # Mark the kube host upgrade as failed
        values = {'target_version': 'v1.42.2',
                  'status': kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE_FAILED}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_FIRST_MASTER)

    def test_kube_upgrade_control_plane_controller_1(self):
        # Test upgrading kubernetes control plane on controller-1

        # Create controllers
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        c1 = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-1/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-1')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c1.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/2')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_FIRST_MASTER)

    def test_kube_upgrade_control_plane_second_controller(self):
        # Test upgrading kubernetes control plane on the second controller

        # Create controllers
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        c1 = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_FIRST_MASTER,
        )

        # Differentiate 'first' from 'second' controller by their
        # versions. 'second' must have older version since we upgrade
        # 'first' first. This is further complicated by K8S version skew
        # policy since we can update controllers multiple times before
        # updating kubelet.
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.1'}

        # Mark the first kube host upgrade as OK
        values = {'target_version': 'v1.42.2'}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-1/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-1')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c1.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/2')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_SECOND_MASTER)

    def test_kube_upgrade_control_plane_second_controller_after_failure(self):
        # Test upgrading kubernetes control plane on the second controller
        # after a failure

        # Create controllers
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        c1 = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_SECOND_MASTER_FAILED,
        )

        # Differentiate 'first' from 'second' controller by their
        # versions. 'second' must have older version since we upgrade
        # 'first' first. This is further complicated by K8S version skew
        # policy since we can update controllers multiple times before
        # updating kubelet.
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        # Mark the first kube host upgrade as OK
        values = {'target_version': 'v1.42.2'}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Mark the second kube host upgrade as failed
        values = {'target_version': 'v1.42.2',
                  'status': kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE_FAILED}
        self.dbapi.kube_host_upgrade_update(2, values)

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-1/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-1')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c1.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/2')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_SECOND_MASTER)

    def test_kube_upgrade_control_plane_no_upgrade(self):
        # Test upgrading kubernetes control plane with no upgrade

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("upgrade is not in progress",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_upgrade_not_required(self):
        # Test upgrading kubernetes control plane with wrong upgrade state

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # controller-0 version already at the target_version,
        # and it has highest version so it was 'first'
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        # Upgrade the control plane
        # update second control-plane before updating first control plane again
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The control plane is already running the target version",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_correct_order(self):
        # Test upgrading kubernetes control planes in correct order

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Differentiate 'first' from 'second' controller by their
        # versions. 'second' must have older version since we upgrade
        # 'first' first. This is further complicated by K8S version skew
        # policy since we can update controllers multiple times before
        # updating kubelet. The lagging control plane is two minors behind
        # the leader's next target (42 - 40), which exceeds the +/-1 policy.
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.41.2',
            'controller-1': 'v1.40.1',
            'worker-0': 'v1.40.1'}

        # Upgrade the control plane
        # update lagging control-plane before updating first control plane again
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("Update the lagging control-plane(s) before updating "
                      "the most advanced control plane again",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_lagging_within_skew(self):
        # Test upgrading the most advanced control plane while another
        # control plane lags behind by no more than one minor version

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # controller-0 leads; controller-1 is one minor behind the leader's
        # next target (42 - 41), which is within the +/-1 policy
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.41.2',
            'controller-1': 'v1.41.1',
            'worker-0': 'v1.41.1'}

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c0.uuid)

    def test_kube_upgrade_control_plane_multiplex_lagging_within_skew(self):
        # Test upgrading the most advanced control plane on a multiplex
        # system where several control planes lag by one minor version

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Every lagging control plane is within one minor of the target
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.41.2',
            'controller-1': 'v1.41.1',
            'controller-2': 'v1.41.1',
            'worker-0': 'v1.41.1'}

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c0.uuid)

    def test_kube_upgrade_control_plane_multiplex_lagging_exceeds_skew(self):
        # Test upgrading the most advanced control plane on a multiplex
        # system is rejected when any one control plane lags too far behind

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # controller-1 is within skew, but controller-2 is two minors behind
        # the leader's next target (42 - 40), so the upgrade must be blocked
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.41.2',
            'controller-1': 'v1.41.1',
            'controller-2': 'v1.40.1',
            'worker-0': 'v1.41.1'}

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("Update the lagging control-plane(s) before updating "
                      "the most advanced control plane again",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_wrong_personality(self):
        # Test upgrading kubernetes control plane with wrong personality

        # Create hosts
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/worker-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("does not have a kubernetes control plane",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_missing_version(self):
        # Test upgrading kubernetes control plane with no control plane version

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # No control plane version for this controller
        self.kube_get_control_plane_versions_result = {
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("Unable to determine the version",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_wrong_host_state(self):
        # Test upgrading kubernetes control plane with wrong host state

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("must be unlocked and available",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_already_in_progress(self):
        # Test upgrading kubernetes control plane with upgrade in progress

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_STORAGE,
        )

        # Mark the kube host as already upgrading
        values = {'status': kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Upgrade the control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("control plane on this host is already being upgraded",
                      result.json['error_message'])

    def test_kube_upgrade_first_control_plane_after_first_control_plane(self):
        # Test re-upgrading kubernetes first control plane

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_FIRST_MASTER,
        )

        # The control plane on this host was already upgraded
        # to the new version
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.1'}

        # Upgrade the first control plane
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The control plane was already upgraded",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_controller_0(self):
        # Test upgrading kubernetes kubelet on controller-0

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the kubelet was upgraded
        self.fake_conductor_api.kube_upgrade_kubelet.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_KUBELET)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_KUBELETS)

    def test_kube_upgrade_kubelet_controller_1(self):
        # Test upgrading kubernetes kubelet on controller-1

        # Create controllers
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        c1 = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-1/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-1')

        # Verify the kubelet was upgraded
        self.fake_conductor_api.kube_upgrade_kubelet.\
            assert_called_with(mock.ANY, c1.uuid)

        # Verify that the status was updated
        result = self.get_json('/kube_host_upgrades/2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_KUBELET)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_KUBELETS)

    def test_kube_upgrade_kubelet_worker(self):
        # Test upgrading kubernetes kubelet on worker

        # Create hosts
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        w0 = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Indicate control-planes have been upgraded
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.2'}

        # Indicate kubelets on controllers have been upgraded
        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.2',
            'worker-0': 'v1.42.1'}

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/worker-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'worker-0')

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/3')
        self.assertEqual(result['target_version'], 'v1.42.2')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_KUBELET)

        # Verify the kubelet was upgraded
        self.fake_conductor_api.kube_upgrade_kubelet.\
            assert_called_with(mock.ANY, w0.uuid)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_KUBELETS)

    def test_kube_upgrade_kubelet_no_upgrade(self):
        # Test upgrading kubernetes kubelet on controller-0 with no upgrade

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Upgrade the kubelet
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("upgrade is not in progress",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_no_kubelet(self):
        # Test upgrading kubernetes kubelet where there is no kubelet

        # Create storage-0
        self._create_test_host(
            personality=constants.STORAGE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        result = self.post_json(
            '/ihosts/storage-0/kube_upgrade_kubelet',
            {}, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("host does not have a kubelet",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_controller_0_repeated(self):
        # Test upgrading kubernetes kubelet on controller-0 when it was already
        # done

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Update the target version
        values = {'target_version': 'v1.42.2'}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Indicate the kubelet is already upgraded
        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.2'}

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the success response
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.OK, result.status_int)

        # Verify that the status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADED_KUBELET)

    def test_kube_upgrade_kubelet_controller_0_repeated_force(self):
        # Test upgrading kubernetes kubelet on controller-0 when it was already
        # done, but allowed because of the force option

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Update the target version
        values = {'target_version': 'v1.42.2'}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Indicate the kubelet is already upgraded
        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.2'}

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        body = {'force': True}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the kubelet was upgraded
        self.fake_conductor_api.kube_upgrade_kubelet.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_KUBELET)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_KUBELETS)

    def test_kube_upgrade_kubelet_controller_0_wrong_upgrade_state(self):
        # Test upgrading kubernetes kubelet on controller-0 with upgrade in
        # the wrong state.

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADE_DOWNLOADED_IMAGES,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("upgrade must be in the",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_worker_wrong_order(self):
        # Test upgrading kubernetes kubelet on worker before controllers

        # Create hosts
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Indicate control-planes have been upgraded
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2',
            'controller-1': 'v1.42.2'}

        # Indicate kubelets on controllers have not been upgraded
        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.1',
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/worker-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The kubelets on all controller hosts must be upgraded",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_controller_0_missing_kubelet(self):
        # Test upgrading kubernetes kubelet on controller-0 with kubelet
        # version missing.

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Update the target version
        values = {'target_version': 'v1.42.2'}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # No kubelet version for controller-0
        self.kube_get_kubelet_versions_result = {
            'controller-1': 'v1.42.1',
            'worker-0': 'v1.42.1'}

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("Unable to determine the version of the kubelet",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_controller_0_wrong_host_state(self):
        # Test upgrading kubernetes kubelet on controller-0 with controller
        # in the wrong state.

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_AVAILABLE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The host must be locked and online",
                      result.json['error_message'])

    def test_kube_upgrade_kubelet_already_in_progress(self):
        # Test upgrading kubernetes kubelet with upgrade in progress

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_SECOND_MASTER,
        )

        # Mark the kube host as already upgrading
        values = {'status': kubernetes.KUBE_HOST_UPGRADING_KUBELET}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The kubelet on this host is already being upgraded",
                      result.json['error_message'])


class TestSimplexPostKubeUpgrades(TestHost):
    system_mode = constants.SYSTEM_MODE_SIMPLEX

    def setUp(self):
        super(TestSimplexPostKubeUpgrades, self).setUp()

        # Mock the KubeOperator
        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.1'}

        def mock_kube_get_control_plane_versions(obj):
            return self.kube_get_control_plane_versions_result
        self.mocked_kube_get_control_plane_versions = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_control_plane_versions',
            mock_kube_get_control_plane_versions)
        self.mocked_kube_get_control_plane_versions.start()
        self.addCleanup(self.mocked_kube_get_control_plane_versions.stop)

        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.1'}

        def mock_kube_get_kubelet_versions(obj):
            return self.kube_get_kubelet_versions_result
        self.mocked_kube_get_kubelet_versions = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_kubelet_versions',
            mock_kube_get_kubelet_versions)
        self.mocked_kube_get_kubelet_versions.start()
        self.addCleanup(self.mocked_kube_get_kubelet_versions.stop)

        self.get_kube_versions_result = [
            {'version': 'v1.41.1',
             'upgrade_from': [],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
            {'version': 'v1.42.1',
             'upgrade_from': [],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
            {'version': 'v1.42.2',
             'upgrade_from': ['v1.42.1'],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
            {'version': 'v1.43.1',
             'upgrade_from': ['v1.43.1'],
             'downgrade_to': [],
             'applied_patches': [],
             'available_patches': [],
             },
        ]

        def mock_get_kube_versions():
            return self.get_kube_versions_result
        self.mocked_get_kube_versions = mock.patch(
            'sysinv.common.kubernetes.get_kube_versions',
            mock_get_kube_versions)
        self.mocked_get_kube_versions.start()
        self.addCleanup(self.mocked_get_kube_versions.stop)

    def test_force_kube_upgrade_kubelet_controller_0_wrong_host_state(self):
        # Test upgrading kubernetes kubelet on controller-0 with controller
        # in the wrong state using force option.

        # Create controller-0
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_DEGRADED)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0.id,
                               pv_state='provisioned')

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_FIRST_MASTER,
        )

        # Upgrade the kubelet
        body = {'force': True}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the kubelet was upgraded
        self.fake_conductor_api.kube_upgrade_kubelet.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['status'],
                        kubernetes.KUBE_HOST_UPGRADING_KUBELET)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                        kubernetes.KUBE_UPGRADING_KUBELETS)

    def test_kube_upgrade_kubelet_controller_0_wrong_host_state(self):
        # Test upgrading kubernetes kubelet on controller-0 with controller
        # in the wrong state.

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_DEGRADED)

        # Create the upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADED_FIRST_MASTER,
        )

        # Upgrade the kubelet
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_kubelet',
            body, headers={'User-Agent': 'sysinv-test'},
            expect_errors=True)

        # Verify the failure
        self.assertEqual(result.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, result.status_int)
        self.assertTrue(result.json['error_message'])
        self.assertIn("The host must be unlocked and available",
                      result.json['error_message'])

    def test_kube_upgrade_control_plane_controller_0_after_upgrading_kubelet(self):
        # Test upgrading kubernetes control plane on controller-0

        # Create controller-0
        system_dict = self.system.as_dict()
        self.dbapi.isystem_update(self.system.uuid, system_dict)
        c0 = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create the upgrade
        kube_upgrade = dbutils.create_test_kube_upgrade(
            from_version='v1.41.1',
            to_version='v1.43.1',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        self.kube_get_control_plane_versions_result = {
            'controller-0': 'v1.42.2'}

        self.kube_get_kubelet_versions_result = {
            'controller-0': 'v1.42.2'}

        # Upgrade the control plane
        body = {}
        result = self.post_json(
            '/ihosts/controller-0/kube_upgrade_control_plane',
            body, headers={'User-Agent': 'sysinv-test'})

        # Verify the host was returned
        self.assertEqual(result.json['hostname'], 'controller-0')

        # Verify the control plane was upgraded
        self.fake_conductor_api.kube_upgrade_control_plane.\
            assert_called_with(mock.ANY, c0.uuid)

        # Verify that the target version and status was updated
        result = self.get_json('/kube_host_upgrades/1')
        self.assertEqual(result['target_version'], 'v1.43.1')
        self.assertEqual(result['status'],
                         kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE)

        # Verify that the upgrade state was updated
        result = self.get_json('/kube_upgrade/%s' % kube_upgrade.uuid)
        self.assertEqual(result['state'],
                         kubernetes.KUBE_UPGRADING_FIRST_MASTER)


class TestSimplexHostDelete(TestHost):
    system_mode = constants.SYSTEM_MODE_SIMPLEX

    def test_delete_invalid_host_from_sx(self):
        # Create controllers
        self._create_controller_0()
        ndict1 = self._create_controller_1()

        # Delete the invalid controller host
        self.delete('/ihosts/%s' % ndict1['uuid'],
                    headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was deleted from the VIM
        self.mock_vim_api_host_delete.assert_called_once()
        # Verify that the host was deleted from maintenance
        self.mock_mtce_api_host_delete.assert_called_once()
        # Verify that the host was unconfigured
        self.fake_conductor_api.unconfigure_ihost.assert_called_once()
        # Verify that the host was deleted from barbican
        self.fake_conductor_api.delete_barbican_secret.assert_called_once()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()

        response = self.get_json('/ihosts/%s' % ndict1['hostname'],
                                 expect_errors=True)
        self.assertEqual(response.status_int, 404)
        self.assertEqual(response.content_type, 'application/json')
        self.assertTrue(response.json['error_message'])

    def test_disallow_controller_zero_deleted(self):
        # Create controllers
        ndict0 = self._create_controller_0()
        self._create_controller_1()

        # Delete the controller-0 host
        response = self.delete('/ihosts/%s' % ndict0['uuid'],
                                headers={'User-Agent': 'sysinv-test'},
                                expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Deleting controller-0 on a simplex system is not allowed.",
                      response.json['error_message'])


class TestDelete(TestHost):

    def test_delete_host(self):
        # Create controller-0
        self._create_controller_0()
        # Create a worker host
        self._create_test_host_addresses('worker-0')
        ndict = dbutils.post_get_test_ihost(hostname='worker-0',
                                            personality='worker',
                                            subfunctions=None,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip="128.224.150.195")
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Delete the worker host
        self.delete('/ihosts/%s' % ndict['hostname'],
                    headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was deleted from the VIM
        self.mock_vim_api_host_delete.assert_called_once()
        # Verify that the host was deleted from maintenance
        self.mock_mtce_api_host_delete.assert_called_once()
        # Verify that the host was unconfigured
        self.fake_conductor_api.unconfigure_ihost.assert_called_once()
        # Verify that the host was deleted from barbican
        self.fake_conductor_api.delete_barbican_secret.assert_called_once()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify the host no longer exists
        response = self.get_json('/ihosts/%s' % ndict['hostname'],
                                 expect_errors=True)
        self.assertEqual(response.status_int, 404)
        self.assertEqual(response.content_type, 'application/json')
        self.assertTrue(response.json['error_message'])

    def test_delete_unprovisioned_host(self):
        # Create controller-0
        self._create_controller_0()
        # Create an unprovisioned host (i.e. without hostname or personality)
        ndict = dbutils.post_get_test_ihost(uuid=uuidutils.generate_uuid,
                                            personality=None,
                                            hostname=None,
                                            mgmt_ip='192.168.204.111')
        self.dbapi.ihost_create(ndict)
        # Delete the worker host
        self.delete('/ihosts/%s' % ndict['uuid'],
                    headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was deleted from the VIM
        self.mock_vim_api_host_delete.assert_called_once()
        # Verify that the delete was not sent to maintenance
        self.mock_mtce_api_host_delete.assert_not_called()
        # Verify that the host was unconfigured
        self.fake_conductor_api.unconfigure_ihost.assert_called_once()
        # Verify that the host was deleted from barbican
        self.fake_conductor_api.delete_barbican_secret.assert_called_once()

        # Verify the host no longer exists
        response = self.get_json('/ihosts/%s' % ndict['uuid'],
                                 expect_errors=True)
        self.assertEqual(response.status_int, 404)
        self.assertEqual(response.content_type, 'application/json')
        self.assertTrue(response.json['error_message'])


class TestListHosts(TestHost):

    def test_empty_host(self):
        data = self.get_json('/ihosts')
        self.assertEqual([], data['ihosts'])

    def test_one(self):
        # Create controller-0
        self._create_controller_0()

        # Test creation of worker
        self._create_test_host_addresses('worker-0')
        ndict = dbutils.post_get_test_ihost(hostname='worker-0',
                                            personality='worker',
                                            subfunctions=None,
                                            mgmt_ip=None,
                                            serialid='serial2',
                                            bm_ip='128.224.150.195')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Verify that the host was created with the expected attributes
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(ndict['id'], result['id'])
        assert(uuidutils.is_uuid_like(result['uuid']))
        self.assertEqual(ndict['hostname'], result['hostname'])
        self.assertEqual(ndict['personality'], result['personality'])
        self.assertEqual('worker', result['subfunctions'])
        self.assertEqual(ndict['invprovision'], result['invprovision'])
        self.assertEqual(ndict['mgmt_mac'].lower(), result['mgmt_mac'])
        self.assertEqual(ndict['location'], result['location'])
        self.assertEqual(ndict['bm_ip'], result['bm_ip'])
        self.assertEqual(ndict['bm_type'], result['bm_type'])
        self.assertEqual(ndict['bm_username'], result['bm_username'])
        self.assertEqual(ndict['capabilities'], result['capabilities'])
        self.assertEqual(ndict['serialid'], result['serialid'])
        self.assertEqual(ndict['boot_device'], result['boot_device'])
        self.assertEqual(ndict['rootfs_device'], result['rootfs_device'])
        self.assertEqual(ndict['hw_settle'], result['hw_settle'])
        self.assertEqual(ndict['sw_version'], result['sw_version'])
        self.assertEqual(ndict['install_output'], result['install_output'])
        self.assertEqual(ndict['console'], result['console'])
        self.assertEqual(ndict['tboot'], result['tboot'])
        self.assertEqual(ndict['ttys_dcd'], result['ttys_dcd'])
        self.assertEqual(ndict['install_output'], result['install_output'])
        # Verify that hidden attributes are not returned
        self.assertNotIn('bm_password', result)

    def test_many(self):
        hosts = []
        for hostid in range(1000):  # there is a limit of 1000 returned by json
            ndict = dbutils.get_test_ihost(
                id=hostid, hostname=hostid, mgmt_mac=hostid,
                forisystemid=self.system.id,
                mgmt_ip="%s.%s.%s.%s" % (hostid, hostid, hostid, hostid),
                uuid=uuidutils.generate_uuid())
            s = self.dbapi.ihost_create(ndict)
            hosts.append(s['uuid'])
        data = self.get_json('/ihosts')
        self.assertEqual(len(hosts), len(data['ihosts']))

        uuids = [n['uuid'] for n in data['ihosts']]
        self.assertEqual(hosts.sort(), uuids.sort())  # uuids.sort

    def test_host_links(self):
        uuid = uuidutils.generate_uuid()
        ndict = dbutils.get_test_ihost(id=1, uuid=uuid,
                                       forisystemid=self.system.id)
        self.dbapi.ihost_create(ndict)
        data = self.get_json('/ihosts/1')
        self.assertIn('links', data.keys())
        self.assertEqual(len(data['links']), 2)
        self.assertIn(uuid, data['links'][0]['href'])

    def test_collection_links(self):
        hosts = []
        for hostid in range(100):
            ndict = dbutils.get_test_ihost(
                id=hostid, hostname=hostid, mgmt_mac=hostid,
                forisystemid=self.system.id,
                mgmt_ip="%s.%s.%s.%s" % (hostid, hostid, hostid, hostid),
                uuid=uuidutils.generate_uuid())
            host = self.dbapi.ihost_create(ndict)
            hosts.append(host['uuid'])
        data = self.get_json('/ihosts/?limit=100')
        self.assertEqual(len(data['ihosts']), 100)

        next_marker = data['ihosts'][-1]['uuid']
        self.assertIn(next_marker, data['next'])

    def test_ports_subresource_link(self):
        ndict = dbutils.get_test_ihost(forisystemid=self.system.id)
        self.dbapi.ihost_create(ndict)

        data = self.get_json('/ihosts/%s' % ndict['uuid'])
        self.assertIn('ports', data.keys())

    def test_ports_subresource(self):
        ndict = dbutils.get_test_ihost(forisystemid=self.system.id)
        self.dbapi.ihost_create(ndict)

        for portid in range(2):
            pdict = dbutils.get_test_port(id=portid,
                                          host_id=ndict['id'],
                                          pciaddr=portid,
                                          uuid=uuidutils.generate_uuid())
            host_id = ndict['id']
            self.dbapi.ethernet_port_create(host_id, pdict)

        data = self.get_json('/ihosts/%s/ports' % ndict['uuid'])
        self.assertEqual(len(data['ports']), 2)
        self.assertNotIn('next', data.keys())

        # Test collection pagination
        data = self.get_json(
                '/ihosts/%s/ports?limit=1' % ndict['uuid'])
        self.assertEqual(len(data['ports']), 1)
        self.assertIn('next', data.keys())


class TestPatch(TestHost):

    def test_update_optimizable(self):
        # Create controller-0
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            mgmt_ip=None,
                                            serialid='serial1')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Update location
        new_location = {'Country': 'Canada', 'City': 'Ottaasdfwa'}
        response = self.patch_json('/ihosts/%s' % ndict['hostname'],
                                   [{'path': '/location',
                                     'value': new_location,
                                     'op': 'replace'}],
                                   headers={'User-Agent': 'sysinv-test'})
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the host was updated with the specified location
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(new_location, result['location'])

    def test_update_clock_synchronization(self):
        # Create controller-0
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            mgmt_ip=None,
                                            serialid='serial1')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        # Update clock_synchronization

        response = self.patch_json('/ihosts/%s' % ndict['hostname'],
                                   [{'path': '/clock_synchronization',
                                     'value': constants.PTP,
                                     'op': 'replace'}],
                                   headers={'User-Agent': 'sysinv-test'})
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()

        # Verify that the app reapply was checked
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()

        # Verify that update_clock_synchronization_config was called
        self.fake_conductor_api.update_clock_synchronization_config.\
            assert_called_once()

        # Verify that the host was updated with the new clock_synchronization
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(constants.PTP, result['clock_synchronization'])

    def test_controller_first_enabled_notification(self):
        # Create controller-0, provisioning
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONING,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        # notify controller-0 enabled/available
        response = self._patch_host(c0_host['hostname'],
                                    [{'path': '/operational',
                                      'value': constants.OPERATIONAL_ENABLED,
                                      'op': 'replace'},
                                     {'path': '/availability',
                                      'value': constants.AVAILABILITY_ONLINE,
                                      'op': 'replace'}],
                                    'mtce')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the default config is to be copied
        self.fake_conductor_api.store_default_config.assert_called_once()

        ihost = self._get_test_host_by_hostname(c0_host['hostname'])
        self.assertEqual(constants.OPERATIONAL_ENABLED, ihost.operational)
        self.assertEqual(constants.AVAILABILITY_ONLINE, ihost.availability)
        self.assertEqual(constants.PROVISIONED, ihost.invprovision)

    def test_controller_subsequent_enabled_notification(self):
        # Create controller-0, provisioned
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        # notify controller-0 enabled/available
        response = self._patch_host(c0_host['hostname'],
                                    [{'path': '/operational',
                                      'value': constants.OPERATIONAL_ENABLED,
                                      'op': 'replace'},
                                     {'path': '/availability',
                                      'value': constants.AVAILABILITY_ONLINE,
                                      'op': 'replace'}],
                                    'mtce')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the default config is not copied again
        self.fake_conductor_api.store_default_config.assert_not_called()

        ihost = self._get_test_host_by_hostname(c0_host['hostname'])
        self.assertEqual(constants.OPERATIONAL_ENABLED, ihost.operational)
        self.assertEqual(constants.AVAILABILITY_ONLINE, ihost.availability)
        self.assertEqual(constants.PROVISIONED, ihost.invprovision)

    def test_update_host_bm_valid(self):
        # Create controller-0, provisioned
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        bm_ip = '10.10.10.100'
        bm_username = 'root'

        for bm_type in constants.HOST_BM_VALID_PROVISIONED_TYPE_LIST:
            bm_password = 'password' + bm_type
            response = self._patch_host(c0_host['hostname'],
                                        [{'path': '/bm_type',
                                          'value': bm_type,
                                          'op': 'replace'},
                                         {'path': '/bm_ip',
                                          'value': bm_ip,
                                          'op': 'replace'},
                                         {'path': '/bm_username',
                                          'value': bm_username,
                                          'op': 'replace'},
                                         {'path': '/bm_password',
                                          'value': bm_password,
                                          'op': 'replace'}],
                                        '')
            self.assertEqual(response.content_type, 'application/json')
            self.assertEqual(response.status_code, http_client.OK)

            ihost = self._get_test_host_by_hostname(c0_host['hostname'])
            self.assertEqual(bm_type, ihost.bm_type)
            self.assertEqual(bm_ip, ihost.bm_ip)
            self.assertEqual(bm_username, ihost.bm_username)

            self.fake_conductor_api.create_barbican_secret.assert_called_with(
                mock.ANY, ihost.uuid, bm_password)

    def test_update_host_invalid_bm_username_length(self):
        # Test updating a host with bm_username > 16 characters

        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        bm_ip = '10.10.10.100'
        bm_username = 'this_is_a_really_long_username'
        bm_password = 'password'
        bm_type = constants.HOST_BM_TYPE_IPMI
        patch = ([
            {
                'path': '/bm_type',
                'value': bm_type,
                'op': 'replace'
            },
            {
                'path': '/bm_ip',
                'value': bm_ip,
                'op': 'replace'
            },
            {
                'path': '/bm_username',
                'value': bm_username,
                'op': 'replace'
            },
            {
                'path': '/bm_password',
                'value': bm_password,
                'op': 'replace'
            }
        ])
        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          f"/ihosts/{c0_host['hostname']}",
                          patch,
                          headers={'User-Agent': 'sysinv-test'})

    def test_update_host_invalid_bm_username_whitespace(self):
        # Test updating a host with bm_username with whitespace

        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        bm_ip = '10.10.10.100'
        bm_username = "root; reboot&"
        bm_password = 'password'
        bm_type = constants.HOST_BM_TYPE_IPMI
        patch = ([
            {
                'path': '/bm_type',
                'value': bm_type,
                'op': 'replace'
            },
            {
                'path': '/bm_ip',
                'value': bm_ip,
                'op': 'replace'
            },
            {
                'path': '/bm_username',
                'value': bm_username,
                'op': 'replace'
            },
            {
                'path': '/bm_password',
                'value': bm_password,
                'op': 'replace'
            }
        ])
        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          f"/ihosts/{c0_host['hostname']}",
                          patch,
                          headers={'User-Agent': 'sysinv-test'})

    def test_update_host_invalid_bm_password_whitespace(self):
        # Test updating a host with bm_password with whitespace

        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        bm_ip = '10.10.10.100'
        bm_username = "root"
        bm_password = "password; reboot&"
        bm_type = constants.HOST_BM_TYPE_IPMI
        patch = ([
            {
                'path': '/bm_type',
                'value': bm_type,
                'op': 'replace'
            },
            {
                'path': '/bm_ip',
                'value': bm_ip,
                'op': 'replace'
            },
            {
                'path': '/bm_username',
                'value': bm_username,
                'op': 'replace'
            },
            {
                'path': '/bm_password',
                'value': bm_password,
                'op': 'replace'
            }
        ])
        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          f"/ihosts/{c0_host['hostname']}",
                          patch,
                          headers={'User-Agent': 'sysinv-test'})

    def _test_update_host_invalid_bm_ip_version(self, bm_ip):
        # Test updating a host with bm_ip with different version from OAM primary IP

        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        bm_username = "root"
        bm_password = "password"
        bm_type = constants.HOST_BM_TYPE_IPMI
        patch = ([
            {
                'path': '/bm_type',
                'value': bm_type,
                'op': 'replace'
            },
            {
                'path': '/bm_ip',
                'value': bm_ip,
                'op': 'replace'
            },
            {
                'path': '/bm_username',
                'value': bm_username,
                'op': 'replace'
            },
            {
                'path': '/bm_password',
                'value': bm_password,
                'op': 'replace'
            }
        ])
        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          f"/ihosts/{c0_host['hostname']}",
                          patch,
                          headers={'User-Agent': 'sysinv-test'})

    def test_update_host_invalid_bm_ip_version_ipv4(self):
        self._test_update_host_invalid_bm_ip_version('fd01::77')

    def test_update_host_invalid_bm_ip_version_ipv6(self):
        self._change_oam_to_ipv6()
        self._test_update_host_invalid_bm_ip_version('10.10.10.100')

    def test_update_mgmt_mac_case_insensitive(self):
        # Create controller-0
        host_mgmt_mac = 'a1:b2:c3:d4:e5:f6'
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            mgmt_ip=None,
                                            mgmt_mac=host_mgmt_mac,
                                            serialid='serial1')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        host_mgmt_mac_upper = 'A1:B2:C3:D4:E5:F6'
        # Update location
        response = self.patch_json('/ihosts/%s' % ndict['hostname'],
                                   [{'path': '/mgmt_mac',
                                     'value': host_mgmt_mac_upper,
                                     'op': 'replace'}],
                                   headers={'User-Agent': 'sysinv-test'})
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the host retains the specified mgmt_mac
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(host_mgmt_mac, result['mgmt_mac'])

    def test_update_mgmt_mac_change_rejected(self):
        # Create controller-0
        host_mgmt_mac = 'aa:bb:cc:dd:ee:ff'
        ndict = dbutils.post_get_test_ihost(hostname='controller-0',
                                            mgmt_ip=None,
                                            mgmt_mac=host_mgmt_mac,
                                            serialid='serial1')
        self.post_json('/ihosts', ndict,
                       headers={'User-Agent': 'sysinv-test'})

        host_mgmt_mac_change = 'ff:bb:cc:dd:ee:aa'
        # Update location
        response = self.patch_json('/ihosts/%s' % ndict['hostname'],
                                   [{'path': '/mgmt_mac',
                                     'value': host_mgmt_mac_change,
                                     'op': 'replace'}],
                                   headers={'User-Agent': 'sysinv-test'},
                                   expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)

        # Verify that the host retains the specified mgmt_mac
        result = self.get_json('/ihosts/%s' % ndict['hostname'])
        self.assertEqual(host_mgmt_mac, result['mgmt_mac'])

    def test_unlock_action_controller(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        is_host_mock = mock.patch('sysinv.common.usm_service.is_host_next_to_be_deployed')
        is_host = is_host_mock.start()
        is_host.return_value = False
        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the unlock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            c0_host['uuid'],
            c0_host['hostname'],
            constants.UNLOCK_ACTION,
            mock.ANY)
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the app reapply was checked
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was added to maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c0_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_force_unlock_action_controller(self):
        # Create controller-0 - make it offline so force unlock required
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_OFFLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        # Force unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.FORCE_UNLOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the unlock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            c0_host['uuid'],
            c0_host['hostname'],
            constants.UNLOCK_ACTION,
            mock.ANY)
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the app reapply was checked
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c0_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_unlock_action_deploying_controller(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        # Mock the is_host_next_to_be_deployed method
        is_host_mock = mock.patch('sysinv.common.usm_service.is_host_next_to_be_deployed')
        is_host = is_host_mock.start()
        is_host.return_value = True

        # Mock the UsmHostUpgrade.get_by_hostname method to simulate upgrade logic
        p = mock.patch('sysinv.common.usm_service.UsmHostUpgrade.get_by_hostname')
        get_by_hostname = p.start()
        get_by_hostname.return_value = mock.Mock(state="deploying")
        self.addCleanup(p.stop)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    def test_unlock_action_controller_inventory_not_complete(self):
        # Create controller-0 without inv_state initial inventory complete
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            inv_state=None, clock_synchronization=constants.NTP)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    def test_unlock_action_controller_during_k8s_rootca_pods_update(self):
        # Create controller-0 without inv_state initial inventory complete
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            inv_state=None, clock_synchronization=constants.NTP)

        # Create kube rootca update updating pods on phase trust-both-cas
        dbutils.create_test_kube_rootca_update(state=kubernetes.KUBE_ROOTCA_UPDATING_PODS_TRUSTBOTHCAS)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    def _test_lock_action_controller(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Lock host
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM lock pre check was done
        self.mock_sm_api_lock_pre_check.assert_called_with(c1_host['hostname'],
                                                           timeout=mock.ANY)
        # Verify that the lock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            c1_host['uuid'],
            c1_host['hostname'],
            constants.LOCK_ACTION,
            mock.ANY)
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_lock_action_controller(self):
        self._test_lock_action_controller()

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_platform_upgrade')
    def test_lock_action_controller_during_upgrade_starting(self, mock_get_platform_upgrade):
        usm_deploy = UsmUpgrade("start",
                                "0.0",
                                "0.0")
        mock_get_platform_upgrade.return_value = usm_deploy

        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Verify the error response on lock controller attempt
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    @mock.patch('os.path.isfile')
    def test_lock_action_controller_during_backup_in_progress(self, mock_os_is_file):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Mock presence of backup_in_progress flag
        def side_effect(filename):
            if filename == '/etc/platform/.backup_in_progress':
                return True
            else:
                return False
        mock_os_is_file.side_effect = side_effect

        # Verify the response on lock controller attempt
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')

        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          '/ihosts/%s' % c1_host['hostname'],
                          [{'path': '/action',
                            'value': 'lock',
                            'op': 'replace'}],
                          headers={'User-Agent': 'sysinv-test'})

    def test_force_lock_action_controller(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Lock host
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.FORCE_LOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM lock pre check was not done
        self.mock_sm_api_lock_pre_check.assert_not_called()
        # Verify that the force lock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            c1_host['uuid'],
            c1_host['hostname'],
            constants.FORCE_LOCK_ACTION,
            mock.ANY)
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()

    def test_unsafe_force_lock_action_controller(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Lock host
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.FORCE_UNSAFE_LOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM lock pre check was not done
        self.mock_sm_api_lock_pre_check.assert_not_called()
        # Verify that the force lock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            c1_host['uuid'],
            c1_host['hostname'],
            constants.FORCE_UNSAFE_LOCK_ACTION,
            mock.ANY)
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()

    def test_unlock_action_controller_while_upgrading_kubelet(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        # Create a kube upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Mark the kube host as kubelet upgrading
        values = {'status': kubernetes.KUBE_HOST_UPGRADING_KUBELET}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertIn("Can not unlock controller-0 while upgrading "
                      "kubelet", response.json['error_message'])

    def test_force_unlock_action_controller_while_upgrading_kubelet(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        # Create a kube upgrade
        dbutils.create_test_kube_upgrade(
            from_version='v1.42.1',
            to_version='v1.42.2',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        # Mark the kube host as kubelet upgrading
        values = {'status': kubernetes.KUBE_HOST_UPGRADING_KUBELET}
        self.dbapi.kube_host_upgrade_update(1, values)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.FORCE_UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_unlock_action_worker(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        is_host_mock = mock.patch('sysinv.common.usm_service.is_host_next_to_be_deployed')
        is_host = is_host_mock.start()
        is_host.return_value = False
        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        # Unlock worker host
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the unlock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            w0_host['uuid'],
            w0_host['hostname'],
            constants.UNLOCK_ACTION,
            mock.ANY)
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the app reapply was checked
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was added to maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % w0_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_unlock_action_worker_while_locking(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_AVAILABLE,
            ihost_action=constants.LOCK_ACTION)
        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(
            w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        # Unlock worker host while lock action in progress
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)

        # Verify that the unlock was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertIn('Host unlock rejected due to in progress action %s' %
                      constants.LOCK_ACTION,
                      response.json['error_message'])

        result = self.get_json('/ihosts/%s' % w0_host['hostname'])
        self.assertEqual(constants.LOCK_ACTION, result['ihost_action'])

    def test_unlock_action_worker_while_force_locking(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_AVAILABLE,
            ihost_action=constants.FORCE_LOCK_ACTION)
        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(
            w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        # Unlock worker host while lock action in progress
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)

        # Verify that the unlock was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertIn('Host unlock rejected due to in progress action %s' %
                      constants.FORCE_LOCK_ACTION,
                      response.json['error_message'])

        result = self.get_json('/ihosts/%s' % w0_host['hostname'])
        self.assertEqual(constants.FORCE_LOCK_ACTION, result['ihost_action'])

    def test_lock_action_worker(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Lock worker host
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM lock pre check was not done
        self.mock_sm_api_lock_pre_check.assert_not_called()
        # Verify that the lock was sent to the VIM
        self.mock_vim_api_host_action.assert_called_with(
            mock.ANY,
            w0_host['uuid'],
            w0_host['hostname'],
            constants.LOCK_ACTION,
            mock.ANY)
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % w0_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_unlock_action_storage(self):
        # Note: Can't do storage host testcases yet because additional code
        # is required to populate the storage (OSDs) for the host.
        self.skipTest("Not yet implemented")

    def test_lock_action_storage(self):
        # Note: Can't do storage host testcases yet because additional code
        # is required to populate the storage (OSDs) for the host.
        self.skipTest("Not yet implemented")

    def test_worker_unlock_during_kernel_configuration(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        kernel_config_time = datetime.datetime.now()
        kernel_config_time_str = \
            kernel_config_time.strftime(constants.KERNEL_CONFIG_STATUS_FORMAT)
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            kernel_config_status=kernel_config_time_str)

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        w0_hostname = w0_host['hostname']

        is_host_mock = mock.patch('sysinv.common.usm_service.is_host_next_to_be_deployed')
        is_host = is_host_mock.start()
        is_host.return_value = False
        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        response = self._patch_host_action(
            w0_hostname, constants.UNLOCK_ACTION,
            'sysinv-test', expect_errors=True)

        # Verify that the unlock was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.BAD_REQUEST)
        self.assertTrue(response.json['error_message'])
        self.assertIn(f"Can not unlock {w0_hostname} "
                      "kernel configuration in progress",
                      response.json['error_message'])

    def test_worker_unlock_after_kernel_configuration_expired(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        kernel_config_time = \
            datetime.datetime.now() + constants.KERNEL_CONFIG_STATUS_EXPIRY
        kernel_config_time_str = \
            kernel_config_time.strftime(constants.KERNEL_CONFIG_STATUS_FORMAT)
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            kernel_config_status=kernel_config_time_str)

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        w0_hostname = w0_host['hostname']

        is_host_mock = mock.patch('sysinv.common.usm_service.is_host_next_to_be_deployed')
        is_host = is_host_mock.start()
        is_host.return_value = False
        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        response = self._patch_host_action(
            w0_hostname, constants.UNLOCK_ACTION,
            'sysinv-test', expect_errors=True)

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_worker_force_unlock_during_kernel_configuration(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        kernel_config_time = datetime.datetime.now()
        kernel_config_time_str = \
            kernel_config_time.strftime(constants.KERNEL_CONFIG_STATUS_FORMAT)
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            kernel_config_status=kernel_config_time_str)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        w0_hostname = w0_host['hostname']
        response = self._patch_host_action(
            w0_hostname, constants.FORCE_UNLOCK_ACTION,
            'sysinv-test')

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_worker_unlock_during_kernel_configuration_invalid_string(self):
        """
        Test that kernel_config_status won't block host-unlock if the string
        is not in the correct datetime format
        """
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        kernel_config_str = 'config_pending'
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            kernel_config_status=kernel_config_str)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        w0_hostname = w0_host['hostname']
        response = self._patch_host_action(
            w0_hostname, constants.UNLOCK_ACTION,
            'sysinv-test')

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_controller_unlock_while_runtime_manifest_pending(self):
        """
        Test that a pending grub runtime manifest will block host-unlock
        """
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        personalities = [constants.CONTROLLER]
        classes = helper.get_blocking_runtime_manifest_list()
        dbutils.create_test_runtime_config(personalities=personalities,
                                           classes=classes,
                                           host_uuids=[c0_host.uuid],
                                           host_id=c0_host.id)

        # Unlock host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    def test_worker_unlock_while_runtime_manifest_pending(self):
        """
        Test that a pending grub runtime manifest will block host-unlock
        """
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_addresses(w0_host.hostname)

        personalities = [constants.WORKER]
        classes = helper.get_blocking_runtime_manifest_list()
        dbutils.create_test_runtime_config(personalities=personalities,
                                           classes=classes,
                                           host_uuids=[w0_host.uuid],
                                           host_id=w0_host.id)

        # Unlock host
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])

    def test_storage_unlock_while_runtime_manifest_pending(self):
        # Note: Can't do storage host testcases yet because additional code
        # is required to populate the storage (OSDs) for the host.
        self.skipTest("Not yet implemented")

    def test_controller_unlock_while_runtime_manifest_pending_expires(self):
        """
        Test that a grub runtime manifest will not block host-unlock
        if it has been applied already
        """
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(c0_host)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=c0_host.id,
                               pv_state='provisioned')

        personalities = [constants.CONTROLLER]
        classes = helper.get_blocking_runtime_manifest_list()
        rc = dbutils.create_test_runtime_config(personalities=personalities,
                                                classes=classes,
                                                host_uuids=[c0_host.uuid],
                                                host_id=c0_host.id)

        # update runtime config - simulates config applied
        config_uuid = rc.get('config_uuid')
        runtime_state = constants.RUNTIME_CONFIG_STATE_APPLIED
        dbutils.update_test_runtime_config(config_uuid=config_uuid,
                                           state=runtime_state,
                                           host_id=c0_host.id)

        response = self._patch_host_action(c0_host['hostname'],
                                            constants.UNLOCK_ACTION,
                                            'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_worker_unlock_while_runtime_manifest_pending_expires(self):
        """
        Test that a grub runtime manifest will not block host-unlock
        if it has been applied already
        """
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        personalities = [constants.WORKER]
        classes = helper.get_blocking_runtime_manifest_list()
        rc = dbutils.create_test_runtime_config(personalities=personalities,
                                                classes=classes,
                                                host_uuids=[w0_host.uuid],
                                                host_id=w0_host.id)

        # update runtime config - simulates config applied
        config_uuid = rc.get('config_uuid')
        runtime_state = constants.RUNTIME_CONFIG_STATE_APPLIED
        dbutils.update_test_runtime_config(config_uuid=config_uuid,
                                           state=runtime_state,
                                           host_id=w0_host.id)
        # Unlock host
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.UNLOCK_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_storage_unlock_while_runtime_manifest_pending_expires(self):
        # Note: Can't do storage host testcases yet because additional code
        # is required to populate the storage (OSDs) for the host.
        self.skipTest("Not yet implemented")


class TestPatchStdDuplexControllerAction(TestHost):

    def test_swact_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='89fbefe7-7b43-4bd2-9500-663b33df2e57',
            config_applied='89fbefe7-7b43-4bd2-9500-663b33df2e57')

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target=None,
            config_applied=None)

        # Swact to controller-0
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM swact pre check was done
        self.mock_sm_api_swact_pre_check.assert_called_with(c1_host['hostname'],
                                                            timeout=mock.ANY)
        # Verify that the swact was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_swact_action_config_out_of_date_on_active(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='89fbefe7-7b43-4bd2-9500-663b33df2e57',
            config_applied='f9fbefe7-7b43-4bd2-9500-663b33df2e57')

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='b447d703-b581-4bf6-bcbd-f99ddcbe4663',
            config_applied='b447d703-b581-4bf6-bcbd-f99ddcbe4663')

        # controller-0 already active, per comment 'Behave as if the API is
        # running on controller-0'; so swact from controller-1 is allowed
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_swact_action_from_config_out_of_date(self):
        # Create active controller-0 with config out of date
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='89fbefe7-7b43-4bd2-9500-663b33df2e57',
            config_applied='f9fbefe7-7b43-4bd2-9500-663b33df2e57')

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='b447d703-b581-4bf6-bcbd-f99ddcbe4663',
            config_applied='b447d703-b581-4bf6-bcbd-f99ddcbe4663')

        # Swact from active controller-0 to controller-1
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test')

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_swact_action_to_config_out_of_date(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='d1fd40ca-9306-44c8-a100-671f22111114',
            config_applied='d1fd40ca-9306-44c8-a100-671f22111114')

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            config_target='89fbefe7-7b43-4bd2-9500-663b33df2e57',
            config_applied='f9fbefe7-7b43-4bd2-9500-663b33df2e57')

        # controller-0 already active, swact from controller-0
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("%s target Config %s not yet applied. " % (
                      c1_host['hostname'], c1_host['config_target']),
                      response.json['error_message'])

    def test_force_swact_action(self):
        # Create controller-0 in disabled state so force swact is required
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_DISABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Swact to controller-0
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.FORCE_SWACT_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the SM swact pre check was not done
        self.mock_sm_api_swact_pre_check.assert_not_called()
        # Verify that the swact was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_reset_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Reset controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.RESET_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the reset was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_reboot_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Reboot controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.REBOOT_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the reboot was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_reinstall_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Reinstall controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.REINSTALL_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the host config was removed
        self.fake_conductor_api.remove_host_config.assert_called_with(
            mock.ANY, c1_host['uuid'])
        # Verify that the reinstall was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the apps reapply was called
        self.fake_conductor_api.evaluate_apps_reapply.assert_called_once()
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_poweron_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Poweron controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.POWERON_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the poweron was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_poweroff_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Poweroff controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.POWEROFF_ACTION,
                                           'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the poweroff was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_lock_action_worker_while_updating_device_image(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Set the in-progress flag on the worker node which is normally set
        # by fpga-agent
        values = {'device_image_update': device.DEVICE_IMAGE_UPDATE_IN_PROGRESS}
        self.dbapi.ihost_update(w0_host.uuid, values)

        # Lock worker host
        response = self._patch_host_action(w0_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Rejected: Cannot lock %s while device image update "
                      "is in progress." % w0_host['hostname'],
                      response.json['error_message'])

    def test_swact_action_controller_while_updating_device_image(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Set the in-progress flag on the worker node which is normally set
        # by the fpga-agent
        values = {'device_image_update': device.DEVICE_IMAGE_UPDATE_IN_PROGRESS}
        self.dbapi.ihost_update(c1_host.uuid, values)

        # Swact controller host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Rejected: Cannot swact %s while %s is updating device "
                      "images." % (c0_host['hostname'], c1_host['hostname']),
                      response.json['error_message'])

    def test_swact_action_controller_while_kube_rootca_pods_update(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create kube rootca update updating pods on phase trust-both-cas
        dbutils.create_test_kube_rootca_update(state=kubernetes.KUBE_ROOTCA_UPDATING_PODS_TRUSTBOTHCAS)

        # Swact controller host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Can not swact %s while kubernetes root ca "
                      "update phase in progress. Wait for update "
                      "phase to complete." % c0_host['hostname'],
                      response.json['error_message'])

    def test_swact_action_controller_while_kube_rootca_host_update(self):
        # Create controller-0
        c0_host = self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create kubernetes rootca update for the host and set it with phase in progress
        dbutils.create_test_kube_rootca_update(state=kubernetes.KUBE_ROOTCA_UPDATING_HOST_UPDATECERTS)
        dbutils.create_test_kube_rootca_host_update(host_id=c0_host['id'],
                                                    state=kubernetes.KUBE_ROOTCA_UPDATING_HOST_UPDATECERTS)

        # Swact controller host
        response = self._patch_host_action(c0_host['hostname'],
                                           constants.SWACT_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(http_client.BAD_REQUEST, response.status_int)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Can not swact %s while kubernetes root ca "
                      "update phase is in progress. Wait for update "
                      "phase to complete on host." % c0_host['hostname'],
                      response.json['error_message'])


class TestPatchStdDuplexControllerVIM(TestHost):

    def test_vim_services_enabled_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            vim_progress_status='')

        # Enable services on controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.VIM_SERVICES_ENABLED,
                                           'vim')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the services enabled was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host was updated
        self.fake_conductor_api.iplatform_update_by_ihost.assert_called_with(
            mock.ANY, c1_host['uuid'], mock.ANY)
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the vim_progress_status was updated
        self.assertEqual(constants.VIM_SERVICES_ENABLED,
                         result['vim_progress_status'])

    def test_vim_services_disabled_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            vim_progress_status='',
            ihost_action=constants.LOCK_ACTION)

        # Disable services on controller-1
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.VIM_SERVICES_DISABLED,
                                           'vim')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the services disabled was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was modified in maintenance
        self.mock_mtce_api_host_modify.assert_called_once()
        # Verify that the host was updated
        self.fake_conductor_api.iplatform_update_by_ihost.assert_called_with(
            mock.ANY, c1_host['uuid'], mock.ANY)
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the vim_progress_status was updated
        self.assertEqual(constants.VIM_SERVICES_DISABLED,
                         result['vim_progress_status'])

    def test_vim_services_disable_failed_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            vim_progress_status='',
            ihost_action=constants.LOCK_ACTION)

        # Disable fail services on controller-1
        response = self._patch_host_action(
            c1_host['hostname'],
            constants.VIM_SERVICES_DISABLE_FAILED,
            'vim')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the services disable failed was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host was not updated
        self.fake_conductor_api.iplatform_update_by_ihost.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the vim_progress_status was updated
        self.assertEqual(constants.VIM_SERVICES_DISABLE_FAILED,
                         result['vim_progress_status'])

    def test_vim_services_disable_extend_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            vim_progress_status='',
            ihost_action=constants.LOCK_ACTION)

        # Disable extend services on controller-1
        response = self._patch_host_action(
            c1_host['hostname'],
            constants.VIM_SERVICES_DISABLE_EXTEND,
            'vim')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the services disable extend was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host was not updated
        self.fake_conductor_api.iplatform_update_by_ihost.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the vim_progress_status was not updated
        self.assertEqual('', result['vim_progress_status'])

    def test_vim_services_delete_failed_action(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            vim_progress_status='',
            ihost_action=constants.LOCK_ACTION)

        # Delete fail services on controller-1
        response = self._patch_host_action(
            c1_host['hostname'],
            constants.VIM_SERVICES_DELETE_FAILED,
            'vim')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the services disable failed was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was not configured
        self.fake_conductor_api.configure_ihost.assert_not_called()
        # Verify that the app reapply evaluate was not configured
        self.fake_conductor_api.evaluate_app_reapply.assert_not_called()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host was not updated
        self.fake_conductor_api.iplatform_update_by_ihost.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c1_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])
        # Verify that the vim_progress_status was updated
        self.assertEqual(constants.VIM_SERVICES_DELETE_FAILED,
                         result['vim_progress_status'])

    def test_subfunction_config_action(self):
        # Create controller-0 (AIO)
        c0_host = self._create_controller_0(
            subfunction=constants.WORKER,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Get the disk created by _create_test_host
        disk = self.dbapi.idisk_get(1, c0_host['id'])
        # Configure nova-local LVG
        self.dbapi.ilvg_create(
            c0_host['id'],
            dbutils.get_test_lvg(lvm_vg_name=constants.LVG_NOVA_LOCAL))
        self.dbapi.ipv_create(
            c0_host['id'],
            dbutils.get_test_pv(lvm_vg_name=constants.LVG_NOVA_LOCAL,
                                disk_or_part_uuid=disk.uuid))

        # Configure subfunction
        response = self._patch_host_action(
            c0_host['hostname'],
            constants.SUBFUNCTION_CONFIG_ACTION,
            'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # Verify that the configure was not sent to the VIM
        self.mock_vim_api_host_action.assert_not_called()
        # Verify that the host was configured
        self.fake_conductor_api.configure_ihost.assert_called_once()
        # Verify that the host was not modified in maintenance
        self.mock_mtce_api_host_modify.assert_not_called()
        # Verify that the host action was cleared
        result = self.get_json('/ihosts/%s' % c0_host['hostname'])
        self.assertEqual(constants.NONE_ACTION, result['action'])

    def test_bad_action(self):
        # Create controller-0
        host = self._create_controller_0(
            availability=constants.AVAILABILITY_ONLINE)

        # Verify that the action was rejected
        self.assertRaises(webtest.app.AppError,
                          self.patch_json,
                          '/ihosts/%s' % host['hostname'],
                          [{'path': '/action',
                            'value': 'badaction',
                            'op': 'replace'}],
                          headers={'User-Agent': 'sysinv-test'})


class TestHostPTPValidation(TestHost):
    def test_ptp_unlock_valid(self):
        ptp = self.dbapi.ptp_get_one()
        ptp_uuid = ptp.uuid
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            clock_synchronization=constants.PTP,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        # Host with PTP must have at least one ptp interface
        interface = {
            'forihostid': w0_host['id'],
            'ifname': 'ptpif',
            'iftype': constants.INTERFACE_TYPE_ETHERNET,
            'imac': '02:11:22:33:44:11',
            'ifclass': constants.INTERFACE_CLASS_PLATFORM,
            'ptp_role': constants.INTERFACE_PTP_ROLE_MASTER
        }
        ptp_if = dbutils.create_test_interface(**interface)

        p = mock.patch('sysinv.common.usm_service.get_host_deploy')
        get_host_deploy = p.start()
        get_host_deploy.return_value = None
        self.addCleanup(p.stop)

        response = self._patch_host_action(
            w0_host['hostname'], constants.UNLOCK_ACTION, 'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

        # With UDP transport all host PTP interfaces must have an IP

        self.dbapi.ptp_update(ptp_uuid, {'transport': constants.PTP_TRANSPORT_UDP})
        address = {'interface_id': ptp_if.id,
                   'family': 4,
                   'prefix': 24,
                   'address': '192.168.1.2'}
        dbutils.create_test_address(**address)
        response = self._patch_host_action(
            w0_host['hostname'], constants.UNLOCK_ACTION, 'sysinv-test')
        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)

    def test_ptp_unlock_invalid(self):
        ptp = self.dbapi.ptp_get_one()
        ptp_uuid = ptp.uuid
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create worker-0
        w0_host = self._create_worker(
            mgmt_ip='192.168.204.5',
            clock_synchronization=constants.PTP,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_LOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)
        self._create_test_host_platform_interface(w0_host)
        self._create_test_host_cpus(w0_host, platform=1, vswitch=2, application=12)
        self._create_test_host_addresses(w0_host.hostname)

        dbutils.create_test_pv(lvm_vg_name='cgts-vg',
                               forihostid=w0_host.id,
                               pv_state='provisioned')

        # Host with PTP must have at least one ptp interface
        response = self._patch_host_action(
            w0_host['hostname'], constants.UNLOCK_ACTION, 'sysinv-test', expect_errors=True)
        self.assertEqual(response.status_code, http_client.BAD_REQUEST)
        self.assertTrue(response.json['error_message'])
        self.assertIn("Hosts with PTP clock synchronization must have at least one", response.json['error_message'])

        # With UDP transport all host PTP interfaces must have an IP
        interface = {
            'forihostid': w0_host['id'],
            'ifname': 'ptpif',
            'iftype': constants.INTERFACE_TYPE_ETHERNET,
            'imac': '02:11:22:33:44:11',
            'ifclass': constants.INTERFACE_CLASS_PLATFORM,
            'ptp_role': constants.INTERFACE_PTP_ROLE_MASTER
        }
        dbutils.create_test_interface(**interface)
        self.dbapi.ptp_update(ptp_uuid, {'transport': constants.PTP_TRANSPORT_UDP})

        response = self._patch_host_action(
            w0_host['hostname'], constants.UNLOCK_ACTION, 'sysinv-test', expect_errors=True)
        self.assertEqual(response.status_code, http_client.BAD_REQUEST)
        self.assertTrue(response.json['error_message'])
        self.assertIn("All PTP interfaces must have an associated address", response.json['error_message'])


class PostControllerHostTestCase(TestPostControllerMixin, TestHost,
                                 dbbase.ControllerHostTestCase):
    pass


class PostWorkerHostTestCase(TestPostWorkerMixin, TestHost,
                             dbbase.ControllerHostTestCase):
    pass


class PostEdgeworkerHostTestCase(TestPostEdgeworkerMixin, TestHost,
                             dbbase.ControllerHostTestCase):
    pass


class PostAIOHostTestCase(TestPostControllerMixin, TestHost,
                          dbbase.AIOHostTestCase):
    pass


class PostAIODuplexHostTestCase(TestPostControllerMixin, TestHost,
                                dbbase.AIODuplexHostTestCase):
    pass


class PostAIODuplexDirectHostTestCase(TestPostControllerMixin, TestHost,
                                      dbbase.AIODuplexDirectHostTestCase):
    pass


class PatchControllerHostTestCase(
        TestPatchStdDuplexControllerVIM,
        TestPatchStdDuplexControllerAction,
        TestPatch):
    pass


class PatchAIOHostTestCase(TestPatch):

    system_type = constants.TIS_AIO_BUILD

    def setUp(self):
        super(PatchAIOHostTestCase, self).setUp()


class PatchAIOSimplexHostTestCase(PatchAIOHostTestCase):
    system_mode = constants.SYSTEM_MODE_SIMPLEX


class PatchAIODuplexHostTestCase(PatchAIOHostTestCase):
    system_mode = constants.SYSTEM_MODE_DUPLEX


class PatchAIODuplexDirectHostTestCase(PatchAIOHostTestCase):
    system_mode = constants.SYSTEM_MODE_DUPLEX_DIRECT


class RejectMaintananceActionByAppTestCase(TestHost):
    def an_app_rejected_the_maintanance_action(self, *args):
        from sysinv.openstack.common.rpc import common as rpc_common
        raise rpc_common.RemoteError("")

    def test_lock_rejected_action_controller(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Simulate an app that rejects any action it is asked for
        self.fake_conductor_api.mtc_action_apps_semantic_checks.side_effect = \
            self.an_app_rejected_the_maintanance_action

        # Lock host
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.LOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.BAD_REQUEST)
        self.assertTrue(response.json['error_message'])
        self.assertIn("{} action semantic check failed by app"
                      "".format(constants.LOCK_ACTION.capitalize()),
                      response.json['error_message'])

    def test_force_lock_not_rejected_action_controller(self):
        # Create controller-0
        self._create_controller_0(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Create controller-1
        c1_host = self._create_controller_1(
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE)

        # Simulate an app that rejects any action it is asked for
        self.fake_conductor_api.mtc_action_apps_semantic_checks.side_effect = \
            self.an_app_rejected_the_maintanance_action

        # Force lock host
        response = self._patch_host_action(c1_host['hostname'],
                                           constants.FORCE_LOCK_ACTION,
                                           'sysinv-test',
                                           expect_errors=True)

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)


class TestHostModifyCPUMaxFrequency(TestHost):
    def setUp(self):
        super(TestHostModifyCPUMaxFrequency, self).setUp()
        self.real_service_parameter_get_one = self.dbapi.service_parameter_get_one
        service_parameter = mock.Mock()
        service_parameter.value = 80
        self.dbapi.service_parameter_get_one = mock.Mock(
            return_value=service_parameter)

    def tearDown(self):
        super(TestHostModifyCPUMaxFrequency, self).tearDown()
        self.dbapi.service_parameter_get_one = self.real_service_parameter_get_one

    def test_host_max_cpu_mhz_configured_not_configurable(self):
        worker = self._create_worker(
            max_cpu_mhz_configured=None,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            capabilities={constants.IHOST_IS_MAX_CPU_MHZ_CONFIGURABLE:
                          constants.NOT_CONFIGURABLE})

        self.assertRaises(
            webtest.app.AppError,
            self._patch_host,
            worker.get('hostname'),
            [{'path': '/max_cpu_mhz_configured',
            'value': '283487',
            'op': 'replace'}],
            'sysinv-test')

    def test_host_max_cpu_mhz_configured_configurable_bad_values(self):
        worker = self._create_worker(
            max_cpu_mhz_configured=None,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            capabilities={constants.IHOST_IS_MAX_CPU_MHZ_CONFIGURABLE:
                          constants.CONFIGURABLE})

        for bad_value in ['AAAAA', '1A1A1A1', '-1', '0']:
            self.assertRaises(
                webtest.app.AppError,
                self._patch_host,
                worker.get('hostname'),
                [{'path': '/max_cpu_mhz_configured',
                'value': bad_value,
                'op': 'replace'}],
                'sysinv-test')

    def test_host_max_cpu_mhz_configured_default(self):
        max_cpu_mhz_allowed = 1000000

        worker = self._create_worker(
            max_cpu_mhz_configured=None,
            max_cpu_mhz_allowed=max_cpu_mhz_allowed,
            invprovision=constants.PROVISIONED,
            administrative=constants.ADMIN_UNLOCKED,
            operational=constants.OPERATIONAL_ENABLED,
            availability=constants.AVAILABILITY_ONLINE,
            capabilities={constants.IHOST_IS_MAX_CPU_MHZ_CONFIGURABLE:
                          constants.CONFIGURABLE})

        response = self._patch_host(
            worker.get('hostname'),
            [{'path': '/max_cpu_mhz_configured',
            'value': 'max_cpu_mhz_allowed',
            'op': 'replace'}],
            'sysinv-test')

        self.assertEqual(response.content_type, 'application/json')
        self.assertEqual(response.status_code, http_client.OK)


class TestMultiplexControllerNaming(base.FunctionalTest):
    """A new controller takes the lowest free unit number."""

    def setUp(self):
        super(TestMultiplexControllerNaming, self).setUp()
        self.controller = host_controller.HostController()
        p = mock.patch('sysinv.common.utils.is_multiplex_system',
                       return_value=True)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(host_controller.pecan, 'request')
        self.mock_request = p.start()
        self.addCleanup(p.stop)

    def _existing(self, *units):
        self.mock_request.dbapi.ihost_get_by_personality.return_value = [
            {'hostname': 'controller-%d' % u} for u in units]

    def _setup(self, **requested):
        ihost = {'personality': constants.CONTROLLER}
        ihost.update(requested)
        self.controller._controller_storage_node_setup(ihost)
        return ihost

    def test_next_number_when_numbers_are_dense(self):
        self._existing(0, 1, 2)
        ihost = self._setup()
        self.assertEqual('controller-3', ihost['hostname'])
        self.assertEqual(3, ihost['unit_number'])

    def test_a_deleted_number_is_reused(self):
        # controller-2 was deleted, controller-3 is still there.
        self._existing(0, 1, 3)
        ihost = self._setup()
        self.assertEqual('controller-2', ihost['hostname'])
        self.assertEqual(2, ihost['unit_number'])

    def test_lowest_of_several_gaps_is_taken(self):
        self._existing(0, 1, 4, 6)
        ihost = self._setup()
        self.assertEqual('controller-2', ihost['hostname'])

    def test_number_beyond_seven_is_accepted(self):
        self._existing(*range(0, 8))
        ihost = self._setup()
        self.assertEqual('controller-8', ihost['hostname'])
        self.assertEqual(8, ihost['unit_number'])

    def test_requested_name_that_is_not_the_lowest_free_is_rejected(self):
        self._existing(0, 1, 3)
        exc = self.assertRaises(wsme.exc.ClientSideError, self._setup,
                                hostname='controller-4')
        self.assertIn('lowest free unit number', str(exc))
        self.assertIn('controller-2', str(exc))

    def test_requested_name_that_is_the_lowest_free_is_accepted(self):
        self._existing(0, 1, 3)
        ihost = self._setup(hostname='controller-2')
        self.assertEqual('controller-2', ihost['hostname'])

    def test_name_left_over_on_the_record_is_not_a_request(self):
        # On the patch path ihost_patch carries the stored name; only a
        # hostname in the delta was asked for by the user.
        self._existing(0, 1, 3)
        hostupdate = mock.Mock(delta=['personality'],
                               ihost_patch={'personality':
                                            constants.CONTROLLER,
                                            'hostname': 'old-name'})
        self.controller._controller_storage_node_setup(
            hostupdate.ihost_patch, hostupdate)
        hostupdate.ihost_val_update.assert_any_call(
            {'hostname': 'controller-2', 'unit_number': 2})

    def test_name_in_the_delta_is_checked(self):
        self._existing(0, 1, 3)
        hostupdate = mock.Mock(delta=['personality', 'hostname'],
                               ihost_patch={'personality':
                                            constants.CONTROLLER,
                                            'hostname': 'controller-4'})
        self.assertRaises(wsme.exc.ClientSideError,
                          self.controller._controller_storage_node_setup,
                          hostupdate.ihost_patch, hostupdate)


class TestMultiplexLockChecks(base.FunctionalTest):
    """Quorum-based lock guard and the Service Manager pair guard."""

    UP = {'administrative': constants.ADMIN_UNLOCKED,
          'operational': constants.OPERATIONAL_ENABLED,
          'availability': constants.AVAILABILITY_AVAILABLE,
          'invprovision': constants.PROVISIONED,
          'ihost_action': None}
    LOCKED = dict(administrative=constants.ADMIN_LOCKED,
                  operational=constants.OPERATIONAL_DISABLED,
                  availability=constants.AVAILABILITY_ONLINE)
    DOWN = dict(operational=constants.OPERATIONAL_DISABLED,
                availability=constants.AVAILABILITY_OFFLINE)
    # Maintenance reports a failed host as disabled-failed; sysinv has no
    # constant for the 'failed' availability.
    FAILED = dict(operational=constants.OPERATIONAL_DISABLED,
                  availability='failed')

    def setUp(self):
        super(TestMultiplexLockChecks, self).setUp()
        p = mock.patch.object(host_controller.pecan, 'request')
        self.mock_request = p.start()
        self.addCleanup(p.stop)

    def _host(self, unit, **state):
        row = dict(self.UP, uuid='uuid-%d' % unit,
                   hostname='controller-%d' % unit)
        row.update(state)
        return row

    def _lock(self, target, *others):
        hosts = [target] + list(others)
        self.mock_request.dbapi.ihost_get_by_personality.return_value = hosts
        hostupdate = mock.Mock(ihost_orig=target)
        host_controller.HostController._check_multiplex_lock_controller(
            hostupdate)

    def _rejected(self, *args):
        return self.assertRaises(wsme.exc.ClientSideError, self._lock, *args)

    def test_lock_allowed_when_everything_is_up(self):
        self._lock(self._host(1), self._host(0), self._host(2))

    def test_a_controller_being_added_is_not_counted(self):
        # Three provisioned controllers and a fourth added but not
        # installed: etcd has three voters and tolerates one, so a lock of
        # an enabled controller is allowed.
        adding = dict(self.LOCKED, invprovision=constants.UNPROVISIONED)
        self._lock(self._host(2), self._host(0), self._host(1),
                   self._host(3, **adding))

    def test_three_controllers_tolerate_one_locked(self):
        exc = self._rejected(self._host(1), self._host(0),
                             self._host(2, **self.LOCKED))
        self.assertEqual(
            "controller-1 : Rejected: a multiplex system with 3 controllers "
            "keeps its etcd quorum with at most 1 locked or down, and "
            "controller-2 is already locked or down.", str(exc))

    def test_two_provisioned_controllers_reject_with_no_down_list(self):
        # While controller-2 is still being added only the SM pair is
        # provisioned, so no member can be spared and none is down yet.
        exc = self._rejected(self._host(1), self._host(0))
        self.assertEqual(
            "controller-1 : Rejected: a multiplex system with 2 controllers "
            "keeps its etcd quorum with at most 0 locked or down.", str(exc))

    def test_a_controller_being_locked_counts_as_locked(self):
        for action in (constants.LOCK_ACTION, constants.FORCE_LOCK_ACTION):
            self._rejected(self._host(1), self._host(0),
                           self._host(2, ihost_action=action))

    def test_a_down_controller_counts_against_the_quorum(self):
        self._rejected(self._host(1), self._host(0),
                       self._host(2, **self.DOWN))

    def test_degraded_controller_is_still_guarded(self):
        # A degraded controller is a running member, so locking it with
        # another member down still costs the quorum.
        degraded = dict(availability=constants.AVAILABILITY_DEGRADED)
        self._rejected(self._host(1, **degraded), self._host(0),
                       self._host(2, **self.DOWN))

    def test_degraded_peer_still_counts_as_a_member(self):
        degraded = dict(availability=constants.AVAILABILITY_DEGRADED)
        self._lock(self._host(1), self._host(0, **degraded), self._host(2))

    def test_locking_an_offline_controller_is_allowed(self):
        self._lock(self._host(2, **self.DOWN), self._host(0), self._host(1))

    def test_locking_a_disabled_failed_controller_is_allowed(self):
        self._lock(self._host(2, **self.FAILED), self._host(0),
                   self._host(1))

    def test_a_failed_controller_can_be_locked_while_another_is_locked(self):
        # Locking a controller that is already down takes no member away.
        self._lock(self._host(2, **self.FAILED), self._host(0),
                   self._host(1, **self.LOCKED))

    def test_five_controllers_tolerate_two_locked_or_down(self):
        self._lock(self._host(3), self._host(0), self._host(1),
                   self._host(2, **self.LOCKED), self._host(4))

    def test_five_controllers_reject_a_third(self):
        exc = self._rejected(self._host(3), self._host(0), self._host(1),
                             self._host(2, **self.LOCKED),
                             self._host(4, **self.DOWN))
        self.assertIn("at most 2 locked or down, and controller-2, "
                      "controller-4 are already locked or down", str(exc))

    def test_seven_controllers_tolerate_three_locked_or_down(self):
        self._lock(self._host(6), self._host(0), self._host(1),
                   self._host(2, **self.LOCKED), self._host(3, **self.DOWN),
                   self._host(4), self._host(5))

    def test_seven_controllers_reject_a_fourth(self):
        exc = self._rejected(self._host(6), self._host(0), self._host(1),
                             self._host(2, **self.LOCKED),
                             self._host(3, **self.DOWN),
                             self._host(4, **self.FAILED), self._host(5))
        self.assertIn("with 7 controllers keeps its etcd quorum with at most "
                      "3 locked or down", str(exc))

    def _sm_check(self, action, target, *others, **kwargs):
        hosts = [target] + list(others)
        self.mock_request.dbapi.ihost_get_by_personality.return_value = hosts
        self.mock_request.dbapi.isystem_get_one.return_value = mock.Mock(
            system_mode=constants.SYSTEM_MODE_MULTIPLEX)
        host_controller.HostController._check_multiplex_sm_controller_remains(
            dict(target, personality=constants.CONTROLLER), action, **kwargs)

    def test_delete_of_a_locked_online_controller_at_three_is_allowed(self):
        # As on duplex, a locked controller can be deleted to replace it,
        # whether it is powered on or not.
        self._sm_check(constants.DELETE_ACTION, self._host(2, **self.LOCKED),
                       self._host(0), self._host(1))
        self._sm_check(constants.DELETE_ACTION, self._host(1, **self.LOCKED),
                       self._host(0), self._host(2))

    def test_delete_of_an_sm_controller_needs_the_other_in_service(self):
        exc = self.assertRaises(
            wsme.exc.ClientSideError, self._sm_check, constants.DELETE_ACTION,
            self._host(1, **self.LOCKED), self._host(0, **self.DOWN),
            self._host(2))
        self.assertEqual(
            "controller-1 : Rejected: host-delete would leave no Service "
            "Manager controller (controller-0 or controller-1) unlocked and "
            "enabled.", str(exc))

    def test_delete_with_a_degraded_mate_is_allowed(self):
        degraded = dict(availability=constants.AVAILABILITY_DEGRADED)
        self._sm_check(constants.DELETE_ACTION, self._host(1, **self.LOCKED),
                       self._host(0, **degraded), self._host(2))

    def test_lock_with_a_degraded_mate_is_rejected(self):
        degraded = dict(availability=constants.AVAILABILITY_DEGRADED)
        exc = self.assertRaises(
            wsme.exc.ClientSideError, self._sm_check, constants.LOCK_ACTION,
            self._host(1), self._host(0, **degraded), self._host(2),
            require_available=True)
        self.assertEqual(
            "controller-1 : Rejected: host-lock would leave no Service "
            "Manager controller (controller-0 or controller-1) unlocked, "
            "enabled and not degraded.", str(exc))

    def test_force_lock_with_a_degraded_mate_is_allowed(self):
        degraded = dict(availability=constants.AVAILABILITY_DEGRADED)
        self._sm_check(constants.LOCK_ACTION, self._host(1),
                       self._host(0, **degraded), self._host(2),
                       require_available=False)

    def test_lock_of_an_sm_controller_needs_the_other_in_service(self):
        # Five controllers tolerate two out of service for etcd, but the
        # platform still needs one Service Manager controller.
        self.assertRaises(
            wsme.exc.ClientSideError, self._sm_check, constants.LOCK_ACTION,
            self._host(1), self._host(0, **self.LOCKED), self._host(2),
            self._host(3), self._host(4))

    def test_controllers_past_the_pair_are_not_held_by_the_sm_rule(self):
        self._sm_check(constants.DELETE_ACTION, self._host(2, **self.LOCKED),
                       self._host(0, **self.DOWN), self._host(1, **self.LOCKED))
