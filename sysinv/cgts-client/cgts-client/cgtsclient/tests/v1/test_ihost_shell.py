#
# Copyright (c) 2019-2025 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import mock
import testtools
import yaml

from cgtsclient.tests import test_shell
from cgtsclient.v1.ihost import ihost
from cgtsclient.v1.ihost import ihost_kernel
from cgtsclient.v1 import iHost_shell
from cgtsclient.v1.kube_host_upgrade import KubeHostUpgrade

FAKE_KUBE_HOST_UPGRADE = {
    'id': 100,
    'uuid': '65d3fa7e-1414-4a1d-83b1-42c6bcac48bf',
    'target_version': 'v1.42.3',
    'status': 'fake status',
    'control_plane_version': 'v1.42.2',
    'kubelet_version': 'v1.42.2',
    'host_id': 67,
}

FAKE_KUBE_HOST_UPGRADE_2 = {
    'id': 101,
    'uuid': '2044b22a-9fb3-4b62-9894-dcc6c0d0f791',
    'target_version': 'v1.42.3',
    'status': 'fake status',
    'control_plane_version': 'v1.42.3',
    'kubelet_version': 'v1.42.2',
    'host_id': 68,
}

FAKE_KUBE_HOST_UPGRADE_3 = {
    'id': 102,
    'uuid': '0061fd45-0545-48e5-aa1b-fc3c809dfd3c',
    'target_version': None,
    'status': None,
    'control_plane_version': 'N/A',
    'kubelet_version': 'N/A',
    'host_id': 69,
}

FAKE_IHOST = {
    'id': 67,
    'uuid': '7c4b5408-7097-4ab8-88fe-b8db156b1a8a',
    'hostname': 'controller-0',
    'personality': 'controller',
}

FAKE_IHOST_2 = {
    'id': 68,
    'uuid': '62adea84-4fd5-4c78-b59a-a8eda2f2861c',
    'hostname': 'controller-1',
    'personality': 'controller',
}

FAKE_IHOST_3 = {
    'id': 69,
    'uuid': '3a966002-14b9-4b96-bcf5-345ff50086b8',
    'hostname': 'storage-0',
    'personality': 'storage',
}

FAKE_KERNEL = {
    'hostname': 'controller-0',
    'kernel_provisioned': 'lowlatency',
    'kernel_running': 'lowlatency',
}


class HostTest(test_shell.ShellTest):

    def setUp(self):
        super(HostTest, self).setUp()

        # Mock the KubeHostUpgradeManager
        self.kube_host_upgrade_manager_list_result = [
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE, True)]

        def mock_kube_host_upgrade_manager_list(obj):
            return self.kube_host_upgrade_manager_list_result
        self.mocked_kube_host_upgrade_manager_list = mock.patch(
            'cgtsclient.v1.kube_host_upgrade.KubeHostUpgradeManager.list',
            mock_kube_host_upgrade_manager_list)
        self.mocked_kube_host_upgrade_manager_list.start()
        self.addCleanup(self.mocked_kube_host_upgrade_manager_list.stop)

        # Mock the ihostManager
        self.ihost_manager_list_result = [ihost(None, FAKE_IHOST, True)]

        def mock_ihost_manager_list(obj):
            return self.ihost_manager_list_result
        self.mocked_ihost_manager_list = mock.patch(
            'cgtsclient.v1.ihost.ihostManager.list',
            mock_ihost_manager_list)
        self.mocked_ihost_manager_list.start()
        self.addCleanup(self.mocked_ihost_manager_list.stop)

        self.ihost_manager_kube_upgrade_control_plane_result = \
            [ihost(None, FAKE_IHOST, True)]

        def mock_ihost_manager_kube_upgrade_control_plane(obj, hostid, force):
            return self.ihost_manager_kube_upgrade_control_plane_result
        self.mocked_ihost_manager_kube_upgrade_control_plane = mock.patch(
            'cgtsclient.v1.ihost.ihostManager.kube_upgrade_control_plane',
            mock_ihost_manager_kube_upgrade_control_plane)
        self.mocked_ihost_manager_kube_upgrade_control_plane.start()
        self.addCleanup(
            self.mocked_ihost_manager_kube_upgrade_control_plane.stop)

        def mock_ihost_manager_kube_upgrade_kubelet(obj, hostid, force):
            return self.ihost_manager_kube_upgrade_kubelet_result

        self.mocked_ihost_manager_kube_upgrade_kubelet = mock.patch(
            'cgtsclient.v1.ihost.ihostManager.kube_upgrade_kubelet',
            mock_ihost_manager_kube_upgrade_kubelet)
        self.mocked_ihost_manager_kube_upgrade_kubelet.start()
        self.addCleanup(
            self.mocked_ihost_manager_kube_upgrade_kubelet.stop)

    def test_kube_host_upgrade_list(self):
        self.make_env()

        # Use --nowrap to prevent failure when test run with small terminal
        results = self.shell("kube-host-upgrade-list --nowrap")
        self.assertIn(str(FAKE_IHOST['id']), results)
        self.assertIn(str(FAKE_IHOST['hostname']), results)
        self.assertIn(str(FAKE_IHOST['personality']), results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE['target_version']), results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE['control_plane_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE['kubelet_version']), results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE['status']), results)

    def test_kube_host_upgrade_list_multiple(self):
        self.make_env()
        self.kube_host_upgrade_manager_list_result = [
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_2, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_3, True),
        ]
        self.ihost_manager_list_result = [
            ihost(None, FAKE_IHOST, True),
            ihost(None, FAKE_IHOST_2, True),
            ihost(None, FAKE_IHOST_3, True),
        ]

        # Use --nowrap to prevent failure when test run with small terminal
        results = self.shell("kube-host-upgrade-list --nowrap")

        for fake_ihost in [FAKE_IHOST, FAKE_IHOST_2, FAKE_IHOST_3]:
            self.assertIn(str(fake_ihost['id']), results)
            self.assertIn(str(fake_ihost['hostname']), results)
            self.assertIn(str(fake_ihost['personality']), results)

        for fake_kube_host_upgrade in [FAKE_KUBE_HOST_UPGRADE,
                                       FAKE_KUBE_HOST_UPGRADE_2,
                                       FAKE_KUBE_HOST_UPGRADE_3]:
            self.assertIn(str(fake_kube_host_upgrade['target_version']),
                          results)
            self.assertIn(str(fake_kube_host_upgrade['control_plane_version']),
                          results)
            self.assertIn(str(fake_kube_host_upgrade['kubelet_version']),
                          results)
            self.assertIn(str(fake_kube_host_upgrade['status']),
                          results)

    def test_kube_host_upgrade_control_plane(self):
        self.make_env()
        self.ihost_manager_list_result = [ihost(None, FAKE_IHOST_2, True)]
        self.kube_host_upgrade_manager_list_result = [
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_2, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_3, True),
        ]
        self.ihost_manager_kube_upgrade_control_plane_result = \
            ihost(None, FAKE_IHOST_2, True)

        results = self.shell("kube-host-upgrade controller-1 control-plane --yes")

        self.assertIn(str(FAKE_IHOST_2['id']), results)
        self.assertIn(str(FAKE_IHOST_2['hostname']), results)
        self.assertIn(str(FAKE_IHOST_2['personality']), results)

        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['target_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['control_plane_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['kubelet_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['status']),
                      results)

    @mock.patch('cgtsclient.v1.ihost.ihostManager.list')
    def test_host_list(self, mock_list):
        # This unit test mocks returning a single controller-0 host through host-list
        fake_controller = {'id': '0',
                           'hostname': 'controller-0',
                           'personality': 'controller',
                           'administrative': 'unlocked',
                           'operational': 'enabled',
                           'availability': 'available'}
        mock_list.return_value = [ihost(None, fake_controller, True)]
        self.make_env()
        host_results = self.shell("host-list")
        self.assertIn('controller-0', host_results)
        self.assertNotIn('controller-1', host_results)

    def test_kube_host_upgrade_kubelet(self):
        self.make_env()
        self.ihost_manager_list_result = [ihost(None, FAKE_IHOST_2, True)]
        self.kube_host_upgrade_manager_list_result = [
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_2, True),
            KubeHostUpgrade(None, FAKE_KUBE_HOST_UPGRADE_3, True),
        ]
        self.ihost_manager_kube_upgrade_kubelet_result = \
            ihost(None, FAKE_IHOST_2, True)

        results = self.shell("kube-host-upgrade controller-1 kubelet --yes")

        self.assertIn(str(FAKE_IHOST_2['id']), results)
        self.assertIn(str(FAKE_IHOST_2['hostname']), results)
        self.assertIn(str(FAKE_IHOST_2['personality']), results)

        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['target_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['control_plane_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['kubelet_version']),
                      results)
        self.assertIn(str(FAKE_KUBE_HOST_UPGRADE_2['status']),
                      results)

    @mock.patch('cgtsclient.v1.ihost.ihostManager.host_kernel_show')
    def test_host_kernel_show(self, mock_host_kernel_show):
        """Returns a single kernel """
        self.make_env()
        mock_host_kernel_show.return_value = ihost_kernel(None,
                                                          FAKE_KERNEL,
                                                          True)
        results = self.shell("host-kernel-show --format=yaml "
                             f"{FAKE_KERNEL['hostname']}")
        kernel = yaml.safe_load(results)
        self.assertEqual(kernel['hostname'],
                         FAKE_KERNEL['hostname'])
        self.assertEqual(kernel['kernel_provisioned'],
                         FAKE_KERNEL['kernel_provisioned'])
        self.assertEqual(kernel['kernel_running'],
                         FAKE_KERNEL['kernel_running'])

    @mock.patch('cgtsclient.v1.ihost.ihostManager.vim_host_audit')
    def test_vim_host_audit(self, mock_vim_host_audit):
        self.make_env()
        mock_vim_host_audit.return_value = None
        results = self.shell(f"vim-host-audit {FAKE_IHOST['hostname']}")
        self.assertIn("Host audit initiated successfully", results)
        mock_vim_host_audit.assert_called_once_with(FAKE_IHOST['uuid'])


class HostShowUnitNumberTest(testtools.TestCase):
    """host-show lists unit_number for controllers that have one."""

    BASE = {'id': 1, 'uuid': '1be26c0b-03f2-4d2e-ae87-c02d7f33c123',
            'hostname': 'controller-2', 'personality': 'controller',
            'subfunctions': 'controller', 'peers': None,
            'install_state': None, 'install_state_info': None}

    def _shown(self, **values):
        fields = dict(self.BASE, **values)
        with mock.patch('cgtsclient.common.utils.print_dict_with_format') \
                as mock_print:
            iHost_shell._print_ihost_show(ihost(None, fields, True))
        return mock_print.call_args[0][0]

    def test_controller_unit_number_is_shown(self):
        data = self._shown(unit_number=2)
        self.assertEqual(2, data['unit_number'])

    def test_unit_number_zero_is_shown(self):
        data = self._shown(hostname='controller-0', unit_number=0)
        self.assertEqual(0, data['unit_number'])

    def test_controller_without_unit_number_is_not_shown(self):
        self.assertNotIn('unit_number', self._shown(unit_number=None))

    def test_worker_unit_number_is_not_shown(self):
        data = self._shown(hostname='compute-0', personality='worker',
                           subfunctions='worker', unit_number=0)
        self.assertNotIn('unit_number', data)

    def test_requested_columns_are_unchanged(self):
        fields = dict(self.BASE, unit_number=2)
        with mock.patch('cgtsclient.common.utils.print_dict_with_format') \
                as mock_print:
            iHost_shell._print_ihost_show(ihost(None, fields, True),
                                          columns=['hostname'])
        self.assertEqual({'hostname': 'controller-2'},
                         mock_print.call_args[0][0])
