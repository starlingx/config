#
# Copyright (c) 2023, 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the etcd utilities.
"""

import socket
import mock
import tempfile
from collections import OrderedDict
from subprocess import TimeoutExpired

from sysinv.tests import base
from sysinv.common import constants
from sysinv.common import etcd
from sysinv.common import exception
from sysinv.common import kubernetes
from sysinv.common import utils


class FakePopen(object):

    def __init__(self, **kwargs):
        self.fake_kill_called = False

    def communicate(self, timeout=60):
        return "Snapshot saved at", "fake err"

    def kill(self):
        self.fake_kill_called = True


FAKE_ETCD_CLUSTER = OrderedDict([('caFile', '/etc/etcd/ca.crt'),
                                ('certFile', '/etc/kubernetes/pki/apiserver-etcd-client.crt'),
                                ('endpoints', ['https://192.168.206.1:2379']),
                                ('keyFile', '/etc/kubernetes/pki/apiserver-etcd-client.key')])


class TestEtcd(base.TestCase):

    def setUp(self):
        super(TestEtcd, self).setUp()

        self.fake_configmap_data = kubernetes.client.V1ConfigMap(
            api_version='v1',
            data={'ClusterConfiguration': 'apiServer:\n'
                                            '  certSANs:\n'
                                            '  - 192.168.206.1\n'
                                            '  - 127.0.0.1\n'
                                            '  - 10.10.6.3\n'
                                            '  extraArgs:\n'
                                            '    event-ttl: 24h\n'
                                            '  extraVolumes:\n'
                                            '  - hostPath: '
                                            '/etc/kubernetes/encryption-provider.yaml\n'
                                            'apiVersion: kubeadm.k8s.io/v1beta4\n'
                                            'controllerManager:\n'
                                            '  extraArgs:\n'
                                            '    feature-gates: CSIMigrationPortworx=false\n'
                                            '  extraVolumes:\n'
                                            'kind: ClusterConfiguration\n'
                                            'etcd:\n'
                                            '  external:\n'
                                            '    caFile: /etc/etcd/ca.crt\n'
                                            '    certFile: '
                                            '/etc/kubernetes/pki/apiserver-etcd-client.crt\n'
                                            '    endpoints:\n'
                                            '    - https://192.168.206.1:2379\n'
                                            '    keyFile: '
                                            '/etc/kubernetes/pki/apiserver-etcd-client.key\n'
                                            'kubernetesVersion: v1.42.1\n'
                                            'scheduler: {}\n'},
            metadata=kubernetes.client.V1ObjectMeta(
                        name='kubeadm-config',
                        namespace='kube-system'),
        )

    def tearDown(self):
        super(TestEtcd, self).tearDown()

    def test_get_cluster_information(self):
        mock_kube_read_config_map = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_read_config_map',
            mock_kube_read_config_map)
        p.start().return_value = self.fake_configmap_data
        self.addCleanup(p.stop)

        result = etcd.get_cluster_information()
        mock_kube_read_config_map.assert_called_with(
            'kubeadm-config', 'kube-system')
        self.assertEqual(result, FAKE_ETCD_CLUSTER)

    def test_get_cluster_information_fail(self):
        mock_kube_read_config_map = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_read_config_map',
            mock_kube_read_config_map)
        p.start().side_effect = Exception("kube operator error")
        self.addCleanup(p.stop)

        self.assertRaises(Exception, etcd.get_cluster_information)  # noqa: H202
        mock_kube_read_config_map.assert_called_with(
            'kubeadm-config', 'kube-system')

    def test_snapshot_etcd(self):
        mock_get_cluster_information = mock.MagicMock()
        self.mocked_get_cluster_information = mock.patch(
            'sysinv.common.etcd.get_cluster_information',
            mock_get_cluster_information)
        self.mocked_get_cluster_information.start().return_value = \
            FAKE_ETCD_CLUSTER

        mock_os_path_dirname = mock.MagicMock()
        p = mock.patch('os.path.dirname', mock_os_path_dirname)
        p.start().return_value = "/fake/path/"
        self.addCleanup(p.stop)

        mock_os_path_exists = mock.MagicMock()
        p = mock.patch('os.path.exists', mock_os_path_exists)
        p.start().return_value = True
        self.addCleanup(p.stop)

        fake_subprocess_popen = FakePopen()
        p = mock.patch('subprocess.Popen')
        mock_subprocess_popen = p.start()
        mock_subprocess_popen.return_value = fake_subprocess_popen
        self.addCleanup(p.stop)

        etcd.snapshot_etcd("/fake/path/file")
        mock_os_path_dirname.assert_called_with("/fake/path/file")
        mock_os_path_exists.assert_called_with("/fake/path/")
        cmd = ["etcdctl", "--cert", FAKE_ETCD_CLUSTER['certFile'], "--key",
               FAKE_ETCD_CLUSTER['keyFile'], "--cacert",
               FAKE_ETCD_CLUSTER['caFile'], "--endpoints",
               ",".join(FAKE_ETCD_CLUSTER['endpoints'])]  \
            + etcd.etcdctl_timeouts(etcd.ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT) \
            + ["snapshot", "save",
               "/fake/path/file"]
        mock_subprocess_popen.assert_called_with(cmd, stdout=-1, stderr=-1,
                                                 env=etcd.ETCD_API_ENV_VAR)

    def test_snapshot_etcd_command_fail(self):
        mock_get_cluster_information = mock.MagicMock()
        self.mocked_get_cluster_information = mock.patch(
            'sysinv.common.etcd.get_cluster_information',
            mock_get_cluster_information)
        self.mocked_get_cluster_information.start().return_value = \
            FAKE_ETCD_CLUSTER

        mock_os_path_dirname = mock.MagicMock()
        p = mock.patch('os.path.dirname', mock_os_path_dirname)
        p.start().return_value = '/fake/path/'
        self.addCleanup(p.stop)

        mock_os_path_exists = mock.MagicMock()
        p = mock.patch('os.path.exists', mock_os_path_exists)
        p.start().return_value = True
        self.addCleanup(p.stop)

        fake_subprocess_popen = FakePopen()

        def failed_communicate(timeout=60):
            return "failed stdout", "failed stderr"

        fake_subprocess_popen.communicate = failed_communicate
        p = mock.patch('subprocess.Popen')
        mock_subprocess_popen = p.start()
        mock_subprocess_popen.return_value = fake_subprocess_popen
        self.addCleanup(p.stop)

        self.assertRaises(exception.EtcdOperationFailure,
                          etcd.snapshot_etcd,
                          "/fake/path/file")
        cmd = ["etcdctl", "--cert", FAKE_ETCD_CLUSTER['certFile'], "--key",
               FAKE_ETCD_CLUSTER['keyFile'], "--cacert",
               FAKE_ETCD_CLUSTER['caFile'], "--endpoints",
               ",".join(FAKE_ETCD_CLUSTER['endpoints'])]  \
            + etcd.etcdctl_timeouts(etcd.ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT) \
            + ["snapshot", "save",
               "/fake/path/file"]
        mock_subprocess_popen.assert_called_with(cmd, stdout=-1, stderr=-1,
                                                 env=etcd.ETCD_API_ENV_VAR)

    def test_snapshot_etcd_exception(self):
        mock_get_cluster_information = mock.MagicMock()
        self.mocked_get_cluster_information = mock.patch(
            'sysinv.common.etcd.get_cluster_information',
            mock_get_cluster_information)
        self.mocked_get_cluster_information.start().return_value = \
            FAKE_ETCD_CLUSTER

        mock_os_path_dirname = mock.MagicMock()
        p = mock.patch('os.path.dirname', mock_os_path_dirname)
        p.start().return_value = '/fake/path/'
        self.addCleanup(p.stop)

        mock_os_path_exists = mock.MagicMock()
        p = mock.patch('os.path.exists', mock_os_path_exists)
        p.start().return_value = True
        self.addCleanup(p.stop)

        p = mock.patch('subprocess.Popen')
        mock_subprocess_popen = p.start()
        mock_subprocess_popen.side_effect = Exception(
            "failed to execute command")
        self.addCleanup(p.stop)

        self.assertRaises(Exception,  # noqa: H202
                          etcd.snapshot_etcd,
                          "/fake/path/file")
        cmd = ["etcdctl", "--cert", FAKE_ETCD_CLUSTER['certFile'], "--key",
               FAKE_ETCD_CLUSTER['keyFile'], "--cacert",
               FAKE_ETCD_CLUSTER['caFile'], "--endpoints",
               ",".join(FAKE_ETCD_CLUSTER['endpoints'])]  \
            + etcd.etcdctl_timeouts(etcd.ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT) \
            + ["snapshot", "save",
               "/fake/path/file"]
        mock_subprocess_popen.assert_called_with(cmd, stdout=-1, stderr=-1,
                                                 env=etcd.ETCD_API_ENV_VAR)

    def test_snapshot_etcd_timedout(self):
        mock_get_cluster_information = mock.MagicMock()
        self.mocked_get_cluster_information = mock.patch(
            'sysinv.common.etcd.get_cluster_information',
            mock_get_cluster_information)
        self.mocked_get_cluster_information.start().return_value = \
            FAKE_ETCD_CLUSTER

        mock_os_path_dirname = mock.MagicMock()
        p = mock.patch('os.path.dirname', mock_os_path_dirname)
        p.start().return_value = '/fake/path/'
        self.addCleanup(p.stop)

        mock_os_path_exists = mock.MagicMock()
        p = mock.patch('os.path.exists', mock_os_path_exists)
        p.start().return_value = True
        self.addCleanup(p.stop)

        fake_subprocess_popen = FakePopen()

        def timed_out_communicate(timeout=60):
            raise TimeoutExpired("fake command", 60, "timed out")

        fake_subprocess_popen.communicate = timed_out_communicate
        p = mock.patch('subprocess.Popen')
        mock_subprocess_popen = p.start()
        mock_subprocess_popen.return_value = fake_subprocess_popen
        self.addCleanup(p.stop)

        self.assertRaises(TimeoutExpired,  # noqa: H202
                          etcd.snapshot_etcd,
                          "/fake/path/file")
        cmd = ["etcdctl", "--cert", FAKE_ETCD_CLUSTER['certFile'], "--key",
               FAKE_ETCD_CLUSTER['keyFile'], "--cacert",
               FAKE_ETCD_CLUSTER['caFile'], "--endpoints",
               ",".join(FAKE_ETCD_CLUSTER['endpoints'])]  \
            + etcd.etcdctl_timeouts(etcd.ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT) \
            + ["snapshot", "save",
               "/fake/path/file"]
        mock_subprocess_popen.assert_called_with(cmd, stdout=-1, stderr=-1,
                                                 env=etcd.ETCD_API_ENV_VAR)
        self.assertTrue(fake_subprocess_popen.fake_kill_called)


class TestEtcdFixedMember(base.TestCase):
    """Tests for the fixed etcd member environment file and snapshot restore"""

    def _config(self, content):
        return mock.patch('builtins.open', mock.mock_open(read_data=content))

    def test_get_fixed_member_config(self):
        content = ('ETCD_NAME=fixed-0\n'
                   'ETCD_DATA_DIR="/opt/etcd-fixed/db/fixed-0.etcd"\n')
        with self._config(content) as mock_open:
            result = etcd.get_fixed_member_config()
        mock_open.assert_called_once_with(
            etcd.ETCD_FIXED_CONFIG_FILE_PATH, 'r')
        self.assertEqual('/opt/etcd-fixed/db/fixed-0.etcd',
                         result['ETCD_DATA_DIR'])
        self.assertEqual('fixed-0', result['ETCD_NAME'])

    def test_get_fixed_member_config_file_absent(self):
        with mock.patch('builtins.open', side_effect=FileNotFoundError()):
            self.assertIsNone(etcd.get_fixed_member_config())

    def test_get_fixed_member_config_without_data_dir(self):
        with self._config('# only a comment\nETCD_NAME=fixed-0\n'):
            self.assertIsNone(etcd.get_fixed_member_config())

    def _restore(self, use_etcdutl, **kwargs):
        with mock.patch('sysinv.common.etcd._use_etcdutl_for_restore',
                        return_value=use_etcdutl), \
                mock.patch('sysinv.common.etcd.get_cluster_information',
                           return_value=FAKE_ETCD_CLUSTER), \
                mock.patch('os.path.exists', return_value=True), \
                mock.patch('sysinv.common.utils.execute') as mock_execute:
            etcd.restore_etcd_snapshot('/fake/snap', '/fake/db/data', **kwargs)
        return list(mock_execute.call_args[0])

    def test_restore_snapshot_etcdutl_with_member(self):
        command = self._restore(True, member_name='fixed-0',
                                peer_url='https://192.168.206.2:2380')
        self.assertEqual(
            ['etcdutl', 'snapshot', 'restore', '/fake/snap',
             '--data-dir', '/fake/db/data',
             '--name', 'fixed-0',
             '--initial-cluster', 'fixed-0=https://192.168.206.2:2380',
             '--initial-advertise-peer-urls', 'https://192.168.206.2:2380'],
            command)

    def test_restore_snapshot_etcdctl_with_member(self):
        command = self._restore(False, member_name='fixed-0',
                                peer_url='https://192.168.206.2:2380')
        self.assertEqual('etcdctl', command[0])
        self.assertEqual(
            ['--data-dir', '/fake/db/data',
             '--name', 'fixed-0',
             '--initial-cluster', 'fixed-0=https://192.168.206.2:2380',
             '--initial-advertise-peer-urls', 'https://192.168.206.2:2380'],
            command[-8:])

    def test_restore_snapshot_without_member(self):
        for use_etcdutl in (True, False):
            command = self._restore(use_etcdutl)
            self.assertEqual(['--data-dir', '/fake/db/data'], command[-2:])
            self.assertNotIn('--name', command)
            self.assertNotIn('--initial-cluster', command)

    def test_restore_snapshot_needs_both_name_and_peer_url(self):
        for kwargs in ({'member_name': 'fixed-0'},
                       {'peer_url': 'https://192.168.206.2:2380'}):
            command = self._restore(True, **kwargs)
            self.assertEqual(['--data-dir', '/fake/db/data'], command[-2:])
            self.assertNotIn('--name', command)


class TestEtcdClusterHealth(base.TestCase):
    """Tests for the cluster health accounting used by the health audit.

    Health is reported against the member count the system is configured
    for rather than the count currently registered, and a learner is never
    counted healthy because it does not vote and etcd refuses the health
    RPC against it.
    """

    def _member(self, name, is_learner=False, has_client_url=True):
        return {
            'name': name,
            'isLearner': is_learner,
            'clientURLs': ['https://192.168.206.2:2379'] if has_client_url
            else [],
        }

    def test_get_configured_member_count_simplex(self):
        self.assertEqual(
            etcd.ETCD_MEMBERS_SIMPLEX,
            etcd.get_configured_member_count(constants.SYSTEM_MODE_SIMPLEX))

    def test_get_configured_member_count_duplex(self):
        self.assertEqual(
            etcd.ETCD_MEMBERS_DUPLEX,
            etcd.get_configured_member_count(constants.SYSTEM_MODE_DUPLEX))

    def test_get_configured_member_count_duplex_direct(self):
        self.assertEqual(
            etcd.ETCD_MEMBERS_DUPLEX,
            etcd.get_configured_member_count(
                constants.SYSTEM_MODE_DUPLEX_DIRECT))

    def test_is_voting_member(self):
        self.assertTrue(etcd.is_voting_member(self._member('fixed-0')))
        self.assertFalse(
            etcd.is_voting_member(self._member('controller', is_learner=True)))

    def test_is_voting_member_absent_flag(self):
        # An older etcd may omit the key; absence means a voting member.
        self.assertTrue(etcd.is_voting_member({'name': 'fixed-0'}))

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_all_voters_healthy(self, mock_members, _health):
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('fixed-1'),
                                     self._member('controller')]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(3, healthy)
        self.assertEqual(3, total)
        self.assertEqual([], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_learner_is_not_healthy(self, mock_members,
                                                   _health):
        # A learner replicates but does not vote, so the cluster is degraded
        # even though every member is reachable.
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('fixed-1'),
                                     self._member('controller',
                                                  is_learner=True)]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(2, healthy)
        self.assertEqual(3, total)
        self.assertEqual(['controller (learner)'], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_counts_unregistered_members(self, mock_members,
                                                        _health):
        # While the cluster is being grown the registered count is below the
        # configured count; the total must stay at the configured value.
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('controller')]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(2, healthy)
        self.assertEqual(3, total)
        self.assertEqual(['1 member(s) not registered'], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy',
                       side_effect=lambda url: False)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_counts_a_stale_voter(self, mock_members,
                                                 mock_health):
        # Two controllers configured, but a third voter is still
        # registered and unreachable: it counts towards quorum, so the
        # cluster is 2/3, not 2/2.
        members = [self._member('fixed-0'), self._member('fixed-1'),
                   self._member('fixed-2')]
        members[2]['clientURLs'] = ['https://192.168.206.4:2379']
        mock_members.return_value = members
        mock_health.side_effect = (
            lambda url: url != 'https://192.168.206.4:2379')
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_MULTIPLEX,
            controller_count=2)
        self.assertEqual(2, healthy)
        self.assertEqual(3, total)
        self.assertEqual(['fixed-2'], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_learner_not_counted_as_a_voter(
            self, mock_members, _health):
        # A learner joining does not raise the total above the
        # configured size.
        mock_members.return_value = [
            self._member('fixed-0'), self._member('fixed-1'),
            self._member('fixed-2', is_learner=True)]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_MULTIPLEX,
            controller_count=3)
        self.assertEqual(2, healthy)
        self.assertEqual(3, total)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=False)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_unreachable_members(self, mock_members, _health):
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('fixed-1'),
                                     self._member('controller')]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(0, healthy)
        self.assertEqual(3, total)
        self.assertEqual(['fixed-0', 'fixed-1', 'controller'], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_member_without_client_url(self, mock_members,
                                                      _health):
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('fixed-1'),
                                     self._member('controller',
                                                  has_client_url=False)]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(2, healthy)
        self.assertEqual(3, total)
        self.assertEqual(['controller'], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_simplex(self, mock_members, _health):
        mock_members.return_value = [self._member('fixed-0')]
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_SIMPLEX)
        self.assertEqual(1, healthy)
        self.assertEqual(1, total)
        self.assertEqual([], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy')
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_simplex_keeps_its_size_with_two_voters(
            self, mock_members, mock_health):
        # Only multiplex raises the total to the registered voters; simplex
        # still reports against its configured size of one.
        members = [self._member('fixed-0'), self._member('controller')]
        members[1]['clientURLs'] = ['https://192.168.206.1:2379']
        mock_members.return_value = members
        mock_health.side_effect = (
            lambda url: url != 'https://192.168.206.1:2379')
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_SIMPLEX)
        self.assertEqual(1, healthy)
        self.assertEqual(1, total)
        self.assertEqual(['controller'], degraded)

    @mock.patch.object(etcd, 'get_members', return_value=[])
    def test_cluster_health_no_members(self, _members):
        # etcdctl unavailable or the cluster is not formed yet.
        healthy, total, degraded = etcd.get_cluster_health(
            system_mode=constants.SYSTEM_MODE_DUPLEX)
        self.assertEqual(0, healthy)
        self.assertEqual(3, total)
        self.assertEqual([], degraded)

    @mock.patch.object(etcd, 'is_endpoint_healthy', return_value=True)
    @mock.patch.object(etcd, 'get_members')
    def test_cluster_health_without_system_mode(self, mock_members, _health):
        # Callers that do not supply a system mode fall back to the
        # registered count, preserving the previous behaviour.
        mock_members.return_value = [self._member('fixed-0'),
                                     self._member('controller')]
        healthy, total, degraded = etcd.get_cluster_health()
        self.assertEqual(2, healthy)
        self.assertEqual(2, total)
        self.assertEqual([], degraded)


class TestEtcdMembership(base.TestCase):
    """Tests for member registration and promotion.

    Registration changes the quorum requirement the moment it happens
    rather than when the member starts, so members are registered as
    learners and only promoted once they are serving.
    """

    def _member(self, name, member_id=1, is_learner=False):
        return {'name': name, 'ID': member_id, 'isLearner': is_learner}

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_defaults_to_learner(self, mock_execute, mock_members):
        mock_members.side_effect = [[], [self._member('fixed-1', 0x2a, True)]]

        etcd.add_member('fixed-1', 'https://192.168.206.3:2380')

        args = mock_execute.call_args[0]
        self.assertIn('--learner', args)
        self.assertIn('member', args)
        self.assertIn('add', args)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_as_voter_when_asked(self, mock_execute, mock_members):
        mock_members.side_effect = [[], [self._member('fixed-1', 0x2a)]]

        etcd.add_member('fixed-1', 'https://192.168.206.3:2380',
                        learner=False)

        self.assertNotIn('--learner', mock_execute.call_args[0])

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_is_idempotent(self, mock_execute, mock_members):
        mock_members.return_value = [self._member('fixed-1', 0x2a, True)]

        member_id = etcd.add_member('fixed-1', 'https://192.168.206.3:2380')

        self.assertEqual('2a', member_id)
        mock_execute.assert_not_called()

    def _unstarted(self, peer_url, member_id=0x85cc):
        """A member registered but not started: etcd has not learned its name.

        This is the shape seen on lab unr2603dx:
          | 85ccd830c19bea33 | unstarted | | https://192.168.206.2:2380 | | true |
        """
        return {'name': '', 'ID': member_id, 'isLearner': True,
                'peerURLs': [peer_url]}

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_treats_an_unstarted_member_as_present(
            self, mock_execute, mock_members):
        # Registered on an earlier pass, not yet started, so no name. A
        # name-only check reported it absent and the add was retried, which
        # etcd rejects for the duplicate peer URL.
        peer_url = 'https://192.168.206.2:2380'
        mock_members.return_value = [self._unstarted(peer_url)]

        member_id = etcd.add_member('fixed-0', peer_url)

        self.assertEqual('85cc', member_id)
        mock_execute.assert_not_called()

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_returns_the_id_of_a_member_with_no_name_yet(
            self, mock_execute, mock_members):
        # Post-add: the member exists but has not started, so it is only
        # identifiable by peer URL. This previously raised "not present after
        # add", so the caller never started the member, the member never
        # acquired a name, and the audit retried forever.
        peer_url = 'https://192.168.206.2:2380'
        mock_members.side_effect = [[], [self._unstarted(peer_url)]]

        member_id = etcd.add_member('fixed-0', peer_url)

        self.assertEqual('85cc', member_id)
        mock_execute.assert_called_once()

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_raises_when_the_member_is_really_absent(
            self, mock_execute, mock_members):
        # A genuine failure must still raise; the peer URL is named so the
        # message identifies the member that has no name.
        mock_members.side_effect = [[], []]

        self.assertRaises(exception.SysinvException, etcd.add_member,
                          'fixed-0', 'https://192.168.206.2:2380')

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_remove_member_removes_an_unstarted_member_by_peer_url(
            self, mock_execute, mock_members):
        """A rollback has to clear members that never started.

        Those carry no name, so a name-only lookup reported them absent and
        the removal did nothing, leaving a stale member registered.
        """
        peer_url = 'https://192.168.206.2:2380'
        mock_members.return_value = [self._unstarted(peer_url)]

        etcd.remove_member('fixed-0', peer_url=peer_url)

        args = mock_execute.call_args[0]
        self.assertIn('remove', args)
        self.assertIn('85cc', args)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_remove_member_without_peer_url_misses_an_unstarted_member(
            self, mock_execute, mock_members):
        # Documents the behaviour the caller must avoid: with no peer URL an
        # unstarted member is invisible and the removal is a no-op.
        mock_members.return_value = [
            self._unstarted('https://192.168.206.2:2380')]

        etcd.remove_member('fixed-0')

        mock_execute.assert_not_called()

    @mock.patch.object(etcd, 'get_members')
    def test_find_member_matches_name_or_peer_url(self, mock_members):
        peer_url = 'https://192.168.206.2:2380'
        mock_members.return_value = [self._unstarted(peer_url)]

        self.assertIsNone(etcd.find_member('fixed-0'))
        self.assertIsNotNone(etcd.find_member('fixed-0', peer_url=peer_url))
        self.assertIsNone(
            etcd.find_member('fixed-0', peer_url='https://192.168.206.9:2380'))

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_add_member_rejects_a_member_with_no_id(
            self, mock_execute, mock_members):
        # '0' matches no member, and the ID is passed to promote_member() and
        # member remove, so a placeholder would act against nothing.
        peer_url = 'https://192.168.206.2:2380'
        mock_members.return_value = [
            {'name': '', 'ID': 0, 'isLearner': True, 'peerURLs': [peer_url]}]

        self.assertRaises(exception.SysinvException, etcd.add_member,
                          'fixed-0', peer_url)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_promote_member(self, mock_execute, mock_members):
        mock_members.return_value = [self._member('fixed-1', 0x2a, True)]

        etcd.promote_member('fixed-1')

        args = mock_execute.call_args[0]
        self.assertIn('promote', args)
        self.assertIn('2a', args)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_promote_member_already_voting(self, mock_execute, mock_members):
        mock_members.return_value = [self._member('fixed-1', 0x2a)]

        etcd.promote_member('fixed-1')

        mock_execute.assert_not_called()

    @mock.patch.object(etcd, 'get_members')
    def test_promote_member_absent(self, mock_members):
        mock_members.return_value = [self._member('fixed-0', 0x1)]

        self.assertRaises(exception.SysinvException,
                          etcd.promote_member, 'fixed-1')

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_promote_member_failure_raises(self, mock_execute, mock_members):
        mock_members.return_value = [self._member('fixed-1', 0x2a, True)]
        mock_execute.side_effect = Exception('etcdserver: can only promote a '
                                             'learner member which is in sync')

        self.assertRaises(exception.SysinvException,
                          etcd.promote_member, 'fixed-1')

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_promote_member_finds_an_unstarted_learner_by_peer_url(
            self, mock_execute, mock_members):
        # A learner that has not started yet has no name. Found by its peer
        # URL, it reaches etcd, which refuses it as not yet in sync.
        peer_url = 'https://192.168.206.2:2380'
        mock_members.return_value = [
            {'name': '', 'ID': 0x2a, 'isLearner': True,
             'peerURLs': [peer_url]}]

        etcd.promote_member('fixed-0', peer_url=peer_url)

        args = mock_execute.call_args[0]
        self.assertIn('promote', args)
        self.assertIn('2a', args)

    @mock.patch.object(etcd, 'get_members')
    def test_promote_member_unstarted_learner_absent_without_peer_url(
            self, mock_members):
        mock_members.return_value = [
            {'name': '', 'ID': 0x2a, 'isLearner': True,
             'peerURLs': ['https://192.168.206.2:2380']}]

        self.assertRaises(exception.SysinvException,
                          etcd.promote_member, 'fixed-0')

    @mock.patch.object(etcd.time, 'sleep')
    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd.utils, 'execute')
    def test_wait_for_promotion_promotes_a_learner_that_starts_late(
            self, mock_execute, mock_members, mock_sleep):
        # The learner has no name on the first attempt and is still catching
        # up on the second; the third is accepted. All three are retried in
        # the same call rather than left to a later audit pass.
        peer_url = 'https://192.168.206.2:2380'
        unstarted = {'name': '', 'ID': 0x2a, 'isLearner': True,
                     'peerURLs': [peer_url]}
        started = dict(unstarted, name='fixed-0')
        mock_members.side_effect = [[unstarted], [started], [started]]
        not_ready = Exception('etcdserver: can only promote a learner member '
                              'which is in sync with leader')
        mock_execute.side_effect = [not_ready, not_ready, ('', '')]

        self.assertTrue(etcd.wait_for_promotion('fixed-0', peer_url=peer_url))
        self.assertEqual(3, mock_execute.call_count)
        self.assertEqual(2, mock_sleep.call_count)

    @mock.patch.object(etcd.time, 'sleep')
    @mock.patch.object(etcd, 'promote_member')
    def test_wait_for_promotion_passes_the_peer_url(self, mock_promote,
                                                    mock_sleep):
        peer_url = 'https://192.168.206.2:2380'

        self.assertTrue(etcd.wait_for_promotion('fixed-0', peer_url=peer_url))
        mock_promote.assert_called_once_with('fixed-0', peer_url=peer_url,
                                             endpoint=None)

    @mock.patch.object(etcd.time, 'sleep')
    @mock.patch.object(etcd, 'promote_member')
    def test_wait_for_promotion_retries_until_accepted(self, mock_promote,
                                                       mock_sleep):
        # etcd refuses a learner that has not caught up yet.
        mock_promote.side_effect = [
            exception.SysinvException(
                'etcdserver: can only promote a learner member which is in '
                'sync with leader'), None]

        self.assertTrue(etcd.wait_for_promotion('fixed-1'))
        self.assertEqual(2, mock_promote.call_count)

    @mock.patch.object(etcd.time, 'sleep')
    @mock.patch.object(etcd.time, 'monotonic')
    @mock.patch.object(etcd, 'promote_member')
    def test_wait_for_promotion_gives_up_after_the_timeout(
            self, mock_promote, mock_time, mock_sleep):
        mock_promote.side_effect = exception.SysinvException(
            'etcdserver: can only promote a learner member which is in '
            'sync with leader')
        mock_time.side_effect = [0, 30, 61]

        self.assertFalse(etcd.wait_for_promotion('fixed-1', timeout=60))
        self.assertEqual(2, mock_promote.call_count)

    @mock.patch.object(etcd.time, 'sleep')
    @mock.patch.object(etcd, 'promote_member')
    def test_wait_for_promotion_raises_other_errors_at_once(self, mock_promote,
                                                           mock_sleep):
        mock_promote.side_effect = exception.SysinvException(
            "etcd member 'fixed-1' is not in the cluster, cannot promote")

        self.assertRaises(exception.SysinvException,
                          etcd.wait_for_promotion, 'fixed-1')
        self.assertEqual(1, mock_promote.call_count)
        mock_sleep.assert_not_called()


class TestEtcdUrlFormatting(base.TestCase):
    """Tests for RFC 2732 formatting of etcd member URLs.

    An unbracketed IPv6 address is not a valid "host:port". etcd rejects
    such a URL outright rather than interpreting it, so every address has
    to be formatted before a port is appended. IPv4 is unaffected, which
    is why the omission is invisible on an IPv4 deployment.
    """

    def _peer_url(self, address):
        return "https://%s:%s" % (utils.format_url_address(address),
                                  etcd.ETCD_PEER_PORT)

    def _client_url(self, address):
        return "https://%s:%s" % (utils.format_url_address(address),
                                  etcd.ETCD_PORT)

    def test_ipv4_client_url_is_unchanged(self):
        self.assertEqual('https://10.10.10.10:2379',
                         self._client_url('10.10.10.10'))

    def test_ipv4_peer_url_is_unchanged(self):
        self.assertEqual('https://10.10.10.10:2380',
                         self._peer_url('10.10.10.10'))

    def test_ipv6_client_url_is_bracketed(self):
        self.assertEqual('https://[2001:db8::1]:2379',
                         self._client_url('2001:db8::1'))

    def test_ipv6_peer_url_is_bracketed(self):
        self.assertEqual('https://[2001:db8::1]:2380',
                         self._peer_url('2001:db8::1'))

    def test_already_bracketed_ipv6_is_not_double_bracketed(self):
        # netaddr rejects a bracketed literal, and format_url_address
        # returns the input untouched, so re-formatting is safe.
        self.assertEqual('https://[2001:db8::1]:2379',
                         self._client_url('[2001:db8::1]'))

    def test_ipv6_address_seen_on_hardware(self):
        # The address that exposed this on an IPv6 lab: unbracketed it
        # renders https://aefd:205::2:2379, which etcd refuses with
        # 'URL address does not have the form "host:port"'.
        self.assertEqual('https://[aefd:205::2]:2379',
                         self._client_url('aefd:205::2'))
        self.assertEqual('https://[aefd:205::2]:2380',
                         self._peer_url('aefd:205::2'))


class EtcdEndpointResolutionTestCase(base.TestCase):
    """The cluster must be reachable when nothing listens on loopback.

    Loopback is served by the fixed instance, not the floating one. During an
    upgrade activate the fixed instances are deliberately not started, so a
    helper that assumes loopback finds nothing listening and every membership
    operation fails with connection refused.
    """

    def test_etcdctl_base_resolves_cluster_endpoints_when_none_given(self):
        with mock.patch.object(etcd, 'get_cluster_endpoints',
                               return_value='https://192.168.206.1:2379'):
            args = etcd._etcdctl_base()
        self.assertIn('https://192.168.206.1:2379', args)
        self.assertNotIn(etcd.ETCD_LOCAL_ENDPOINT, args)

    def test_etcdctl_base_honours_an_explicit_endpoint(self):
        args = etcd._etcdctl_base('https://192.168.206.3:2379')
        self.assertIn('https://192.168.206.3:2379', args)

    def test_cluster_endpoints_never_returns_a_name(self):
        # The etcd certificates carry IP subjectAltNames and no DNS names, so a
        # hostname endpoint fails verification against every member.
        with mock.patch.object(etcd, '_resolve_name',
                               side_effect=lambda n: {
                                   'controller-cluster-host': '192.168.206.1',
                                   'controller-0-cluster-host': '192.168.206.2',
                                   'controller-1-cluster-host': '192.168.206.3',
                               }.get(n)):
            endpoints = etcd.get_cluster_endpoints()
        for name in etcd.ETCD_CLUSTER_HOST_NAMES:
            self.assertNotIn(name, endpoints)
        self.assertIn('192.168.206.1', endpoints)

    def test_cluster_endpoints_deduplicates_simplex(self):
        # On simplex the floating and controller-0 names are the same address.
        with mock.patch.object(etcd, '_resolve_name',
                               side_effect=lambda n: {
                                   'controller-cluster-host': '192.168.206.1',
                                   'controller-0-cluster-host': '192.168.206.1',
                               }.get(n)):
            endpoints = etcd.get_cluster_endpoints()
        self.assertEqual('https://192.168.206.1:2379', endpoints)

    def test_cluster_endpoints_include_multiplex_controllers(self):
        # With controller-0 and controller-1 both down, the members on
        # controller-2 and up must still be reachable.
        with mock.patch.object(etcd, '_resolve_name',
                               side_effect=lambda n: {
                                   'controller-cluster-host': '192.168.206.1',
                                   'controller-0-cluster-host': '192.168.206.2',
                                   'controller-1-cluster-host': '192.168.206.3',
                                   'controller-2-cluster-host': '192.168.206.4',
                               }.get(n)), \
                mock.patch.object(etcd, '_controller_hostnames_in_hosts_file',
                                  return_value=['controller-0',
                                                'controller-1',
                                                'controller-2']):
            endpoints = etcd.get_cluster_endpoints()
        self.assertEqual('https://192.168.206.1:2379,'
                         'https://192.168.206.2:2379,'
                         'https://192.168.206.3:2379,'
                         'https://192.168.206.4:2379', endpoints)

    def test_controller_hostnames_come_from_the_hosts_file_without_a_limit(self):
        # No fixed list and no upper bound: any controller-<number> with a
        # cluster-host entry is a member, and unit numbers may have gaps.
        hosts = ('127.0.0.1 localhost\n'
                 '192.168.206.2 controller-0-cluster-host\n'
                 '192.168.206.9 controller-9-cluster-host\n'
                 '192.168.206.4 controller-2-cluster-host # comment\n'
                 '192.168.206.7 compute-0-cluster-host\n')
        with tempfile.NamedTemporaryFile('w', suffix='.hosts') as hosts_file:
            hosts_file.write(hosts)
            hosts_file.flush()
            names = etcd._controller_hostnames_in_hosts_file(hosts_file.name)
        self.assertEqual(['controller-0', 'controller-2', 'controller-9'],
                         names)

    def test_member_exists_finds_an_unstarted_learner_by_peer_url(self):
        # A registered member that has not started carries no name.
        members = [{'ID': 1, 'name': '',
                    'peerURLs': ['https://192.168.206.1:2380'],
                    'isLearner': True}]
        with mock.patch.object(etcd, 'get_members', return_value=members):
            self.assertFalse(etcd.member_exists('controller'))
            self.assertTrue(etcd.member_exists(
                'controller', peer_url='https://192.168.206.1:2380'))


class TestEtcdClusterEndpoints(base.TestCase):
    """Tests for the endpoint list kube-apiserver is configured with.

    Covers:
      - all three endpoints are returned, fixed-0 first
      - a controller that is not in the inventory yet is left out
      - multiplex: one endpoint per controller, no floating endpoint
    """

    @staticmethod
    def _addr(value):
        return mock.Mock(address=value)

    @mock.patch('sysinv.common.utils.is_multiplex_system',
                return_value=True)
    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_multiplex_lists_every_controller_and_no_floating(
            self, mock_address, mock_multiplex):
        # Multiplex has no floating member, and every controller in the
        # inventory runs a fixed member. controller-3 has no address yet.
        dbapi = mock.Mock()
        dbapi.ihost_get_by_personality.return_value = [
            mock.Mock(hostname='controller-%d' % n) for n in range(4)]
        mock_address.side_effect = [
            self._addr('192.168.206.2'),
            self._addr('192.168.206.3'),
            self._addr('192.168.206.4'),
            exception.AddressNotFoundByName(
                name='controller-3-cluster-host'),
        ]

        self.assertEqual(
            ['https://192.168.206.2:2379',
             'https://192.168.206.3:2379',
             'https://192.168.206.4:2379'],
            etcd.get_cluster_endpoints_from_db(dbapi))

    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_every_endpoint_is_returned(self, mock_address):
        mock_address.side_effect = [
            self._addr('192.168.206.2'),
            self._addr('192.168.206.3'),
            self._addr('192.168.206.1'),
        ]

        self.assertEqual(
            ['https://192.168.206.2:2379',
             'https://192.168.206.3:2379',
             'https://192.168.206.1:2379'],
            etcd.get_cluster_endpoints_from_db(mock.Mock()))

    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_a_controller_that_is_absent_is_left_out(self, mock_address):
        # While a simplex is being converted to duplex, controller-1 has
        # not been added yet and its address cannot be resolved. fixed-0
        # still has to appear: the floating member is a learner at this
        # point and a learner answers no client request, so dropping the
        # whole list would leave kube-apiserver with nothing to talk to.
        mock_address.side_effect = [
            self._addr('192.168.206.2'),
            exception.AddressNotFoundByName(
                name='controller-1-cluster-host'),
            self._addr('192.168.206.1'),
        ]

        self.assertEqual(
            ['https://192.168.206.2:2379',
             'https://192.168.206.1:2379'],
            etcd.get_cluster_endpoints_from_db(mock.Mock()))

    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_a_missing_controller_0_address_is_left_out(self, mock_address):
        # A duplex system keeps working without controller-0, for example
        # after it has been deleted.
        mock_address.side_effect = [
            exception.AddressNotFoundByName(
                name='controller-0-cluster-host'),
            self._addr('192.168.206.3'),
            self._addr('192.168.206.1'),
        ]

        self.assertEqual(
            ['https://192.168.206.3:2379',
             'https://192.168.206.1:2379'],
            etcd.get_cluster_endpoints_from_db(mock.Mock()))

    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_a_missing_floating_address_is_raised(self, mock_address):
        mock_address.side_effect = [
            self._addr('192.168.206.2'),
            self._addr('192.168.206.3'),
            exception.AddressNotFoundByName(name='controller-cluster-host'),
        ]

        self.assertRaises(exception.AddressNotFoundByName,
                          etcd.get_cluster_endpoints_from_db, mock.Mock())

    @mock.patch('sysinv.common.utils.get_primary_address_by_name')
    def test_a_database_error_is_not_swallowed(self, mock_address):
        # A transient error must not quietly drop controller-1's endpoint
        # from a running duplex system.
        mock_address.side_effect = [
            self._addr('192.168.206.2'),
            exception.SysinvException('database unavailable'),
        ]

        self.assertRaises(exception.SysinvException,
                          etcd.get_cluster_endpoints_from_db, mock.Mock())


class TestEtcdVotingEndpoints(base.TestCase):
    """Tests for the voter-only endpoint list kube-apiserver uses.

    Covers:
      - a learner and an unregistered member are left out
      - IPv6 URLs match whatever form etcd reports them in
      - an unreadable membership returns every endpoint
      - a passed member list is used instead of reading it again
      - membership is read at the database addresses, with no name lookup
    """

    FIXED_0 = 'https://192.168.206.2:2379'
    FIXED_1 = 'https://192.168.206.3:2379'
    FLOATING = 'https://192.168.206.1:2379'

    @staticmethod
    def _member(name, url, is_learner=False):
        return {'name': name, 'clientURLs': [url], 'isLearner': is_learner}

    def setUp(self):
        super(TestEtcdVotingEndpoints, self).setUp()
        p = mock.patch.object(
            etcd, 'get_cluster_endpoints_from_db',
            return_value=[self.FIXED_0, self.FIXED_1, self.FLOATING])
        self.mock_endpoints = p.start()
        self.addCleanup(p.stop)

    @mock.patch.object(etcd, 'get_members_at')
    def test_a_learner_and_an_unregistered_member_are_left_out(
            self, mock_members):
        # A fresh install before controller-1 joins: fixed-1 is not
        # registered and the floating member is held as a learner.
        mock_members.return_value = [
            self._member('fixed-0', self.FIXED_0),
            self._member('controller', self.FLOATING, is_learner=True)]

        self.assertEqual([self.FIXED_0],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

    @mock.patch.object(etcd, 'get_members_at')
    def test_every_voter_is_kept_in_order(self, mock_members):
        mock_members.return_value = [
            self._member('controller', self.FLOATING),
            self._member('fixed-1', self.FIXED_1),
            self._member('fixed-0', self.FIXED_0)]

        self.assertEqual([self.FIXED_0, self.FIXED_1, self.FLOATING],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

    @mock.patch.object(etcd, 'get_members_at')
    def test_ipv6_urls_match_in_any_form(self, mock_members):
        self.mock_endpoints.return_value = [
            'https://[fd02::2]:2379', 'https://[fd02::1]:2379']
        mock_members.return_value = [
            self._member('fixed-0', 'https://[fd02:0:0::2]:2379'),
            self._member('controller', 'https://[FD02::1]:2379',
                         is_learner=True)]

        self.assertEqual(['https://[fd02::2]:2379'],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

    @mock.patch.object(etcd, 'get_members_at', return_value=[])
    def test_unreadable_membership_returns_every_endpoint(
            self, mock_members):
        self.assertEqual([self.FIXED_0, self.FIXED_1, self.FLOATING],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

    @mock.patch.object(etcd, 'get_members_at')
    def test_no_matching_voter_returns_every_endpoint(self, mock_members):
        mock_members.return_value = [
            self._member('other', 'https://10.0.0.9:2379')]

        self.assertEqual([self.FIXED_0, self.FIXED_1, self.FLOATING],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

    @mock.patch.object(etcd, 'get_members_at')
    def test_a_passed_member_list_is_used(self, mock_members):
        members = [self._member('fixed-0', self.FIXED_0)]

        self.assertEqual(
            [self.FIXED_0],
            etcd.get_voting_endpoints_from_db(mock.Mock(), members=members))
        mock_members.assert_not_called()

    @mock.patch.object(etcd, 'get_cluster_endpoints')
    @mock.patch.object(etcd, '_resolve_name')
    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening', return_value=True)
    def test_membership_is_read_at_the_database_addresses(
            self, mock_accepts, mock_members, mock_resolve, mock_cluster):
        # Resolving a name that is not in /etc/hosts waits on DNS.
        mock_members.return_value = [self._member('fixed-0', self.FIXED_0)]

        self.assertEqual([self.FIXED_0],
                         etcd.get_voting_endpoints_from_db(mock.Mock()))

        mock_members.assert_called_once_with(
            ','.join([self.FIXED_0, self.FIXED_1, self.FLOATING]))
        mock_resolve.assert_not_called()
        mock_cluster.assert_not_called()


class TestEtcdMembersAt(base.TestCase):
    """Tests for asking etcd for its members only where it answers.

    Covers:
      - only endpoints that accept a connection are asked
      - the loopback is asked only when no listed endpoint answers
      - nothing answering returns at once, with no etcdctl
      - the probe takes IPv4 and IPv6 URLs and reports refusals and timeouts
        as not answering
    """

    DOWN = 'https://[aefd:205::1]:2379'
    UP = 'https://[aefd:205::2]:2379'
    GONE = 'https://[aefd:205::3]:2379'

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening')
    def test_only_endpoints_that_answer_are_asked(
            self, mock_accepts, mock_members):
        mock_accepts.side_effect = lambda ep: ep == self.UP
        mock_members.return_value = [{'name': 'fixed-0'}]

        self.assertEqual(
            [{'name': 'fixed-0'}],
            etcd.get_members_at([self.UP, self.GONE, self.DOWN]))

        mock_members.assert_called_once_with(self.UP)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening', return_value=True)
    def test_every_endpoint_that_answers_is_kept_in_order(
            self, mock_accepts, mock_members):
        etcd.get_members_at([self.UP, self.DOWN])

        mock_members.assert_called_once_with(','.join([self.UP, self.DOWN]))

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening', return_value=False)
    def test_no_endpoint_answering_returns_without_etcdctl(
            self, mock_accepts, mock_members):
        self.assertEqual([], etcd.get_members_at([self.DOWN, self.GONE]))

        mock_members.assert_not_called()
        mock_accepts.assert_called_with(etcd.ETCD_LOCAL_ENDPOINT)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening')
    def test_the_loopback_is_asked_when_no_listed_endpoint_answers(
            self, mock_accepts, mock_members):
        # The unit address may not be on the interface yet.
        mock_accepts.side_effect = lambda ep: ep == etcd.ETCD_LOCAL_ENDPOINT

        etcd.get_members_at([self.DOWN, self.GONE])

        mock_members.assert_called_once_with(etcd.ETCD_LOCAL_ENDPOINT)

    @mock.patch.object(etcd, 'get_members')
    @mock.patch.object(etcd, '_is_endpoint_listening')
    def test_the_loopback_is_not_asked_when_a_listed_endpoint_answers(
            self, mock_accepts, mock_members):
        mock_accepts.side_effect = lambda ep: ep in (
            self.UP, etcd.ETCD_LOCAL_ENDPOINT)

        etcd.get_members_at([self.UP, self.DOWN])

        mock_members.assert_called_once_with(self.UP)

    @mock.patch('socket.create_connection')
    def test_the_probe_connects_to_the_address_of_an_ipv6_url(
            self, mock_connect):
        self.assertTrue(etcd._is_endpoint_listening(self.UP))

        mock_connect.assert_called_once_with(
            ('aefd:205::2', 2379), timeout=etcd.ETCD_PROBE_TIMEOUT)

    @mock.patch('socket.create_connection')
    def test_the_probe_connects_to_the_address_of_an_ipv4_url(
            self, mock_connect):
        self.assertTrue(etcd._is_endpoint_listening('https://192.168.206.2:2379'))

        mock_connect.assert_called_once_with(
            ('192.168.206.2', 2379), timeout=etcd.ETCD_PROBE_TIMEOUT)

    @mock.patch('socket.create_connection')
    def test_a_refusal_or_a_timeout_is_not_answering(self, mock_connect):
        for error in (ConnectionRefusedError(), OSError(101, 'unreachable'),
                      socket.timeout()):
            mock_connect.side_effect = error
            self.assertFalse(etcd._is_endpoint_listening(self.DOWN))

    @mock.patch('socket.create_connection')
    def test_a_url_without_an_address_or_port_is_not_probed(
            self, mock_connect):
        # A missing host would be taken as the loopback address.
        for url in ('https://:2379', 'https://192.168.206.2', 'garbage'):
            self.assertFalse(etcd._is_endpoint_listening(url))

        mock_connect.assert_not_called()


class TestEtcdSameEndpoints(base.TestCase):
    """Tests for comparing endpoint lists: order and IPv6 form ignored."""

    def test_order_and_address_form_are_ignored(self):
        self.assertTrue(etcd.same_endpoints(
            ['https://[fd01::2]:2379', 'https://[fd01::1]:2379'],
            ['https://[fd01:0::1]:2379', 'https://[fd01::2]:2379']))

    def test_a_different_server_is_not_the_same(self):
        self.assertFalse(etcd.same_endpoints(
            ['https://192.168.206.2:2379'],
            ['https://192.168.206.2:2379', 'https://192.168.206.1:2379']))


class TestEtcdApiserverEndpoints(base.TestCase):
    """Tests for reading the etcd servers a kube-apiserver runs with.

    Covers:
      - the list is read from that controller's kube-apiserver pod
      - a missing pod, a pod without the option, or an API error is None
    """

    def _pod(self, *args):
        pod = mock.Mock()
        pod.spec.containers = [mock.Mock(command=['kube-apiserver'] +
                                         list(args))]
        return pod

    @mock.patch('sysinv.common.kubernetes.KubeOperator.kube_get_pod')
    def test_the_list_is_read_from_the_pod(self, mock_get):
        mock_get.return_value = self._pod(
            '--advertise-address=192.168.206.3',
            '--etcd-servers=https://192.168.206.2:2379,'
            'https://192.168.206.1:2379')

        self.assertEqual(
            ['https://192.168.206.2:2379', 'https://192.168.206.1:2379'],
            etcd.get_apiserver_endpoints('controller-1'))
        mock_get.assert_called_once_with('kube-apiserver-controller-1',
                                         'kube-system')

    @mock.patch('sysinv.common.kubernetes.KubeOperator.kube_get_pod')
    def test_an_unreadable_list_is_none(self, mock_get):
        mock_get.return_value = None
        self.assertIsNone(etcd.get_apiserver_endpoints('controller-0'))

        mock_get.return_value = self._pod('--secure-port=6443')
        self.assertIsNone(etcd.get_apiserver_endpoints('controller-0'))

        mock_get.side_effect = Exception('apiserver unavailable')
        self.assertIsNone(etcd.get_apiserver_endpoints('controller-0'))
