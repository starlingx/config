#
# Copyright (c) 2025-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the kubernetes host functions.
"""

import datetime
import io
import mock
import os

from oslo_context import context
from sysinv.tests import base
from sysinv.agent import kube_host
from sysinv.common import constants
from sysinv.common import etcd
from sysinv.common import exception
from sysinv.common import kubernetes
from sysinv.common.utils import is_debian_bullseye


class TestContainerdOperator(base.TestCase):

    def setUp(self):
        self.containerd_operator = kube_host.ContainerdOperator()
        super(TestContainerdOperator, self).setUp()

    def tearDown(self):
        super(TestContainerdOperator, self).tearDown()

    def test_get_auth(self):
        """Test get auth information
        """
        fake_file_object = io.TextIOWrapper(io.BytesIO())
        hieradata = {'platform::dockerdistribution::params::registry_username': 'fake_username',
                     'platform::dockerdistribution::params::registry_password': 'fake_password'}

        mock_open = mock.MagicMock()
        p = mock.patch('builtins.open', mock_open)
        p.start().return_value = fake_file_object
        self.addCleanup(p.stop)

        if is_debian_bullseye():
            mock_ruamel_yaml = mock.MagicMock()
            p = mock.patch('ruamel.yaml.safe_load', mock_ruamel_yaml)
            p.start().return_value = hieradata
            self.addCleanup(p.stop)
        else:
            mock_yaml_obj = mock.MagicMock()
            mock_yaml_obj.load.return_value = hieradata
            p = mock.patch('sysinv.agent.kube_host.YAML', return_value=mock_yaml_obj)
            p.start()
            self.addCleanup(p.stop)

        auth = self.containerd_operator._get_auth()

        self.assertEqual(auth, "fake_username:fake_password")
        mock_open.assert_called_once()
        if is_debian_bullseye():
            mock_ruamel_yaml.assert_called_once_with(fake_file_object)
        else:
            mock_yaml_obj.load.assert_called_once_with(fake_file_object)

    def test_get_auth_file_read_error(self):
        """Test get auth information: Fail to read hieradata file for some reason
        """
        mock_open = mock.MagicMock()
        p = mock.patch('builtins.open', mock_open)
        p.start().side_effect = Exception("Fake exception")
        self.addCleanup(p.stop)

        if is_debian_bullseye():
            mock_ruamel_yaml = mock.MagicMock()
            p = mock.patch('ruamel.yaml.safe_load', mock_ruamel_yaml)
            p.start()
            self.addCleanup(p.stop)
        else:
            mock_yaml_obj = mock.MagicMock()
            p = mock.patch('sysinv.agent.kube_host.YAML', return_value=mock_yaml_obj)
            p.start()
            self.addCleanup(p.stop)

        auth = self.containerd_operator._get_auth()

        # Actually asserts auth == None
        self.assertFalse(auth)
        mock_open.assert_called_once()
        if is_debian_bullseye():
            mock_ruamel_yaml.assert_not_called()
        else:
            mock_yaml_obj.load.assert_not_called()

    def test_get_auth_yaml_load_error(self):
        """Test get auth information: Failed to safe_load hieradata yaml
        """
        fake_file_object = io.TextIOWrapper(io.BytesIO())

        mock_open = mock.MagicMock()
        p = mock.patch('builtins.open', mock_open)
        p.start().return_value = fake_file_object
        self.addCleanup(p.stop)

        if is_debian_bullseye():
            mock_ruamel_yaml = mock.MagicMock()
            p = mock.patch('ruamel.yaml.safe_load', mock_ruamel_yaml)
            p.start().side_effect = Exception("Fake error")
            self.addCleanup(p.stop)
        else:
            mock_yaml_obj = mock.MagicMock()
            mock_yaml_obj.load.side_effect = Exception("Fake error")
            p = mock.patch('sysinv.agent.kube_host.YAML', return_value=mock_yaml_obj)
            p.start()
            self.addCleanup(p.stop)

        auth = self.containerd_operator._get_auth()

        # Actually asserts auth == None
        self.assertFalse(auth)
        mock_open.assert_called_once()
        if is_debian_bullseye():
            mock_ruamel_yaml.assert_called_once_with(fake_file_object)
        else:
            mock_yaml_obj.load.assert_called_once_with(fake_file_object)

    def test_get_auth_missing_credentials(self):
        """Test get auth information: Missing auth credentials
        """
        fake_file_object = io.TextIOWrapper(io.BytesIO())
        hieradata = {'other': 'fields',
                     'other': 'fields'}

        mock_open = mock.MagicMock()
        p = mock.patch('builtins.open', mock_open)
        p.start().return_value = fake_file_object
        self.addCleanup(p.stop)

        if is_debian_bullseye():
            mock_ruamel_yaml = mock.MagicMock()
            p = mock.patch('ruamel.yaml.safe_load', mock_ruamel_yaml)
            p.start().return_value = hieradata
            self.addCleanup(p.stop)
        else:
            mock_yaml_obj = mock.MagicMock()
            mock_yaml_obj.load.return_value = hieradata
            p = mock.patch('sysinv.agent.kube_host.YAML', return_value=mock_yaml_obj)
            p.start()
            self.addCleanup(p.stop)

        auth = self.containerd_operator._get_auth()

        # Actually asserts auth == None
        self.assertFalse(auth)
        mock_open.assert_called_once()
        if is_debian_bullseye():
            mock_ruamel_yaml.assert_called_once_with(fake_file_object)
        else:
            mock_yaml_obj.load.assert_called_once_with(fake_file_object)

    def test_get_auth_corrupted_hieradata_file_content(self):
        """Test get auth information: hieradata file contents corrupted
        """
        fake_file_object = io.TextIOWrapper(io.BytesIO())
        hieradata = {}

        mock_open = mock.MagicMock()
        p = mock.patch('builtins.open', mock_open)
        p.start().return_value = fake_file_object
        self.addCleanup(p.stop)

        if is_debian_bullseye():
            mock_ruamel_yaml = mock.MagicMock()
            p = mock.patch('ruamel.yaml.safe_load', mock_ruamel_yaml)
            p.start().return_value = hieradata
            self.addCleanup(p.stop)
        else:
            mock_yaml_obj = mock.MagicMock()
            mock_yaml_obj.load.return_value = hieradata
            p = mock.patch('sysinv.agent.kube_host.YAML', return_value=mock_yaml_obj)
            p.start()
            self.addCleanup(p.stop)

        auth = self.containerd_operator._get_auth()

        # Actually asserts auth == None
        self.assertFalse(auth)
        mock_open.assert_called_once()
        if is_debian_bullseye():
            mock_ruamel_yaml.assert_called_once_with(fake_file_object)
        else:
            mock_yaml_obj.load.assert_called_once_with(fake_file_object)

    def test_pull_images_suceess(self):
        """Test successful image pull
        """
        fake_auth = "fake_username:fake_password"
        fake_exisitng_image_list = [f"{constants.DOCKER_REGISTRY_SERVER}/fake_image1",
                                    f"{constants.DOCKER_REGISTRY_SERVER}/fake_image2"]
        images_to_be_pulled = ['fake_image1', 'fake_image2', 'fake_image3', 'fake_image4']

        mock_get_crictl_image_list = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.get_crictl_image_list', mock_get_crictl_image_list)
        p.start().return_value = fake_exisitng_image_list
        self.addCleanup(p.stop)

        mock_pull_image_to_crictl = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pull_image_to_crictl', mock_pull_image_to_crictl)
        p.start()
        self.addCleanup(p.stop)

        result = self.containerd_operator.pull_images(images_to_be_pulled, fake_auth)

        self.assertTrue(result)
        mock_get_crictl_image_list.assert_called_once()
        expected_calls = [mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image3", fake_auth),
                          mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image4", fake_auth)]
        mock_pull_image_to_crictl.assert_has_calls(expected_calls, any_order=True)
        self.assertEqual(mock_pull_image_to_crictl.call_count, 2)

    def test_pull_images_suceess_all_images_exist_already(self):
        """Test successful image pull. All images to be pulled existed alaready in crictl
        """
        fake_auth = "fake_username:fake_password"
        fake_exisitng_image_list = [f"{constants.DOCKER_REGISTRY_SERVER}/fake_image1",
                                    f"{constants.DOCKER_REGISTRY_SERVER}/fake_image2"]
        images_to_be_pulled = ['fake_image1', 'fake_image2']

        mock_get_crictl_image_list = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.get_crictl_image_list', mock_get_crictl_image_list)
        p.start().return_value = fake_exisitng_image_list
        self.addCleanup(p.stop)

        mock_pull_image_to_crictl = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pull_image_to_crictl', mock_pull_image_to_crictl)
        p.start()
        self.addCleanup(p.stop)

        result = self.containerd_operator.pull_images(images_to_be_pulled, fake_auth)

        self.assertTrue(result)
        mock_get_crictl_image_list.assert_called_once()
        mock_pull_image_to_crictl.assert_not_called()

    def test_pull_images_suceess_failed_to_get_existing_image_list(self):
        """Test successful image pull: Failed to get existing crictl image list
        """
        fake_auth = "fake_username:fake_password"
        images_to_be_pulled = ['fake_image1', 'fake_image2', 'fake_image3', 'fake_image4']

        mock_get_crictl_image_list = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.get_crictl_image_list', mock_get_crictl_image_list)
        p.start().side_effect = exception.SysinvException("Fake Error")
        self.addCleanup(p.stop)

        mock_pull_image_to_crictl = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pull_image_to_crictl', mock_pull_image_to_crictl)
        p.start()
        self.addCleanup(p.stop)

        result = self.containerd_operator.pull_images(images_to_be_pulled, fake_auth)

        self.assertTrue(result)
        mock_get_crictl_image_list.assert_called_once()
        expected_calls = [mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image1", fake_auth),
                          mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image2", fake_auth),
                          mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image3", fake_auth),
                          mock.call(f"{constants.DOCKER_REGISTRY_SERVER}/fake_image4", fake_auth)]
        mock_pull_image_to_crictl.assert_has_calls(expected_calls, any_order=True)
        self.assertEqual(mock_pull_image_to_crictl.call_count, 4)

    def test_pull_images_failure_image_pull_exception(self):
        """Test image pull failure: Image pull exception
        """
        fake_auth = "fake_username:fake_password"
        images_to_be_pulled = ['fake_image1', 'fake_image2', 'fake_image3', 'fake_image4']

        mock_get_crictl_image_list = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.get_crictl_image_list', mock_get_crictl_image_list)
        p.start().return_value = []
        self.addCleanup(p.stop)

        mock_pull_image_to_crictl = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pull_image_to_crictl', mock_pull_image_to_crictl)
        p.start().side_effect = exception.SysinvException("Fake error")
        self.addCleanup(p.stop)

        result = self.containerd_operator.pull_images(images_to_be_pulled, fake_auth)

        self.assertFalse(result)
        mock_get_crictl_image_list.assert_called_once()
        mock_pull_image_to_crictl.assert_called()


class TestKubernetesOperator(base.TestCase):

    def setUp(self):
        super(TestKubernetesOperator, self).setUp()
        self.context = context.get_admin_context()
        self.kube_controller_operator = kube_host.KubeControllerOperator(
            self.context, "FAKE_UUID", "FAKE_HOSTNAME")
        self.kube_worker_operator = kube_host.KubeWorkerOperator(
            self.context, "FAKE_UUID", "FAKE_HOSTNAME")

    def tearDown(self):
        super(TestKubernetesOperator, self).tearDown()

    def test_kube_upgrade_kubelet_controller_host_success_same_pause_image_version(self):
        """Test successful kubelet upgrade on controller hosts (same pause image versions)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        same_fake_pause_image = 'same_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            same_fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': same_fake_pause_image},
                                 {'pause': same_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_not_called()
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_called_once_with(kubernetes.KUBERNETES_SYMLINKS_STAGE_2,
                                                         'fake_to_kube_version')
        mock_enable_kubelet_garbage_collection.assert_not_called()
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_controller_host_success_different_pause_image_version(self):
        """Test successful kubelet upgrade on controller hosts (different pause image versions)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        containerd_write_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            different_fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.return_value.write.assert_called_with(containerd_write_data + '\n')
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_called_once_with(kubernetes.KUBERNETES_SYMLINKS_STAGE_2,
                                                         'fake_to_kube_version')
        mock_enable_kubelet_garbage_collection.assert_not_called()
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_controller_host_success_final_kube_version(self):
        """Test successful kubelet upgrade on controller hosts (is_final_version is True)

        to_kube_version is final version in the current multi-version kubernetes upgrade attempt
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = True
        same_fake_pause_image = 'same_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            same_fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': same_fake_pause_image},
                                 {'pause': same_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_not_called()
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_called_once_with(kubernetes.KUBERNETES_SYMLINKS_STAGE_2,
                                                         'fake_to_kube_version')
        mock_enable_kubelet_garbage_collection.assert_called_once()
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_controller_host_failure_pause_image_version_update_failure(self):
        """Test failure of kubelet upgrade on controller hosts (pause image update failure)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = True
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_not_called()
        mock_enable_kubelet_garbage_collection.assert_not_called()
        mock_pmon_restart_service.assert_not_called()

    def test_kube_upgrade_kubelet_controller_host_failure_symlink_update_failure(self):
        """Test failure of kubelet upgrade on controller hosts (symlink update failure)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = True
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        containerd_write_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            different_fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.return_value.write.assert_called_with(containerd_write_data + '\n')
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_called_once()
        mock_enable_kubelet_garbage_collection.assert_not_called()
        mock_pmon_restart_service.assert_not_called()

    def test_kube_upgrade_kubelet_controller_host_failure_service_restart_failure(self):
        """Test failure of kubelet upgrade on controller hosts (kubelet service restart failure)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = True
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        containerd_write_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            different_fake_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.return_value.write.assert_called_with(containerd_write_data + '\n')
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_called_once()
        mock_enable_kubelet_garbage_collection.assert_called_once()
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_worker_host_success_same_pause_image_version(self):
        """Test successful kubelet upgrade on worker hosts (same pause image versions)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        same_fake_pause_image = 'same_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            same_fake_pause_image)

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': same_fake_pause_image},
                                 {'pause': same_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_crictl_pull_images = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.ContainerdOperator.pull_images',
                       mock_crictl_pull_images)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_worker_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_not_called()
        mock_crictl_pull_images.assert_not_called()
        mock_kubeadm_upgrade_node.assert_called_once_with('fake_to_kube_version')
        mock_update_kube_symlink.assert_has_calls(
            [mock.call(kubernetes.KUBERNETES_SYMLINKS_STAGE_1, 'fake_to_kube_version'),
             mock.call(kubernetes.KUBERNETES_SYMLINKS_STAGE_2, 'fake_to_kube_version')],
            any_order=True)
        self.assertEqual(mock_update_kube_symlink.call_count, 2)
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_worker_host_success_different_pause_image_versions(self):
        """Test successful kubelet upgrade on worker hosts (different pause image versions)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        fake_creds = {'username': 'fake_username', 'password': 'fake_password'}
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        containerd_write_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            different_fake_pause_image)
        image_pull_result = True

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_get_local_docker_registry_auth = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.get_local_docker_registry_auth',
                       mock_get_local_docker_registry_auth)
        p.start().return_value = fake_creds
        self.addCleanup(p.stop)

        mock_crictl_pull_images = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.ContainerdOperator.pull_images',
                       mock_crictl_pull_images)
        p.start().return_value = image_pull_result
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_worker_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_called()
        mock_file_open.return_value.write.assert_called_with(containerd_write_data + '\n')
        mock_crictl_pull_images.assert_called_once()
        mock_get_local_docker_registry_auth.assert_called_once()
        mock_kubeadm_upgrade_node.assert_called_once_with('fake_to_kube_version')
        mock_update_kube_symlink.assert_has_calls(
            [mock.call(kubernetes.KUBERNETES_SYMLINKS_STAGE_1, 'fake_to_kube_version'),
             mock.call(kubernetes.KUBERNETES_SYMLINKS_STAGE_2, 'fake_to_kube_version')],
            any_order=True)
        self.assertEqual(mock_update_kube_symlink.call_count, 2)
        mock_pmon_restart_service.assert_called_once()

    def test_kube_upgrade_kubelet_worker_host_failure_image_pull_failure(self):
        """Test failed kubelet upgrade on worker hosts (Image pull failure)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        fake_creds = {'username': 'fake_username', 'password': 'fake_password'}
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        image_pull_result = False

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_get_local_docker_registry_auth = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.get_local_docker_registry_auth',
                       mock_get_local_docker_registry_auth)
        p.start().return_value = fake_creds
        self.addCleanup(p.stop)

        mock_crictl_pull_images = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.ContainerdOperator.pull_images',
                       mock_crictl_pull_images)
        p.start().return_value = image_pull_result
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_worker_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_not_called()
        mock_get_local_docker_registry_auth.assert_called_once()
        mock_crictl_pull_images.assert_called_once()
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_not_called()
        mock_pmon_restart_service.assert_not_called()

    def test_kube_upgrade_kubelet_worker_host_failure_kubeadm_upgrade_node_failed(self):
        """Test failed kubelet upgrade on worker hosts (kubeadm upgrade node)
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        fake_creds = {'username': 'fake_username', 'password': 'fake_password'}
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            fake_pause_image)
        image_pull_result = True

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_get_local_docker_registry_auth = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.get_local_docker_registry_auth',
                       mock_get_local_docker_registry_auth)
        p.start().return_value = fake_creds
        self.addCleanup(p.stop)

        mock_crictl_pull_images = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.ContainerdOperator.pull_images',
                       mock_crictl_pull_images)
        p.start().return_value = image_pull_result
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_worker_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_file_open.assert_not_called()
        mock_get_local_docker_registry_auth.assert_called_once()
        mock_crictl_pull_images.assert_called_once()
        mock_kubeadm_upgrade_node.assert_called_once()
        mock_update_kube_symlink.assert_not_called()
        mock_pmon_restart_service.assert_not_called()

    def test_kube_upgrade_kubelet_worker_host_failure_containerd_config_invalid_content(self):
        """Test failure of kubelet upgrade on worker hosts (pause image update failure)

        Containerd config.toml invalid content
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = True
        fake_pause_image = 'fake_pause_image'
        different_fake_pause_image = 'different_fake_pause_image'
        containerd_read_data = ""

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': fake_pause_image},
                                 {'pause': different_fake_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        # Mock open inside method _update_pause_image_in_containerd
        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_worker_operator.upgrade_kubelet,
                          from_kube_version,
                          to_kube_version,
                          is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_has_calls([mock.call('fake_from_kube_version'),
                                              mock.call('fake_to_kube_version')], any_order=True)
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_update_kube_symlink.assert_not_called()
        mock_enable_kubelet_garbage_collection.assert_not_called()
        mock_pmon_restart_service.assert_not_called()

    def test_kubeadm_upgrade_node_success(self):
        """Test successful execution of kubeadm upgrade node on worker host
        """
        to_kube_version = 'vfake_to_kube_version'

        mock_execute_and_watch = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute_and_watch', mock_execute_and_watch)
        p.start()
        self.addCleanup(p.stop)

        self.kube_worker_operator.kubeadm_upgrade_node(to_kube_version)

        mock_execute_and_watch.assert_called()

    def test_kubeadm_upgrade_node_command_failure(self):
        """Test failed execution of kubeadm upgrade node on a controller host
        """
        to_kube_version = 'vfake_to_kube_version'

        mock_execute_and_watch = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute_and_watch', mock_execute_and_watch)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.kubeadm_upgrade_node,
                          to_kube_version)

        mock_execute_and_watch.assert_called_once()

    def test_kubeadm_upgrade_apply_success(self):
        """Test successful execution of kubeadm upgrade apply
        """
        to_kube_version = 'vfake_to_kube_version'

        mock_execute_and_watch = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute_and_watch', mock_execute_and_watch)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.kubeadm_upgrade_apply(to_kube_version)

        mock_execute_and_watch.assert_called()

    def test_kubeadm_upgrade_apply_command_failure(self):
        """Test failed execution of kubeadm upgrade apply on a controller host
        """
        to_kube_version = 'vfake_to_kube_version'

        mock_execute_and_watch = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute_and_watch', mock_execute_and_watch)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.kubeadm_upgrade_apply,
                          to_kube_version)

        mock_execute_and_watch.assert_called_once()

    def test_kube_upgrade_control_plane_success_simplex(self):
        """Test successful execution of kubernetes control plane upgrade on simplex
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_first_master = True

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_apply = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeControllerOperator.kubeadm_upgrade_apply',
                       mock_kubeadm_upgrade_apply)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        cm_newest = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='kubelet-config-xyz',
                            namespace=kubernetes.NAMESPACE_KUBE_SYSTEM,
                            creation_timestamp=datetime.datetime(
                                2025, 8, 5, 20, 40, 41),
                            resource_version='1614'
                        ),
                    )

        configmaps = [cm_newest]

        mock_kube_get_all_configmaps = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_all_configmaps',
            mock_kube_get_all_configmaps)
        p.start().return_value = configmaps
        self.addCleanup(p.stop)

        mock_kube_delete_config_map = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_delete_config_map',
            mock_kube_delete_config_map)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_service_account = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_service_account',
            mock_kube_patch_service_account)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_deployment = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_deployment',
            mock_kube_patch_deployment)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_daemonset = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_daemonset',
            mock_kube_patch_daemonset)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._system_mode = \
            constants.SYSTEM_MODE_SIMPLEX
        self.kube_controller_operator.upgrade_control_plane(
            from_kube_version, to_kube_version, is_first_master)

        mock_kubeadm_upgrade_apply.assert_called_once_with(to_kube_version)
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_kube_get_all_configmaps.assert_called_once()
        mock_kube_delete_config_map.assert_not_called()

        self.assertEqual(mock_kube_patch_service_account.call_count, 2)
        mock_kube_patch_service_account.assert_has_calls(
            [mock.call('coredns', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY),
            mock.call('kube-proxy', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)],
            any_order=True)

        mock_kube_patch_deployment.assert_called_once_with(
            'coredns', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)
        mock_kube_patch_daemonset.assert_called_once_with(
            'kube-proxy', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)
        mock_update_kube_symlink.assert_called()

    def test_kube_upgrade_control_plane_success_duplex_first_master(self):
        """Test successful execution of kubernetes control plane upgrade on duplex: first master
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_first_master = True

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_apply = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeControllerOperator.kubeadm_upgrade_apply',
                       mock_kubeadm_upgrade_apply)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_get_all_configmaps = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_all_configmaps',
            mock_kube_get_all_configmaps)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_delete_config_map = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_delete_config_map',
            mock_kube_delete_config_map)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_service_account = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_service_account',
            mock_kube_patch_service_account)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_deployment = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_deployment',
            mock_kube_patch_deployment)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_daemonset = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_daemonset',
            mock_kube_patch_daemonset)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._system_mode = \
            constants.SYSTEM_MODE_DUPLEX
        self.kube_controller_operator.upgrade_control_plane(
            from_kube_version, to_kube_version, is_first_master)

        mock_kubeadm_upgrade_apply.assert_called()
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_kube_get_all_configmaps.assert_not_called()
        mock_kube_delete_config_map.assert_not_called()
        mock_kube_patch_deployment.assert_not_called()
        mock_kube_patch_daemonset.assert_not_called()
        mock_update_kube_symlink.assert_called_once()

    def test_kube_upgrade_control_plane_success_duplex_second_master(self):
        """Test successful execution of kubernetes control plane upgrade on duplex: Second master
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_first_master = False

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_apply = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeControllerOperator.kubeadm_upgrade_apply',
                       mock_kubeadm_upgrade_apply)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        cm_oldest = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='kubelet-config-abc',
                            namespace=kubernetes.NAMESPACE_KUBE_SYSTEM,
                            creation_timestamp=datetime.datetime(
                                2025, 8, 5, 20, 40, 40),
                            resource_version='1612'
                        ),
                    )

        cm_old = kubernetes.client.V1ConfigMap(
                    kind="ConfigMap",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name='kubelet-config-pqr',
                        namespace=kubernetes.NAMESPACE_KUBE_SYSTEM,
                        creation_timestamp=datetime.datetime(
                            2025, 8, 5, 20, 40, 41),
                        resource_version='1613'
                    ),
                )

        cm_newest = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='kubelet-config-xyz',
                            namespace=kubernetes.NAMESPACE_KUBE_SYSTEM,
                            creation_timestamp=datetime.datetime(
                                2025, 8, 5, 20, 40, 41),
                            resource_version='1614'
                        ),
                    )

        configmaps = [cm_oldest, cm_old, cm_newest]

        mock_kube_get_all_configmaps = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_get_all_configmaps',
            mock_kube_get_all_configmaps)
        p.start().return_value = configmaps
        self.addCleanup(p.stop)

        mock_kube_delete_config_map = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_delete_config_map',
            mock_kube_delete_config_map)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_service_account = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_service_account',
            mock_kube_patch_service_account)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_deployment = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_deployment',
            mock_kube_patch_deployment)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_daemonset = mock.MagicMock()
        p = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_daemonset',
            mock_kube_patch_daemonset)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._system_mode = \
            constants.SYSTEM_MODE_DUPLEX
        self.kube_controller_operator.upgrade_control_plane(
            from_kube_version, to_kube_version, is_first_master)

        mock_kubeadm_upgrade_apply.assert_not_called()
        mock_kubeadm_upgrade_node.assert_called_once_with(to_kube_version)
        mock_kube_get_all_configmaps.assert_called_once()

        self.assertEqual(mock_kube_delete_config_map.call_count, 2)
        mock_kube_delete_config_map.assert_has_calls(
            [mock.call('kubelet-config-abc', kubernetes.NAMESPACE_KUBE_SYSTEM),
            mock.call('kubelet-config-pqr', kubernetes.NAMESPACE_KUBE_SYSTEM)],
            any_order=True)

        self.assertEqual(mock_kube_patch_service_account.call_count, 2)
        mock_kube_patch_service_account.assert_has_calls(
            [mock.call('coredns', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY),
            mock.call('kube-proxy', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)],
            any_order=True)

        mock_kube_patch_deployment.assert_called_once_with(
            'coredns', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)
        mock_kube_patch_daemonset.assert_called_once_with(
            'kube-proxy', kubernetes.NAMESPACE_KUBE_SYSTEM, body=mock.ANY)
        mock_update_kube_symlink.assert_called()

    def test_kube_upgrade_control_plane_failure_simplex(self):
        """Test failed execution of kubernetes control plane upgrade on simplex
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_first_master = True

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_apply = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeControllerOperator.kubeadm_upgrade_apply',
                       mock_kubeadm_upgrade_apply)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_get_all_configmaps = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_get_all_configmaps',
                       mock_kube_get_all_configmaps)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_delete_config_map = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_delete_config_map',
                       mock_kube_delete_config_map)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_service_account = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_service_account',
                       mock_kube_patch_service_account)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_deployment = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_deployment',
                       mock_kube_patch_deployment)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_daemonset = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_daemonset',
                       mock_kube_patch_daemonset)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._system_mode = \
            constants.SYSTEM_MODE_SIMPLEX
        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.upgrade_control_plane,
                          from_kube_version,
                          to_kube_version,
                          is_first_master)

        mock_kubeadm_upgrade_apply.assert_called_once_with(to_kube_version)
        mock_kubeadm_upgrade_node.assert_not_called()
        mock_kube_get_all_configmaps.assert_not_called()
        mock_kube_delete_config_map.assert_not_called()
        mock_kube_patch_service_account.assert_not_called()
        mock_kube_patch_deployment.assert_not_called()
        mock_kube_patch_daemonset.assert_not_called()
        mock_update_kube_symlink.assert_not_called()

    def test_kube_upgrade_control_plane_failure_duplex(self):
        """Test failed execution of kubernetes control plane upgrade on duplex
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_first_master = False

        mock_backup_kubelet_config = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.kubernetes.backup_kubelet_config',
                       mock_backup_kubelet_config)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_apply = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeControllerOperator.kubeadm_upgrade_apply',
                       mock_kubeadm_upgrade_apply)
        p.start()
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        cm_newest = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='kubelet-config-xyz',
                            namespace=kubernetes.NAMESPACE_KUBE_SYSTEM,
                            creation_timestamp=datetime.datetime(
                                2025, 8, 5, 20, 40, 41),
                            resource_version='1614'
                        ),
                    )

        configmaps = [cm_newest]

        mock_kube_get_all_configmaps = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_get_all_configmaps',
                       mock_kube_get_all_configmaps)
        p.start().return_value = configmaps
        self.addCleanup(p.stop)

        mock_kube_delete_config_map = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_delete_config_map',
                       mock_kube_delete_config_map)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_service_account = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_service_account',
                       mock_kube_patch_service_account)
        p.start()
        self.addCleanup(p.stop)

        mock_kube_patch_deployment = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_deployment',
                       mock_kube_patch_deployment)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_kube_patch_daemonset = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_patch_daemonset',
                       mock_kube_patch_daemonset)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._system_mode = \
            constants.SYSTEM_MODE_DUPLEX
        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.upgrade_control_plane,
                          from_kube_version,
                          to_kube_version,
                          is_first_master)

        mock_kubeadm_upgrade_apply.assert_not_called()
        mock_kubeadm_upgrade_node.assert_called_once_with(to_kube_version)
        mock_kube_get_all_configmaps.assert_called_once()
        mock_kube_delete_config_map.assert_not_called()
        mock_kube_patch_service_account.assert_called()
        mock_kube_patch_deployment.assert_called()
        mock_kube_patch_daemonset.assert_not_called()
        mock_update_kube_symlink.assert_not_called()

    def test_update_kube_symlink_success_stage1(self):
        """Test successful execution of kube symlink update: stage1
        """
        link = kubernetes.KUBERNETES_SYMLINKS_STAGE_1
        to_kube_version = "vfake_to_kube_version"
        versioned_stage = "fake_versioned_stage"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start().return_value = versioned_stage
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._update_kube_symlink(link, to_kube_version)

        mock_os_path_join.assert_called()
        mock_os_path_islink.assert_called_once_with(link)
        mock_os_remove.assert_called_once_with(link)
        mock_os_symlink.assert_called_once_with(versioned_stage, link)

    def test_update_kube_symlink_success_stage2(self):
        """Test successful execution of kube symlink update: stage2
        """
        link = kubernetes.KUBERNETES_SYMLINKS_STAGE_2
        to_kube_version = "vfake_to_kube_version"
        versioned_stage = "fake_versioned_stage"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start().return_value = versioned_stage
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = False
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator._update_kube_symlink(link, to_kube_version)

        mock_os_path_join.assert_called()
        mock_os_path_islink.assert_called_once_with(link)
        mock_os_remove.assert_not_called()
        mock_os_symlink.assert_called_once_with(versioned_stage, link)

    def test_update_kube_symlink_failure_invalid_link(self):
        """Test failed execution of kube symlink update: invalid link
        """
        link = 'crap_link_path'
        to_kube_version = "vfake_to_kube_version"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start()
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = False
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator._update_kube_symlink,
                          link,
                          to_kube_version)

        mock_os_path_join.assert_not_called()
        mock_os_path_islink.assert_not_called()
        mock_os_remove.assert_not_called()
        mock_os_symlink.assert_not_called()

    def test_update_kube_symlink_failure_invalid_kube_version(self):
        """Test failed execution of kube symlink update: invalid kube version
        """
        link = kubernetes.KUBERNETES_SYMLINKS_STAGE_1
        to_kube_version = "vfake_invalid_to_kube_version"
        versioned_stage = "fake_versioned_stage"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start().return_value = versioned_stage
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator._update_kube_symlink,
                          link,
                          to_kube_version)

        mock_os_path_join.assert_called_once()
        mock_os_path_islink.assert_called_once_with(link)
        mock_os_remove.assert_called_once_with(link)
        mock_os_symlink.assert_called_once_with(versioned_stage, link)

    def test_update_etcd_symlink_success_stage0(self):
        """Test successful execution of etcd symlink update: stage0
        """
        link = etcd.ETCD_SYMLINKS_STAGE_0
        to_etcd_version = "vfake_to_etcd_version"
        versioned_stage = "fake_versioned_stage"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start().return_value = versioned_stage
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.\
            _etcd_operator.update_etcd_symlink(to_etcd_version)

        mock_os_path_join.assert_called()
        mock_os_path_islink.assert_called_once_with(link)
        mock_os_remove.assert_called_once_with(link)
        mock_os_symlink.assert_called_once_with(versioned_stage, link)

    def test_update_etcd_symlink_failure_invalid_etcd_version(self):
        """Test failed execution of etcd symlink update: invalid etcd version
        """
        link = etcd.ETCD_SYMLINKS_STAGE_0
        to_etcd_version = "vfake_invalid_to_etcd_version"
        versioned_stage = "fake_versioned_stage"

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start().return_value = versioned_stage
        self.addCleanup(p.stop)

        mock_os_path_islink = mock.MagicMock()
        p = mock.patch('os.path.islink', mock_os_path_islink)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_remove = mock.MagicMock()
        p = mock.patch('os.remove', mock_os_remove)
        p.start()
        self.addCleanup(p.stop)

        mock_os_symlink = mock.MagicMock()
        p = mock.patch('os.symlink', mock_os_symlink)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator.
                          _etcd_operator.update_etcd_symlink,
                          to_etcd_version)

        mock_os_path_join.assert_called_once()
        mock_os_path_islink.assert_called_once_with(link)
        mock_os_remove.assert_called_once_with(link)
        mock_os_symlink.assert_called_once_with(versioned_stage, link)

    def test_pin_control_plane_images_success(self):
        """Test successful execution of _pin_unpin_control_plane_images: pin images
        """
        version = "v1.32.2"
        images = {
            "kube-apiserver": f"registry.k8s.io/kube-apiserver:{version}",
            "kube-scheduler": f"registry.k8s.io/kube-scheduler:{version}",
            "kube-controller-manager": f"registry.k8s.io/kube-controller-manager:{version}",
            "pause": f"registry.k8s.io/pause:{version}"
        }

        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().return_value = images
        self.addCleanup(p.stop)

        self.kube_controller_operator._pin_unpin_control_plane_images(pin_images_version=version)

        mock_pin_ctr_image.assert_called()
        mock_unpin_ctr_image.assert_not_called()
        mock_get_k8s_images.assert_called()

    def test_unpin_control_plane_images_success(self):
        """Test successful execution of _pin_unpin_control_plane_images: unpin images
        """
        version = "v1.32.2"
        images = {
            "kube-apiserver": f"registry.k8s.io/kube-apiserver:{version}",
            "kube-scheduler": f"registry.k8s.io/kube-scheduler:{version}",
            "kube-controller-manager": f"registry.k8s.io/kube-controller-manager:{version}",
            "pause": f"registry.k8s.io/pause:{version}"
        }

        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().return_value = images
        self.addCleanup(p.stop)

        self.kube_controller_operator._pin_unpin_control_plane_images(unpin_images_version=version)

        mock_pin_ctr_image.assert_not_called()
        mock_unpin_ctr_image.assert_called()
        mock_get_k8s_images.assert_called_once()

    def test_pin_unpin_control_plane_images_success(self):
        """Test successful execution of _pin_unpin_control_plane_images: pin-unpin images
        """
        pin_version = "v1.33.0"
        unpin_version = "v1.32.2"
        images = [
            {
                "kube-apiserver": f"registry.k8s.io/kube-apiserver:{pin_version}",
                "kube-scheduler": f"registry.k8s.io/kube-scheduler:{pin_version}",
                "kube-controller-manager": f"registry.k8s.io/kube-controller-manager:{pin_version}",
                "pause": f"registry.k8s.io/pause:{pin_version}"
            },
            {
                "kube-apiserver": f"registry.k8s.io/kube-apiserver:{unpin_version}",
                "kube-scheduler": f"registry.k8s.io/kube-scheduler:{unpin_version}",
                "kube-controller-manager":
                f"registry.k8s.io/kube-controller-manager:{unpin_version}",
                "pause": f"registry.k8s.io/pause:{unpin_version}"
            }
        ]

        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = images
        self.addCleanup(p.stop)

        self.kube_controller_operator._pin_unpin_control_plane_images(
            pin_images_version=pin_version, unpin_images_version=unpin_version)

        mock_pin_ctr_image.assert_called()
        mock_unpin_ctr_image.assert_called()
        expected_calls = [mock.call(pin_version.strip('v')), mock.call(unpin_version.strip('v'))]
        mock_get_k8s_images.assert_has_calls(expected_calls)
        self.assertEqual(mock_get_k8s_images.call_count, 2)

    def test_pin_unpin_control_plane_images_failure_unspecified_version(self):
        """Test failed execution of _pin_unpin_control_plane_images: unspecified versions
        """
        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator._pin_unpin_control_plane_images)

        mock_pin_ctr_image.assert_not_called()
        mock_unpin_ctr_image.assert_not_called()

    def test_pin_unpin_control_plane_images_failure_same_version(self):
        """Test failed execution of _pin_unpin_control_plane_images: same versions specified
        """
        pin_version = "v1.32.2"
        unpin_version = "v1.32.2"

        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator._pin_unpin_control_plane_images,
                          pin_version,
                          unpin_version)

        mock_pin_ctr_image.assert_not_called()
        mock_unpin_ctr_image.assert_not_called()

    def test_kube_upgrade_kubelet_controller_host_success_upgrade_retry(self):
        """Test successful kubelet upgrade on controller after aborted upgrade retry
        and correctly applies a valid pause image.
        """
        from_kube_version = 'vfake_from_kube_version'
        to_kube_version = 'vfake_to_kube_version'
        is_final_version = False
        from_pause_image = 'registry.k8s.io/pause:3.10'
        target_pause_image = 'registry.k8s.io/pause:3.10.1'
        # Containerd already has the target pause image from previous aborted upgrade
        containerd_read_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                            target_pause_image)
        expected_write_data = 'sandbox_image = "%s/%s"' % (constants.DOCKER_REGISTRY_SERVER,
                                                           target_pause_image)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = [{'pause': from_pause_image},
                                 {'pause': target_pause_image}]
        self.addCleanup(p.stop)

        mock_kubeadm_upgrade_node = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator.kubeadm_upgrade_node',
                       mock_kubeadm_upgrade_node)
        p.start()
        self.addCleanup(p.stop)

        mock_file_open = mock.mock_open(read_data=containerd_read_data)
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        mock_update_kube_symlink = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.KubeHostOperator._update_kube_symlink',
                       mock_update_kube_symlink)
        p.start()
        self.addCleanup(p.stop)

        mock_enable_kubelet_garbage_collection = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.enable_kubelet_garbage_collection',
                       mock_enable_kubelet_garbage_collection)
        p.start()
        self.addCleanup(p.stop)

        mock_pmon_restart_service = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.pmon_restart_service', mock_pmon_restart_service)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.upgrade_kubelet(
            from_kube_version, to_kube_version, is_final_version)

        self.assertEqual(mock_get_k8s_images.call_count, 2)
        # Verify the write produces the correct value (not a corrupted tag like 3.10.1.1)
        mock_file_open.return_value.write.assert_called_with(expected_write_data + '\n')
        mock_update_kube_symlink.assert_called_once_with(kubernetes.KUBERNETES_SYMLINKS_STAGE_2,
                                                         'fake_to_kube_version')
        mock_pmon_restart_service.assert_called_once()

    def test_pin_unpin_control_plane_images_failure_operation_error(self):
        """Test failed execution of _pin_unpin_control_plane_images: operation error
        """
        pin_version = "v1.32.2"
        unpin_version = "v1.33.0"

        mock_pin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.pin_ctr_image', mock_pin_ctr_image)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_unpin_ctr_image = mock.MagicMock()
        p = mock.patch('sysinv.common.containers.unpin_ctr_image', mock_unpin_ctr_image)
        p.start()
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          self.kube_controller_operator._pin_unpin_control_plane_images,
                          pin_version,
                          unpin_version)

        mock_pin_ctr_image.assert_called()
        mock_unpin_ctr_image.assert_not_called()
        mock_get_k8s_images.assert_called_once()

    def _mock_node_status(self, ready):
        """Build a fake node status object with a Ready condition."""
        condition = mock.MagicMock()
        condition.type = 'Ready'
        condition.status = 'True' if ready else 'False'
        node_status = mock.MagicMock()
        node_status.status.conditions = [condition]
        return node_status

    def test_wait_for_kube_upgrade_preflight_readiness_success_first_try(self):
        """Test preflight readiness passes on the first iteration
        """
        mock_endpoints = mock.MagicMock(return_value=True)
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        mock_node_status = mock.MagicMock(
            return_value=self._mock_node_status(ready=True))
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        mock_sleep = mock.MagicMock()
        p = mock.patch('sysinv.agent.kube_host.time.sleep', mock_sleep)
        p.start()
        self.addCleanup(p.stop)

        # Should return without raising and without sleeping.
        self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness()

        mock_endpoints.assert_called_once()
        mock_node_status.assert_called_once()
        mock_sleep.assert_not_called()

    def test_wait_for_kube_upgrade_preflight_readiness_success_after_retry(self):
        """Test preflight readiness passes after an initial failed iteration
        """
        # First iteration: endpoints unhealthy; second iteration: healthy+ready.
        mock_endpoints = mock.MagicMock(side_effect=[False, True])
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        mock_node_status = mock.MagicMock(
            return_value=self._mock_node_status(ready=True))
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        # Patch the whole time module reference used by kube_host so the
        # deadline loop is fully controlled and never sleeps for real.
        # time.time() call sequence for two passes ending in success:
        #   1) start_time            -> 0
        #   2) while check (pass 1)  -> 0   (< deadline 120, body runs)
        #   3) elapsed log (pass 1)  -> 5
        #   4) while check (pass 2)  -> 10  (< deadline 120, body runs)
        #   pass 2 succeeds and returns before the elapsed log line
        mock_time = mock.MagicMock()
        mock_time.time.side_effect = [0, 0, 5, 10]
        p = mock.patch('sysinv.agent.kube_host.time', mock_time)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness()

        self.assertEqual(mock_endpoints.call_count, 2)
        # node status only queried on the second (healthy) iteration
        mock_node_status.assert_called_once()
        mock_time.sleep.assert_called_once()

    def test_wait_for_kube_upgrade_preflight_readiness_timeout(self):
        """Test preflight readiness raises SysinvException on timeout
        """
        # Endpoints never become healthy.
        mock_endpoints = mock.MagicMock(return_value=False)
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        mock_node_status = mock.MagicMock()
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        # time.time() call sequence for one pass then timeout:
        #   1) start_time            -> 0
        #   2) while check (pass 1)  -> 0    (< deadline 120, body runs once)
        #   3) elapsed log (pass 1)  -> 50
        #   4) while check (pass 2)  -> 121  (>= deadline 120, loop exits)
        mock_time = mock.MagicMock()
        mock_time.time.side_effect = [0, 0, 50, 121]
        p = mock.patch('sysinv.agent.kube_host.time', mock_time)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(
            exception.SysinvException,
            self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness)

        # Endpoints checked once; node status never reached (endpoints unhealthy).
        mock_endpoints.assert_called_once()
        mock_node_status.assert_not_called()

    def test_wait_for_kube_upgrade_preflight_readiness_endpoints_ok_node_not_ready(self):
        """Test preflight keeps retrying when endpoints are healthy but the
        node is not yet Ready, then succeeds once the node becomes Ready.
        """
        # Endpoints healthy on both passes.
        mock_endpoints = mock.MagicMock(return_value=True)
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        # Pass 1: node not Ready; Pass 2: node Ready.
        mock_node_status = mock.MagicMock(side_effect=[
            self._mock_node_status(ready=False),
            self._mock_node_status(ready=True)])
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        # Two passes ending in success (same clock sequence as the retry test).
        mock_time = mock.MagicMock()
        mock_time.time.side_effect = [0, 0, 5, 10]
        p = mock.patch('sysinv.agent.kube_host.time', mock_time)
        p.start()
        self.addCleanup(p.stop)

        self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness()

        # Endpoints healthy both passes, so node status queried both passes.
        self.assertEqual(mock_endpoints.call_count, 2)
        self.assertEqual(mock_node_status.call_count, 2)
        # Looped once (node not ready on pass 1) before succeeding.
        mock_time.sleep.assert_called_once()

    def test_wait_for_kube_upgrade_preflight_readiness_endpoints_exception_swallowed(self):
        """Test an exception from the endpoints health check is swallowed
        (treated as unhealthy) rather than propagated.
        """
        # Endpoints check raises every time -> never healthy -> timeout.
        mock_endpoints = mock.MagicMock(side_effect=Exception("boom"))
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        mock_node_status = mock.MagicMock()
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        # One pass then timeout.
        mock_time = mock.MagicMock()
        mock_time.time.side_effect = [0, 0, 50, 121]
        p = mock.patch('sysinv.agent.kube_host.time', mock_time)
        p.start()
        self.addCleanup(p.stop)

        # The endpoints exception must not escape; the method raises the
        # timeout SysinvException instead.
        self.assertRaises(
            exception.SysinvException,
            self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness)

        mock_endpoints.assert_called_once()
        # Node status never queried because endpoints were treated as unhealthy.
        mock_node_status.assert_not_called()

    def test_wait_for_kube_upgrade_preflight_readiness_node_status_exception_swallowed(self):
        """Test an exception from the node status query is swallowed
        (treated as not Ready) rather than propagated.
        """
        # Endpoints healthy so the node status query is reached.
        mock_endpoints = mock.MagicMock(return_value=True)
        p = mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       mock_endpoints)
        p.start()
        self.addCleanup(p.stop)

        # Node status query raises every time -> never Ready -> timeout.
        mock_node_status = mock.MagicMock(side_effect=Exception("boom"))
        p = mock.patch.object(
            self.kube_controller_operator._kubernetes_operator,
            'kube_get_node_status', mock_node_status)
        p.start()
        self.addCleanup(p.stop)

        # One pass then timeout.
        mock_time = mock.MagicMock()
        mock_time.time.side_effect = [0, 0, 50, 121]
        p = mock.patch('sysinv.agent.kube_host.time', mock_time)
        p.start()
        self.addCleanup(p.stop)

        # The node status exception must not escape; the method raises the
        # timeout SysinvException instead.
        self.assertRaises(
            exception.SysinvException,
            self.kube_controller_operator.wait_for_kube_upgrade_preflight_readiness)

        mock_endpoints.assert_called_once()
        mock_node_status.assert_called_once()

    def _mock_upgrade_etcd(self, fixed_member, active, wait_active):
        """Mock upgrade_etcd() steps 3.5.26 -> 3.6.9 -> 3.7.3.

        :param active: service name -> systemctl_is_active_service() result
        :param wait_active: service name -> systemctl_wait_is_active_service()
        :returns: (upgrade_etcd_binary mock, sm_restart_service mock)
        """
        etcd_operator = self.kube_controller_operator._etcd_operator
        patches = [
            mock.patch.object(etcd_operator, 'get_installed_etcd_versions',
                              return_value=['3.5.26', '3.6.9', '3.7.3']),
            mock.patch.object(etcd_operator, 'get_etcd_version_from_symlink',
                              return_value='3.5.26'),
            mock.patch('sysinv.common.etcd.get_fixed_member_config',
                       return_value={'ETCD_DATA_DIR': '/fake'}
                       if fixed_member else None),
            mock.patch('sysinv.common.utils.systemctl_is_active_service',
                       side_effect=lambda service: active[service]),
            mock.patch('sysinv.common.utils.systemctl_wait_is_active_service',
                       side_effect=lambda service, timeout: wait_active[service]),
            mock.patch('sysinv.common.kubernetes.k8s_wait_for_endpoints_health',
                       return_value=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(etcd_operator, 'upgrade_etcd_binary')
        mock_binary = p.start()
        self.addCleanup(p.stop)
        p = mock.patch('sysinv.common.utils.sm_restart_service')
        mock_sm = p.start()
        self.addCleanup(p.stop)
        return mock_binary, mock_sm

    def test_upgrade_etcd_restarts_floating_each_step(self):
        floating = kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME
        fixed = etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME
        mock_binary, mock_sm = self._mock_upgrade_etcd(
            True, {fixed: True, floating: True}, {fixed: True, floating: True})
        self.assertTrue(self.kube_controller_operator.upgrade_etcd('3.7.3'))
        self.assertEqual([mock.call('3.6.9'), mock.call('3.7.3')],
                         mock_binary.call_args_list)
        self.assertEqual([mock.call(floating)] * 2, mock_sm.call_args_list)

    def test_upgrade_etcd_floating_inactive_not_restarted(self):
        # standby controller or AIO-SX: no floating member runs here
        floating = kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME
        fixed = etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME
        mock_binary, mock_sm = self._mock_upgrade_etcd(
            True, {fixed: True, floating: False}, {fixed: True, floating: False})
        self.assertTrue(self.kube_controller_operator.upgrade_etcd('3.7.3'))
        self.assertEqual(2, mock_binary.call_count)
        mock_sm.assert_not_called()

    def test_upgrade_etcd_legacy_etcd_not_restarted_twice(self):
        # without a fixed member, each step already restarts 'etcd'
        floating = kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME
        mock_binary, mock_sm = self._mock_upgrade_etcd(
            False, {floating: True}, {floating: True})
        self.assertTrue(self.kube_controller_operator.upgrade_etcd('3.7.3'))
        self.assertEqual(2, mock_binary.call_count)
        mock_sm.assert_not_called()

    def test_upgrade_etcd_floating_not_active_stops(self):
        floating = kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME
        fixed = etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME
        mock_binary, mock_sm = self._mock_upgrade_etcd(
            True, {fixed: True, floating: True}, {fixed: True, floating: False})
        self.assertFalse(self.kube_controller_operator.upgrade_etcd('3.7.3'))
        mock_binary.assert_called_once_with('3.6.9')
        mock_sm.assert_called_once_with(floating)


class TestEtcdOperator(base.TestCase):
    """Tests for EtcdOperator with and without a fixed etcd member."""

    FIXED_CONFIG = {
        'ETCD_DATA_DIR': '/opt/etcd-fixed/db/fixed-0.etcd/',
        'ETCD_NAME': 'fixed-0',
        'ETCD_INITIAL_ADVERTISE_PEER_URLS': 'https://192.168.206.2:2380',
    }

    def _operator(self, fixed_config):
        # The operator reads the fixed member config on use, so the patch
        # stays active for the whole test.
        patcher = mock.patch('sysinv.common.etcd.get_fixed_member_config',
                             return_value=fixed_config)
        self.mock_get_fixed_member_config = patcher.start()
        self.addCleanup(patcher.stop)
        return kube_host.EtcdOperator()

    def test_init_with_fixed_member(self):
        operator = self._operator(self.FIXED_CONFIG)
        self.assertEqual(etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME,
                         operator.service_name)
        self.assertEqual('/opt/etcd-fixed/db/fixed-0.etcd',
                         operator._etcd_db_path)
        self.assertEqual('/opt/etcd-fixed/db/fixed-0.etcd.bck',
                         operator._etcd_bkp_path)

    def test_init_with_legacy_etcd(self):
        operator = self._operator(None)
        self.assertEqual(kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME,
                         operator.service_name)
        self.assertEqual(
            os.path.join(constants.ETCD_PATH, constants.ETCD_DIR_NAME,
                         etcd.ETCD_DB_FILE_NAME),
            operator._etcd_db_path)
        self.assertEqual(
            os.path.join(constants.ETCD_PATH, constants.ETCD_DIR_NAME,
                         etcd.ETCD_BACKUP_FILE_NAME),
            operator._etcd_bkp_path)

    def test_fixed_member_config_created_after_init(self):
        # Upgrade activate can create the env file while the agent runs
        operator = self._operator(None)
        self.assertEqual(kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME,
                         operator.service_name)
        self.mock_get_fixed_member_config.return_value = self.FIXED_CONFIG
        self.assertEqual(etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME,
                         operator.service_name)
        self.assertEqual('/opt/etcd-fixed/db/fixed-0.etcd',
                         operator._etcd_db_path)
        self.assertEqual('/opt/etcd-fixed/db/fixed-0.etcd.bck',
                         operator._etcd_bkp_path)

    @mock.patch('sysinv.common.utils.sm_restart_service')
    @mock.patch('sysinv.common.utils.systemctl_restart_service')
    def test_restart_etcd_fixed_member_uses_systemctl(self, mock_systemctl,
                                                      mock_sm):
        operator = self._operator(self.FIXED_CONFIG)
        operator.restart_etcd(force=True)
        mock_systemctl.assert_called_once_with(
            etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME)
        mock_sm.assert_not_called()

    @mock.patch('sysinv.common.utils.sm_restart_service')
    @mock.patch('sysinv.common.utils.systemctl_restart_service')
    def test_restart_etcd_legacy_uses_sm(self, mock_systemctl, mock_sm):
        operator = self._operator(None)
        operator.restart_etcd(force=True)
        mock_sm.assert_called_once_with(
            kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME)
        mock_systemctl.assert_not_called()

    @mock.patch('sysinv.common.utils.sm_restart_service')
    @mock.patch('sysinv.common.utils.systemctl_restart_service')
    @mock.patch('sysinv.common.utils.systemctl_is_active_service',
                return_value=False)
    def test_restart_etcd_skips_inactive_service_without_force(
            self, _active, mock_systemctl, mock_sm):
        operator = self._operator(self.FIXED_CONFIG)
        operator.restart_etcd()
        mock_systemctl.assert_not_called()
        mock_sm.assert_not_called()

    @mock.patch('sysinv.common.etcd.restore_etcd_snapshot')
    @mock.patch('os.path.exists', return_value=False)
    def test_restore_snapshot_keeps_fixed_member_identity(self, _exists,
                                                          mock_restore):
        operator = self._operator(self.FIXED_CONFIG)
        operator.restore_etcd_snapshot()
        mock_restore.assert_called_once_with(
            etcd.ETCD_SNAPSHOT_FULL_FILE_PATH,
            '/opt/etcd-fixed/db/fixed-0.etcd',
            member_name='fixed-0',
            peer_url='https://192.168.206.2:2380')

    @mock.patch('sysinv.common.etcd.restore_etcd_snapshot')
    @mock.patch('os.path.exists', return_value=False)
    def test_restore_snapshot_legacy_has_no_member(self, _exists,
                                                   mock_restore):
        operator = self._operator(None)
        operator.restore_etcd_snapshot()
        mock_restore.assert_called_once_with(
            etcd.ETCD_SNAPSHOT_FULL_FILE_PATH,
            operator._etcd_db_path,
            member_name=None, peer_url=None)


class TestRestoreKubeletConfig(base.TestCase):
    """Tests for KubeControllerOperator.restore_kubelet_config (abort)."""

    def setUp(self):
        super(TestRestoreKubeletConfig, self).setUp()
        self.context = context.get_admin_context()
        self.operator = kube_host.KubeControllerOperator(
            self.context, "FAKE_UUID", "FAKE_HOSTNAME")

    def test_restore_copies_backup_over_config(self):
        with mock.patch('os.path.exists', return_value=True), \
                mock.patch('shutil.copy2') as mock_copy:
            self.operator.restore_kubelet_config()
        mock_copy.assert_called_once_with(
            kubernetes.KUBELET_CONFIG_BACKUP_FILE, kubernetes.KUBELET_CONFIG_FILE)

    def test_restore_noop_when_backup_missing(self):
        # No backup present -> leave current config in place, do not raise.
        with mock.patch('os.path.exists', return_value=False), \
                mock.patch('shutil.copy2') as mock_copy:
            self.operator.restore_kubelet_config()
        mock_copy.assert_not_called()

    def test_restore_is_best_effort_on_error(self):
        # copy2 raising must not propagate (must not fail the abort).
        with mock.patch('os.path.exists', return_value=True), \
                mock.patch('shutil.copy2', side_effect=IOError("boom")):
            self.operator.restore_kubelet_config()
