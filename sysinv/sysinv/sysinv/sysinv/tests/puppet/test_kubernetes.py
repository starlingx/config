# Copyright (c) 2020-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import json
import mock
import re
import uuid
from subprocess import TimeoutExpired
import subprocess

from sysinv.common import utils
from sysinv.common import constants
from sysinv.common import device as dconstants
from sysinv.common import kubernetes
from sysinv.puppet import interface
from sysinv.puppet import puppet
from sysinv.puppet.kubernetes import KubernetesPuppet
from sysinv.tests.db import base as dbbase
from sysinv.tests.db import utils as dbutils
from sysinv.tests.puppet import base
from sysinv.tests.puppet import test_interface


class SriovdpTestCase(test_interface.InterfaceTestCaseMixin, dbbase.BaseHostTestCase):

    def setUp(self):
        super(SriovdpTestCase, self).setUp()
        self._setup_context()

    def _setup_configuration(self):
        # Create a host with the sriovdp=enabled label assigned
        self.host = self._create_test_host(constants.WORKER)
        sriovdp_key = constants.SRIOVDP_LABEL.split('=')[0]
        sriovdp_val = constants.SRIOVDP_LABEL.split('=')[1]
        dbutils.create_test_label(
                    host_id=self.host.id,
                    label_key=sriovdp_key,
                    label_value=sriovdp_val)
        self.port = None
        self.iface = None
        self.device = None

    def _setup_iface_configuration(self, is_pci_passthough=False):
        # Setup a single port/SR-IOV interface
        if is_pci_passthough:
            ifclass = constants.INTERFACE_CLASS_PCI_PASSTHROUGH
            numvfs = 0
        else:
            ifclass = constants.INTERFACE_CLASS_PCI_SRIOV
            numvfs = 2
        self.port, self.iface = self._create_ethernet_test(
            'sriov1', ifclass,
            constants.NETWORK_TYPE_PCI_SRIOV, sriov_numvfs=numvfs,
            sriov_vf_driver='ixgbevf',
            sriov_vfs_pci_address="0000:b1:02.0,0000:b1:02.1")

        # Create a datanetwork and assign the interface to it
        dn_values = {
            'name': 'group0-data0',
            'uuid': str(uuid.uuid4()),
            'network_type': constants.DATANETWORK_TYPE_VLAN,
            'mtu': 1500
        }
        self.datanetwork = dbutils.create_test_datanetwork(**dn_values)
        dbutils.create_test_interface_datanetwork(
            interface_id=self.iface.id, datanetwork_id=self.datanetwork.id)

    def _setup_fpga_configuration(self):
        # Setup a single FPGA FEC device
        self.device = dbutils.create_test_pci_device(
            host_id=self.host.id,
            pclass_id='030000',
            pvendor_id='80ee',
            pdevice_id='beef',
            sriov_totalvfs=64
        )

    def _update_context(self):
        # ensure DB entries are updated prior to updating the context which
        # will re-read the entries from the DB.
        if self.port:
            self.port.save(self.admin_context)
        if self.iface:
            self.iface.save(self.admin_context)
        if self.device:
            self.device.save(self.admin_context)
        super(SriovdpTestCase, self)._update_context()

    def _get_pcidp_vendor_id(self, port):
        vendor = None
        # The vendor id can be found by inspecting the '[xxxx]' at the
        # end of the port's pvendor field
        vendor = re.search(r'\[([0-9a-fA-F]{1,4})\]$', port['pvendor'])
        if vendor:
            vendor = vendor.group(1)
        return vendor

    def _update_sriov_port_config(self, config):
        # Update the SR-IOV port config with NIC specific information
        self.port['pvendor'] = config['pf_vendor']
        self.port['pdevice'] = config['pf_device']
        self.port['driver'] = config['pf_driver']
        self.port['sriov_vf_driver'] = config['vf_driver']
        self.port['sriov_vf_pdevice_id'] = config['vf_device']
        self._update_context()

    def _update_sriov_fpga_config(self, config):
        # Update the SR-IOV port config with NIC specific information
        self.device['pclass_id'] = config['pf_class_id']
        self.device['pvendor_id'] = config['pf_vendor_id']
        self.device['pdevice_id'] = config['pf_device_id']
        self.device['driver'] = config['pf_driver']
        self.device['sriov_vf_driver'] = config['vf_driver']
        self.device['sriov_vf_pdevice_id'] = config['vf_device_id']
        self.device['extra_info'] = config.get('extra_info', None)
        self._update_context()

    def _get_sriovdp_fpga_config(self, vf_vendor, vf_device,
                                 vf_driver):
        name = "intel_fpga_fec"
        config = [{
            "resourceName": name,
            "deviceType": "accelerator",
            "selectors": {
                "vendors": ["{}".format(vf_vendor)],
                "devices": ["{}".format(vf_device)],
                "drivers": ["{}".format(vf_driver)]
            }
        }]

        return config

    def _get_sriovdp_iface_config(self, vendor, device, driver, ifclass, pfName, pciAddress,
                                  datanetwork, vhostnet, isrdma):
        config = [{
            "resourceName": '{}_net_{}'.format(ifclass, datanetwork).replace("-", "_"),
            "selectors": {
                "vendors": ["{}".format(vendor)],
                "devices": ["{}".format(device)],
                "drivers": ["{}".format(driver)],
                "pfNames": [] if pfName is None else ["{}".format(pfName)],
                "pciAddresses": [] if pciAddress is None else ["{}".format(pciAddress)]
            }
        }]
        if isrdma and interface.is_a_mellanox_device(self.context, self.iface):
            config[0]['selectors']['isRdma'] = True
        if vhostnet:
            config[0]['selectors']['needVhostNet'] = True
        return config

    def _generate_sriovdp_config(self):
        return self.operator.kubernetes._get_host_pcidp_config(self.host)  # pylint: disable=no-member

    def _get_sriovdp_config(self, vendor, device,
                            driver, ifclass='pci-sriov', pfName=None, pciAddress=None,
                            datanetwork=None, vhostnet=False, isrdma=True):

        iface_config = []
        if datanetwork:
            iface_config = self._get_sriovdp_iface_config(
                vendor, device, driver, ifclass, pfName, pciAddress, datanetwork, vhostnet, isrdma)

        fpga_config = []
        if device == dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_VF:
            fpga_config = self._get_sriovdp_fpga_config(
                vendor, device, driver)

        config = {
            "platform::kubernetes::worker::pci::pcidp_resources":
                json.dumps({'resourceList': iface_config + fpga_config})
        }
        return config

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_8086_pci_sriov(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]
        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Intel Corporation [8086]',
            'pf_device': '10fd',
            'pf_driver': 'ixgbe',
            'vf_device': '10ed',
            'vf_driver': 'ixgbevf'
        }
        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name']
        )
        mock_get_sriov_vf_index.assert_called()
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_8086_pci_passthrough(self):
        self._setup_iface_configuration(is_pci_passthough=True)
        test_config = {
            'pf_vendor': 'Intel Corporation [8086]',
            'pf_device': 'Ethernet Controller X710 for 10GbE SFP+ [1572]',
            'pf_driver': 'ixgbe',
            'vf_device': '10ed',
            'vf_driver': 'ixgbevf'
        }
        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        pf_device = re.search(r'\[([0-9a-fA-F]{1,4})\]$', test_config['pf_device']).group(1)
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            pf_device,
            test_config['pf_driver'],
            ifclass='pci-passthrough',
            pciAddress="%s" % self.port['pciaddr'],
            datanetwork=self.datanetwork['name']
        )
        self.assertEqual(expected, actual)

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_mlx(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]
        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Mellanox Technologies [15b3]',
            'pf_device': '1015',
            'pf_driver': 'mlx5_core',
            'vf_device': '1016',
            'vf_driver': 'mlx5_core'
        }
        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name']
        )
        self.assertEqual(expected, actual)

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_mlx_with_isrdma_label_enabled(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]

        isrdma_key = constants.SRIOVDP_ISRDMA_DISABLED_LABEL.split('=')[0]
        isrdma_val = 'enabled'
        dbutils.create_test_label(
                    host_id=self.host.id,
                    label_key=isrdma_key,
                    label_value=isrdma_val)

        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Mellanox Technologies [15b3]',
            'pf_device': 'MT2892 Family [ConnectX-6 Dx] [101d]',
            'pf_driver': 'mlx5_core,mlx5_core.sf,mlx5_core.eth-rep,mlx5_core.eth',
            'vf_device': '101e',
            'vf_driver': 'mlx5_core'
        }

        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name'],
            vhostnet=False,
            isrdma=True
        )
        mock_get_sriov_vf_index.assert_called()
        self.assertEqual(expected, actual)

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_mlx_with_isrdma_label_disabled(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]

        isrdma_key = constants.SRIOVDP_ISRDMA_DISABLED_LABEL.split('=')[0]
        isrdma_val = constants.SRIOVDP_ISRDMA_DISABLED_LABEL.split('=')[1]
        dbutils.create_test_label(
                    host_id=self.host.id,
                    label_key=isrdma_key,
                    label_value=isrdma_val)

        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Mellanox Technologies [15b3]',
            'pf_device': 'MT2892 Family [ConnectX-6 Dx] [101d]',
            'pf_driver': 'mlx5_core,mlx5_core.sf,mlx5_core.eth-rep,mlx5_core.eth',
            'vf_device': '101e',
            'vf_driver': 'mlx5_core'
        }

        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name'],
            vhostnet=False,
            isrdma=False
        )
        mock_get_sriov_vf_index.assert_called()
        self.assertEqual(expected, actual)

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_with_isrdma_enabled(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]

        isrdma_key = constants.SRIOVDP_ISRDMA_DISABLED_LABEL.split('=')[0]
        isrdma_val = 'enabled'
        dbutils.create_test_label(
                    host_id=self.host.id,
                    label_key=isrdma_key,
                    label_value=isrdma_val)

        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Intel Corporation [8086]',
            'pf_device': '10fd',
            'pf_driver': 'ixgbe',
            'vf_device': '10ed',
            'vf_driver': 'ixgbevf'
        }

        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        # since the NIC is not Mellanox, the isRdma should be disabled
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name'],
            vhostnet=False,
            isrdma=False
        )
        mock_get_sriov_vf_index.assert_called()
        self.assertEqual(expected, actual)

    @mock.patch.object(utils, 'get_sriov_vf_index')
    def test_generate_sriovdp_config_vhostnet(self, mock_get_sriov_vf_index):
        mock_get_sriov_vf_index.side_effect = [1, 2]

        vhostnet_key = constants.SRIOVDP_VHOSTNET_LABEL.split('=')[0]
        vhostnet_val = constants.SRIOVDP_VHOSTNET_LABEL.split('=')[1]
        dbutils.create_test_label(
                    host_id=self.host.id,
                    label_key=vhostnet_key,
                    label_value=vhostnet_val)

        self._setup_iface_configuration()
        test_config = {
            'pf_vendor': 'Intel Corporation [8086]',
            'pf_device': '10fd',
            'pf_driver': 'ixgbe',
            'vf_device': '10ed',
            'vf_driver': 'ixgbevf'
        }
        self._update_sriov_port_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            self._get_pcidp_vendor_id(self.port),
            test_config['vf_device'],
            test_config['vf_driver'],
            pfName="%s#1,2" % self.port['name'],
            datanetwork=self.datanetwork['name'],
            vhostnet=True
        )
        mock_get_sriov_vf_index.assert_called()
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_invalid(self):

        self._setup_iface_configuration()
        self.iface['ifclass'] = constants.INTERFACE_CLASS_DATA
        self.iface['networktype'] = constants.NETWORK_TYPE_DATA
        self._update_context()

        actual = self._generate_sriovdp_config()
        expected = {
            "platform::kubernetes::worker::pci::pcidp_resources":
                json.dumps({"resourceList": []})
        }
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_fpga_fec(self):

        self._setup_fpga_configuration()
        test_config = {
            'pf_class_id': dconstants.PCI_DEVICE_CLASS_FPGA,
            'pf_vendor_id': dconstants.PCI_DEVICE_VENDOR_INTEL,
            'pf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_PF,
            'pf_driver': 'igb_uio',
            'vf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_VF,
            'vf_driver': 'igb_uio'
        }
        self._update_sriov_fpga_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            test_config['pf_vendor_id'],
            test_config['vf_device_id'],
            test_config['vf_driver']
        )
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_fpga_fec_expected_vf_driver(self):

        self._setup_fpga_configuration()
        test_config = {
            'pf_class_id': dconstants.PCI_DEVICE_CLASS_FPGA,
            'pf_vendor_id': dconstants.PCI_DEVICE_VENDOR_INTEL,
            'pf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_PF,
            'pf_driver': "igb_uio",
            'vf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_VF,
            'vf_driver': "igb_uio",
            'extra_info': "{'expected_driver': u'igb_uio', 'expected_vf_driver': u'igb_uio', 'expected_numvfs': 1}"
        }
        self._update_sriov_fpga_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            test_config['pf_vendor_id'],
            test_config['vf_device_id'],
            test_config['vf_driver']
        )
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_fpga_fec_no_expected_vf_driver(self):

        self._setup_fpga_configuration()
        test_config = {
            'pf_class_id': dconstants.PCI_DEVICE_CLASS_FPGA,
            'pf_vendor_id': dconstants.PCI_DEVICE_VENDOR_INTEL,
            'pf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_PF,
            'pf_driver': "igb_uio",
            'vf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_VF,
            'vf_driver': "igb_uio",
            'extra_info': "{'expected_driver': u'igb_uio', 'expected_numvfs': 1}"
        }
        self._update_sriov_fpga_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            test_config['pf_vendor_id'],
            test_config['vf_device_id'],
            test_config['vf_driver']
        )
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_fpga_fec_vf_driver_vfio(self):

        self._setup_fpga_configuration()
        test_config = {
            'pf_class_id': dconstants.PCI_DEVICE_CLASS_FPGA,
            'pf_vendor_id': dconstants.PCI_DEVICE_VENDOR_INTEL,
            'pf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_PF,
            'pf_driver': "igb_uio",
            'vf_device_id': dconstants.PCI_DEVICE_ID_FPGA_INTEL_5GNR_FEC_VF,
            'vf_driver': "vfio"
        }
        self._update_sriov_fpga_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = self._get_sriovdp_config(
            test_config['pf_vendor_id'],
            test_config['vf_device_id'],
            'vfio-pci'
        )
        self.assertEqual(expected, actual)

    def test_generate_sriovdp_config_fpga_unsupported(self):

        self._setup_fpga_configuration()
        test_config = {
            'pf_class_id': 'AAAA',
            'pf_vendor_id': 'BBBB',
            'pf_device_id': 'CCCC',
            'pf_driver': 'igb_uio',
            'vf_device_id': 'DDDD',
            'vf_driver': 'igb_uio'
        }
        self._update_sriov_fpga_config(test_config)

        actual = self._generate_sriovdp_config()
        expected = {
            "platform::kubernetes::worker::pci::pcidp_resources":
                json.dumps({'resourceList': []})
        }
        self.assertEqual(expected, actual)


class UploadCertsLocalEndpointTestCase(base.PuppetTestCaseMixin,
                                       dbbase.BaseHostTestCase):
    """Verify _get_kubernetes_join_cmd writes localAPIEndpoint in the
    InitConfiguration YAML so kubeadm uses the internal HAProxy path."""

    def setUp(self):
        super(UploadCertsLocalEndpointTestCase, self).setUp()
        self.host = self._create_test_host(constants.CONTROLLER)
        self._update_context()

    @puppet.puppet_context
    def _update_context(self):
        self.context = {}

    @mock.patch('sysinv.puppet.kubernetes.subprocess.run')
    @mock.patch('sysinv.puppet.kubernetes.subprocess.check_call')
    @mock.patch('sysinv.common.utils.is_initial_config_complete',
                return_value=True)
    def test_init_config_contains_local_api_endpoint(
            self, _mock_config_complete, mock_check_call, mock_run):
        """The InitConfiguration YAML must include localAPIEndpoint with
        the cluster-host floating IP and KUBE_APISERVER_INTERNAL_PORT."""

        # mock kubectl get configmap writing cluster config to file
        mock_check_call.return_value = 0

        # mock kubeadm upload-certs success
        mock_run.return_value = mock.Mock(
            stdout='', stderr='', returncode=0)

        # mock kubeadm token create --print-join-command
        mock_run.return_value.stdout = (
            'kubeadm join 192.168.206.2:16443 --token abc '
            '--discovery-token-ca-cert-hash sha256:xyz')

        # Capture what gets written to the temp config file
        written_content = []
        real_open = open

        def _capture_open(path, mode='r', *args, **kwargs):
            f = real_open(path, mode, *args, **kwargs)
            if mode == 'a' and path.endswith('.yaml'):
                original_write = f.write

                def _capturing_write(data):
                    written_content.append(data)
                    return original_write(data)
                f.write = _capturing_write
            return f

        with mock.patch('builtins.open', side_effect=_capture_open):
            join_cmd = self.operator.kubernetes._get_kubernetes_join_cmd(
                self.host)

        combined = ''.join(written_content)
        self.assertIn('localAPIEndpoint:', combined)

        expected_addr = self.operator.kubernetes._get_cluster_host_address()
        self.assertIn(
            f'advertiseAddress: "{expected_addr}"', combined)
        self.assertIn(
            f'bindPort: {constants.KUBE_APISERVER_INTERNAL_PORT}', combined)
        self.assertIn('kind: InitConfiguration', combined)
        self.assertIsNotNone(join_cmd)


class KubeVersionTestCase(base.PuppetTestCaseMixin, dbbase.BaseHostTestCase):

    def setUp(self):
        super(KubeVersionTestCase, self).setUp()

        # Create a host
        self.host = self._create_test_host(constants.WORKER)

        self._update_context()

    @puppet.puppet_context
    def _update_context(self):
        self.context = {}

    def test_kubernetes_versions_in_hieradata(self):
        config = self.operator.kubernetes._get_kubeadm_kubelet_version(self.host)

        kubeadm_version = config.get("platform::kubernetes::params::kubeadm_version")
        kubelet_version = config.get("platform::kubernetes::params::kubelet_version")

        self.assertEqual(kubeadm_version, kubernetes.K8S_INITIAL_CMD_VERSION)
        self.assertEqual(kubelet_version, kubernetes.K8S_INITIAL_CMD_VERSION)

    def test_kubernetes_versions_in_hieradata_upgrade_started(self):
        dbutils.create_test_kube_upgrade(
            from_version=kubernetes.K8S_INITIAL_CMD_VERSION,
            to_version='v1.19.13',
            state=kubernetes.KUBE_UPGRADING_FIRST_MASTER,
        )

        dbutils.update_kube_host_upgrade(
            target_version='v1.19.13',
            status=kubernetes.KUBE_HOST_UPGRADING_CONTROL_PLANE,
        )

        config = self.operator.kubernetes._get_kubeadm_kubelet_version(self.host)

        kubeadm_version = config.get("platform::kubernetes::params::kubeadm_version")
        kubelet_version = config.get("platform::kubernetes::params::kubelet_version")

        self.assertEqual(kubeadm_version, '1.19.13')
        self.assertEqual(kubelet_version, kubernetes.K8S_INITIAL_CMD_VERSION)

    def test_kubernetes_versions_in_hieradata_upgrade_kubelet(self):
        dbutils.create_test_kube_upgrade(
            from_version=kubernetes.K8S_INITIAL_CMD_VERSION,
            to_version='v1.19.13',
            state=kubernetes.KUBE_UPGRADING_KUBELETS,
        )

        dbutils.update_kube_host_upgrade(
            target_version='v1.19.13',
            status=kubernetes.KUBE_HOST_UPGRADING_KUBELET,
        )

        config = self.operator.kubernetes._get_kubeadm_kubelet_version(self.host)

        kubeadm_version = config.get("platform::kubernetes::params::kubeadm_version")
        kubelet_version = config.get("platform::kubernetes::params::kubelet_version")

        self.assertEqual(kubeadm_version, '1.19.13')
        self.assertEqual(kubelet_version, '1.19.13')


class RetryOnTokenTestCase(base.PuppetTestCaseMixin, dbbase.BaseHostTestCase):
    """Test _retry_on_token correctly identifies TimeoutExpired exceptions
    to trigger retry during kubernetes join command generation.
    """

    def setUp(self):
        super(RetryOnTokenTestCase, self).setUp()
        self.host = self._create_test_host(constants.CONTROLLER)
        self._update_context()

    @puppet.puppet_context
    def _update_context(self):
        self.context = {}

    def test_retry_on_token_returns_true_for_timeout_expired(self):
        """Test _retry_on_token returns True for TimeoutExpired."""
        ex = TimeoutExpired(cmd='kubeadm', timeout=30)
        result = KubernetesPuppet._retry_on_token(ex)
        self.assertTrue(result)

    def test_retry_on_token_returns_false_for_non_timeout_exceptions(self):
        """Test _retry_on_token returns False for non-timeout exceptions."""
        ex = Exception("Failed to generate bootstrap token")
        result = KubernetesPuppet._retry_on_token(ex)
        self.assertFalse(result)

    def test_retry_on_token_returns_false_for_called_process_error(self):
        """Test _retry_on_token returns False for CalledProcessError."""
        ex = subprocess.CalledProcessError(
            returncode=1, cmd='kubeadm token create')
        result = KubernetesPuppet._retry_on_token(ex)
        self.assertFalse(result)

    def test_timeout_expired_is_from_standard_library(self):
        """Test TimeoutExpired used is from standard library subprocess."""
        from sysinv.puppet.kubernetes import TimeoutExpired as KubeTimeoutExpired
        from subprocess import TimeoutExpired as StdTimeoutExpired
        self.assertIs(KubeTimeoutExpired, StdTimeoutExpired)


class EtcdEndpointsHieradataTestCase(base.PuppetTestCaseMixin,
                                     dbbase.BaseHostTestCase):
    """The kube-apiserver etcd servers written to hieradata.

    Covers:
      - a duplex system lists only the voting members
      - a simplex system keeps the endpoint from kubeadm-config
    """

    CLUSTER = {'caFile': 'ca', 'certFile': 'cert', 'keyFile': 'key',
               'endpoints': ['https://192.168.206.1:2379']}
    VOTERS = ['https://192.168.206.2:2379']

    def setUp(self):
        super(EtcdEndpointsHieradataTestCase, self).setUp()
        self.host = self._create_test_host(constants.CONTROLLER)
        self._update_context()

    @puppet.puppet_context
    def _update_context(self):
        self.context = {}

    def _endpoints(self):
        with mock.patch('sysinv.common.etcd.get_cluster_information',
                        return_value=dict(self.CLUSTER)), \
                mock.patch('sysinv.common.etcd.get_voting_endpoints_from_db',
                           return_value=self.VOTERS) as voting:
            config = self.operator.kubernetes._get_etcd_config(self.host)
        return config['platform::kubernetes::params::etcd_endpoints'], voting

    def test_duplex_lists_only_voting_members(self):
        endpoints, voting = self._endpoints()
        self.assertEqual('https://192.168.206.2:2379', endpoints)
        voting.assert_called_once()

    def test_simplex_keeps_the_kubeadm_config_endpoint(self):
        self._set_system_mode(constants.SYSTEM_MODE_SIMPLEX)
        self._update_context()
        endpoints, voting = self._endpoints()
        self.assertEqual('https://192.168.206.1:2379', endpoints)
        voting.assert_not_called()
