#
# Copyright (c) 2023-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the kubernetes utilities.
"""

from datetime import datetime
from datetime import timedelta
import kubernetes
import mock
import subprocess

from sysinv.common import kubernetes as kube

from sysinv.tests import base
from sysinv.common import constants
from sysinv.common import exception

import tsconfig.tsconfig as tsc

FAKE_KUBE_VERSIONS = [
    {'version': 'v1.41.3',
     'upgrade_from': [],
     'downgrade_to': [],
     'applied_patches': [],
     'available_patches': [],
     },
    {'version': 'v1.42.0',
     'upgrade_from': ['v1.41.3'],
     'downgrade_to': [],
     'applied_patches': [],
     'available_patches': [],
     },
    {'version': 'v1.42.1',
     'upgrade_from': ['v1.41.3', 'v1.42.0'],
     'downgrade_to': ['v1.42.0'],
     'applied_patches': [],
     'available_patches': [],
     },
    {'version': 'v1.42.3',
     'upgrade_from': ['v1.41.3', 'v1.42.0', 'v1.42.1'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.1', 'KUBE.2'],
     'available_patches': ['KUBE.3'],
     },
    {'version': 'v1.42.4',
     'upgrade_from': ['v1.41.3', 'v1.42.0', 'v1.42.1', 'v1.42.3'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.1', 'KUBE.2'],
     'available_patches': ['KUBE.3'],
     },
    {'version': 'v1.42.11',
     'upgrade_from': ['v1.41.3', 'v1.42.0', 'v1.42.1', 'v1.42.3', 'v1.42.4'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.1', 'KUBE.2'],
     'available_patches': ['KUBE.3'],
     },
    {'version': 'v1.43.1',
     'upgrade_from': ['v1.42.0', 'v1.42.1', 'v1.42.3', 'v1.42.4', 'v1.42.11'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.11', 'KUBE.12'],
     'available_patches': ['KUBE.13'],
     },
    {'version': 'v1.44.0',
     'upgrade_from': ['v1.43.1'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.11', 'KUBE.12'],
     'available_patches': ['KUBE.13'],
     },
    {'version': 'v1.45.1',
     'upgrade_from': ['v1.44.0'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.11', 'KUBE.12'],
     'available_patches': ['KUBE.13'],
     },
    {'version': 'v1.45.3',
     'upgrade_from': ['v1.44.0', 'v1.45.1'],
     'downgrade_to': [],
     'applied_patches': ['KUBE.11', 'KUBE.12'],
     'available_patches': ['KUBE.13'],
     }
]

FAKE_POD_STATUS = kubernetes.client.V1PodStatus(
    conditions=[
        kubernetes.client.V1PodCondition(
            status="True",
            type="Initialized"),
        kubernetes.client.V1PodCondition(
            status="True",
            type="Ready"),
        kubernetes.client.V1PodCondition(
            status="True",
            type="ContainersReady"),
        kubernetes.client.V1PodCondition(
            status="True",
            type="PodScheduled"),
    ],
)

FAKE_SERVICE_ACCOUNT_TOKEN = 'c3VwZXJzZWNyZXR0b2tlbgo='


def mock_get_kube_versions():
    return FAKE_KUBE_VERSIONS


def mock_load_kube_config(path):
    return


@mock.patch('kubernetes.config.load_kube_config', mock_load_kube_config)
class TestKubeOperator(base.TestCase):

    def setup_result(self):
        self.single_pod_result = {
            'test-pod-1': kubernetes.client.V1PodList(
                api_version="v1",
                items=[
                    kubernetes.client.V1Pod(
                        api_version="v1",
                        kind="Pod",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name="test-pod-1",
                            namespace="test-namespace-1"),
                        status=kubernetes.client.V1PodStatus(
                            conditions=[
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="Initialized"),
                                kubernetes.client.V1PodCondition(
                                    status="False",
                                    type="Ready"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="ContainersReady"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="PodScheduled"),
                            ],
                        ),
                        spec=kubernetes.client.V1PodSpec(
                            containers=[
                                kubernetes.client.V1Container(
                                    name="test-container-1",
                                    image="test-image-1:imageversion-1"),
                            ],
                        ),
                    ),
                ]
            ),
        }

        self.no_pod_result = {
            'test-pod-1': kubernetes.client.V1PodList(
                api_version="v1",
                items=[]
            )
        }

        self.multiple_pod_result = {
            'test-pod-1': kubernetes.client.V1PodList(
                api_version="v1",
                items=[
                    kubernetes.client.V1Pod(
                        api_version="v1",
                        kind="Pod",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name="test-pod-1",
                            namespace="test-namespace-1"),
                        status=kubernetes.client.V1PodStatus(
                            conditions=[
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="Initialized"),
                                kubernetes.client.V1PodCondition(
                                    status="False",
                                    type="Ready"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="ContainersReady"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="PodScheduled"),
                            ],
                        ),
                        spec=kubernetes.client.V1PodSpec(
                            containers=[
                                kubernetes.client.V1Container(
                                    name="test-container-1",
                                    image="test-image-1:imageversion-1"),
                            ],
                        ),
                    ),
                    kubernetes.client.V1Pod(
                        api_version="v1",
                        kind="Pod",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name="test-pod-1",
                            namespace="test-namespace-1"),
                        status=kubernetes.client.V1PodStatus(
                            conditions=[
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="Initialized"),
                                kubernetes.client.V1PodCondition(
                                    status="False",
                                    type="Ready"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="ContainersReady"),
                                kubernetes.client.V1PodCondition(
                                    status="True",
                                    type="PodScheduled"),
                            ],
                        ),
                        spec=kubernetes.client.V1PodSpec(
                            containers=[
                                kubernetes.client.V1Container(
                                    name="test-container-2",
                                    image="test-image-2:imageversion-2"),
                            ],
                        ),
                    ),
                ],
            ),
        }

        self.cp_pods_result = {
            'kube-apiserver-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-apiserver-test-node-1",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-apiserver",
                                        image="test-image-1:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-controller-manager-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-controller-manager-test-node-1",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-controller-manager",
                                        image="test-image-2:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-scheduler-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-scheduler-test-node-1",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-scheduler",
                                        image="test-image-3:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-apiserver-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-apiserver-test-node-2",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-apiserver",
                                        image="test-image-1:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-controller-manager-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-controller-manager-test-node-2",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-controller-manager",
                                        image="test-image-2:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-scheduler-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-scheduler-test-node-2",
                                namespace="kube-system"),
                            status=FAKE_POD_STATUS,
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-scheduler",
                                        image="test-image-3:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
        }

        self.cp_pods_missing_result = {
            'kube-apiserver-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-apiserver-test-node-1",
                                namespace="kube-system"),
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-apiserver",
                                        image="test-image-1:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-controller-manager-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[],
                ),
            'kube-scheduler-test-node-1':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-scheduler-test-node-1",
                                namespace="kube-system"),
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-scheduler",
                                        image="test-image-3:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-apiserver-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-apiserver-test-node-2",
                                namespace="kube-system"),
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-apiserver",
                                        image="test-image-1:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-controller-manager-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[
                        kubernetes.client.V1Pod(
                            api_version="v1",
                            kind="Pod",
                            metadata=kubernetes.client.V1ObjectMeta(
                                name="kube-controller-manager-test-node-2",
                                namespace="kube-system"),
                            spec=kubernetes.client.V1PodSpec(
                                containers=[
                                    kubernetes.client.V1Container(
                                        name="kube-controller-manager",
                                        image="test-image-2:v1.42.1"),
                                ],
                            ),
                        ),
                    ],
                ),
            'kube-scheduler-test-node-2':
                kubernetes.client.V1PodList(
                    api_version="v1",
                    items=[],
                ),
        }

        self.cp_pods_list_result = kubernetes.client.V1PodList(
            api_version="v1",
            items=[
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-apiserver-test-node-1",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-apiserver",
                                image="test-image-1:v1.42.1"),
                        ],
                    ),
                ),
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-controller-manager-test-node-1",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-controller-manager",
                                image="test-image-2:v1.42.1"),
                        ],
                    ),
                ),
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-scheduler-test-node-1",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-scheduler",
                                image="test-image-3:v1.42.1"),
                        ],
                    ),
                ),
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-apiserver-test-node-2",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-apiserver",
                                image="test-image-1:v1.42.1"),
                        ],
                    ),
                ),
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-controller-manager-test-node-2",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-controller-manager",
                                image="test-image-2:v1.42.1"),
                        ],
                    ),
                ),
                kubernetes.client.V1Pod(
                    api_version="v1",
                    kind="Pod",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="kube-scheduler-test-node-2",
                        namespace="kube-system"),
                    status=FAKE_POD_STATUS,
                    spec=kubernetes.client.V1PodSpec(
                        containers=[
                            kubernetes.client.V1Container(
                                name="kube-scheduler",
                                image="test-image-3:v1.42.1"),
                        ],
                    ),
                ),
            ],
        )

        self.single_node_result = kubernetes.client.V1NodeList(
            api_version="v1",
            items=[
                kubernetes.client.V1Node(
                    api_version="v1",
                    kind="Node",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="test-node-1",
                        namespace="test-namespace-1"),
                    status=kubernetes.client.V1NodeStatus(
                        node_info=kubernetes.client.V1NodeSystemInfo(
                            architecture="fake-architecture",
                            boot_id="fake-boot-id",
                            container_runtime_version="fake-cr-version",
                            kernel_version="fake-kernel-version",
                            kube_proxy_version="fake-proxy-version",
                            kubelet_version="v1.42.4",
                            machine_id="fake-machine-id",
                            operating_system="fake-os",
                            os_image="fake-os-image",
                            system_uuid="fake-system-uuid"))
                ),
            ]
        )

        self.multi_node_result = kubernetes.client.V1NodeList(
            api_version="v1",
            items=[
                kubernetes.client.V1Node(
                    api_version="v1",
                    kind="Node",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="test-node-1",
                        namespace="test-namespace-1"),
                    status=kubernetes.client.V1NodeStatus(
                        node_info=kubernetes.client.V1NodeSystemInfo(
                            architecture="fake-architecture",
                            boot_id="fake-boot-id",
                            container_runtime_version="fake-cr-version",
                            kernel_version="fake-kernel-version",
                            kube_proxy_version="fake-proxy-version",
                            kubelet_version="v1.42.4",
                            machine_id="fake-machine-id",
                            operating_system="fake-os",
                            os_image="fake-os-image",
                            system_uuid="fake-system-uuid"))
                ),
                kubernetes.client.V1Node(
                    api_version="v1",
                    kind="Node",
                    metadata=kubernetes.client.V1ObjectMeta(
                        name="test-node-2",
                        namespace="test-namespace-1"),
                    status=kubernetes.client.V1NodeStatus(
                        node_info=kubernetes.client.V1NodeSystemInfo(
                            architecture="fake-architecture",
                            boot_id="fake-boot-id",
                            container_runtime_version="fake-cr-version",
                            kernel_version="fake-kernel-version",
                            kube_proxy_version="fake-proxy-version",
                            kubelet_version="v1.42.3",
                            machine_id="fake-machine-id",
                            operating_system="fake-os",
                            os_image="fake-os-image",
                            system_uuid="fake-system-uuid"))
                ),
            ]
        )

        self.config_map_result = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs:\n"
                  "  - 127.0.0.1\n"
                  "  - 192.168.206.2\n"
                  "apiVersion: kubeadm.k8s.io/v1beta4\n"
                  "kubernetesVersion: v1.42.4\n"
                  "kind: ClusterStatus\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )

        self.config_map_result_no_version = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs:\n"
                  "  - 127.0.0.1\n"
                  "  - 192.168.206.2\n"
                  "apiVersion: kubeadm.k8s.io/v1beta4\n"
                  "kind: ClusterStatus\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )

        self.service_account_result = kubernetes.client.V1ServiceAccount(
            api_version="v1",
            kind="ServiceAccount",
            metadata=kubernetes.client.V1ObjectMeta(
                name="test-service-account-1",
                namespace="kube-system"),
            secrets=[kubernetes.client.V1ObjectReference(
                kind="Secret",
                namespace="kube-system",
                name="test-service-account-secret-1"
            )]
        )

        self.service_account_token_result = FAKE_SERVICE_ACCOUNT_TOKEN

        self.single_helmrepository_result = {
            'kind': 'HelmRepositoryList',
            'apiVersion': 'source.toolkit.fluxcd.io/v1',
            'items': [
                {

                    'apiVersion': 'source.toolkit.fluxcd.io/v1',
                    'kind': 'HelmRepository',
                    'spec': {
                        'url': 'http://192.168.206.1:8877/helm_charts/'
                               'stx-platform',
                        'interval': '1h0m0s',
                        'timeout': '1m0s',
                    },
                    'status': {},  # Lots of stuff, omitting
                    'metadata': {
                        'name': 'stx-platform',
                        'generation': 3,
                        'namespace': 'cert-manager',
                        'managedFields': [],  # Ommiting some stuff here too
                        'finalizers': [
                            'finalizers.fluxcd.io'
                        ],
                        'resourceVersion': '2176218',
                        'creationTimestamp': '2022-05-31T16:59:27Z',
                        'annotations': {},  # Ommiting some stuff here too
                        'selfLink': '/apis/source.toolkit.fluxcd.io/v1/'
                                    'namespaces/cert-manager/helmrepositories/'
                                    'stx-platform',
                        'uid': '95989df9-b7bd-413a-bd1b-5f746c54e7c6',
                    }
                },
            ]
        }

        self.multiple_helmrepository_result = {
            'kind': 'HelmRepositoryList',
            'apiVersion': 'source.toolkit.fluxcd.io/v1',
            'items': [
                {

                    'apiVersion': 'source.toolkit.fluxcd.io/v1',
                    'kind': 'HelmRepository',
                    'spec': {
                        'url': 'http://192.168.206.1:8877/helm_charts/'
                               'stx-platform',
                        'interval': '1h0m0s',
                        'timeout': '1m0s',
                    },
                    'status': {},  # Lots of stuff, omitting
                    'metadata': {
                        'name': 'stx-platform',
                        'generation': 3,
                        'namespace': 'cert-manager',
                        'managedFields': [],  # Ommiting some stuff here too
                        'finalizers': [
                            'finalizers.fluxcd.io'
                        ],
                        'resourceVersion': '2176218',
                        'creationTimestamp': '2022-05-31T16:59:27Z',
                        'annotations': {},  # Ommiting some stuff here too
                        'selfLink': '/apis/source.toolkit.fluxcd.io/v1/'
                                    'namespaces/cert-manager/helmrepositories/'
                                    'stx-platform',
                        'uid': '95989df9-b7bd-413a-bd1b-5f746c54e7c6',
                    }
                },
                {

                    'apiVersion': 'source.toolkit.fluxcd.io/v1',
                    'kind': 'HelmRepository',
                    'spec': {
                        'url': 'http://192.168.206.1:8877/helm_charts/'
                               'stx-platform',
                        'interval': '1h0m0s',
                        'timeout': '1m0s',
                    },
                    'status': {},  # Lots of stuff, omitting
                    'metadata': {
                        'name': 'stx-platform',
                        'generation': 1,
                        'namespace': 'kube-system',
                        'managedFields': [],  # Ommiting some stuff here too
                        'finalizers': [
                            'finalizers.fluxcd.io'
                        ],
                        'resourceVersion': '2176116',
                        'creationTimestamp': '2022-05-31T16:49:21Z',
                        'annotations': {},  # Ommiting some stuff here too
                        'selfLink': '/apis/source.toolkit.fluxcd.io/v1/'
                                    'namespaces/kube-system/helmrepositories/'
                                    'stx-platform',
                        'uid': '2d5a9df9-b7bd-413a-bd1b-5f746cab4f',
                    }
                },
            ]
        }

        self.no_helmrepository_result = {
            'kind': 'HelmRepositoryList',
            'apiVersion': 'source.toolkit.fluxcd.io/v1',
            'items': []
        }

        self.read_clusterrolebinding_result = kubernetes.client.V1ClusterRoleBinding(
            api_version="rbac.authorization.k8s.io/v1",
            kind="ClusterRoleBinding",
            metadata=kubernetes.client.V1ObjectMeta(
                name="test_system:test_node",
            ),
            role_ref=kubernetes.client.V1RoleRef(
                api_group='rbac.authorization.k8s.io',
                kind='ClusterRole',
                name='test_system:test_node'
            ),
            subjects=[kubernetes.client.RbacV1Subject(
                kind='User',
                name='test_system:test_node:test_hostname',
                api_group='rbac.authorization.k8s.io',
            )],
        )

    def setUp(self):
        super(TestKubeOperator, self).setUp()

        self.setup_result()

        self.list_namespaced_pod_result = None

        def mock_is_k8s_configured():
            return True
        self.mocked_is_k8s_configured = mock.patch(
            'sysinv.common.kubernetes.is_k8s_configured',
            mock_is_k8s_configured)
        self.mocked_is_k8s_configured.start()

        # KubeOperator._config_has_changed reads the admin.conf mtime and
        # raises KubeNotConfigured if it is missing. The test environment has
        # no /etc/kubernetes/admin.conf, so mock a stable mtime to represent a
        # configured, unchanged kubernetes for the API tests below.
        self.mocked_config_mtime = mock.patch(
            'os.path.getmtime', return_value=1.0)
        self.mocked_config_mtime.start()

        def mock_list_namespaced_pod(obj, namespace, field_selector=""):
            pod_name = field_selector.split('metadata.name=', 1)[1]
            return self.list_namespaced_pod_result[pod_name]
        self.mocked_list_namespaced_pod = mock.patch(
            'kubernetes.client.CoreV1Api.list_namespaced_pod',
            mock_list_namespaced_pod)
        self.mocked_list_namespaced_pod.start()

        self.list_pod_for_all_namespaces_result = None

        def mock_list_pod_for_all_namespaces(obj, label_selector=""):
            return self.list_pod_for_all_namespaces_result
        self.mocked_list_pod_for_all_namespaces = mock.patch(
            'kubernetes.client.CoreV1Api.list_pod_for_all_namespaces',
            mock_list_pod_for_all_namespaces)
        self.mocked_list_pod_for_all_namespaces.start()

        self.list_node_result = None

        def mock_list_node(obj, label_selector=""):
            return self.list_node_result
        self.mocked_list_node = mock.patch(
            'kubernetes.client.CoreV1Api.list_node',
            mock_list_node)
        self.mocked_list_node.start()

        self.list_custom_resource_helmrepository = None

        self.read_namespaced_config_map_result = None

        def mock_read_namespaced_config_map(obj, configmap, namespace):
            return self.read_namespaced_config_map_result
        self.mocked_read_namespaced_config_map = mock.patch(
            'kubernetes.client.CoreV1Api.read_namespaced_config_map',
            mock_read_namespaced_config_map)
        self.mocked_read_namespaced_config_map.start()

        def mock_read_namespaced_service_account(obj, name, namespace):
            return self.read_namespaced_service_account_result
        self.mocked_read_namespaced_service_account = mock.patch(
            'kubernetes.client.CoreV1Api.read_namespaced_service_account',
            mock_read_namespaced_service_account)
        self.mocked_read_namespaced_service_account.start()

        def mock_read_namespaced_secret(obj, name, namespace, _request_timeout=(30, 30)):
            return self.read_namespaced_secret_result
        self.mocked_read_namespaced_secret = mock.patch(
            'kubernetes.client.CoreV1Api.read_namespaced_secret',
            mock_read_namespaced_secret)
        self.mocked_read_namespaced_secret.start()

        def mock_read_clusterrolebinding(obj, name):
            return self.read_clusterrolebinding_result
        self.mocked_read_clusterrolebinding = mock.patch(
            'kubernetes.client.RbacAuthorizationV1Api.read_cluster_role_binding',
            mock_read_clusterrolebinding)
        self.mocked_read_clusterrolebinding.start()

        self.kube_operator = kube.KubeOperator()

    def tearDown(self):
        super(TestKubeOperator, self).tearDown()

        self.mocked_list_namespaced_pod.stop()
        self.mocked_list_pod_for_all_namespaces.stop()
        self.mocked_list_node.stop()
        self.mocked_read_namespaced_config_map.stop()
        self.mocked_read_namespaced_service_account.stop()
        self.mocked_read_namespaced_secret.stop()
        self.mocked_read_clusterrolebinding.stop()
        self.mocked_config_mtime.stop()

    def test_kube_get_image_by_pod_name(self):

        self.list_namespaced_pod_result = self.single_pod_result

        result = self.kube_operator.kube_get_image_by_pod_name(
            'test-pod-1', 'test-namespace-1', 'test-container-1')
        assert result == "test-image-1:imageversion-1"

    @mock.patch('os.path.getmtime')
    def test_config_has_changed_missing_config_raises(self, mock_getmtime):
        # When the kubernetes admin config file is absent (e.g. after a
        # bootstrap replay removes admin.conf), _config_has_changed must
        # raise KubeNotConfigured so cached clients are not used against a
        # kube-apiserver that is no longer configured.
        mock_getmtime.side_effect = FileNotFoundError()
        self.assertRaises(exception.KubeNotConfigured,
                          self.kube_operator._config_has_changed)

    @mock.patch('os.path.getmtime')
    def test_config_has_changed_unchanged_returns_false(self, mock_getmtime):
        # No change in mtime -> config has not changed.
        self.kube_operator._config_mtime = 1234.0
        mock_getmtime.return_value = 1234.0
        self.assertFalse(self.kube_operator._config_has_changed())

    @mock.patch('os.path.getmtime')
    def test_config_has_changed_changed_returns_true(self, mock_getmtime):
        # A different mtime (e.g. certificate renewal) -> config changed,
        # and the stored mtime is updated to the new value.
        self.kube_operator._config_mtime = 1234.0
        mock_getmtime.return_value = 5678.0
        self.assertTrue(self.kube_operator._config_has_changed())
        self.assertEqual(self.kube_operator._config_mtime, 5678.0)

    def test_kube_get_image_by_pod_name_no_pod(self):

        self.list_namespaced_pod_result = self.no_pod_result

        result = self.kube_operator.kube_get_image_by_pod_name(
            'test-pod-1', 'test-namespace-1', 'test-container-1')
        assert result is None

    def test_kube_get_image_by_pod_name_multiple_pods(self):

        self.list_namespaced_pod_result = self.multiple_pod_result

        result = self.kube_operator.kube_get_image_by_pod_name(
            'test-pod-1', 'test-namespace-1', 'test-container-1')
        assert result == "test-image-1:imageversion-1"

    def test_kube_get_control_plane_pod_ready_status(self):

        self.list_pod_for_all_namespaces_result = self.cp_pods_list_result
        self.list_node_result = self.multi_node_result

        result = self.kube_operator.kube_get_control_plane_pod_ready_status()
        assert result == {'kube-apiserver-test-node-1': 'True',
                          'kube-controller-manager-test-node-1': 'True',
                          'kube-scheduler-test-node-1': 'True',
                          'kube-apiserver-test-node-2': 'True',
                          'kube-controller-manager-test-node-2': 'True',
                          'kube-scheduler-test-node-2': 'True'}

    def test_kube_get_control_plane_pod_ready_status_single_node(self):

        self.list_pod_for_all_namespaces_result = self.cp_pods_list_result
        del self.cp_pods_list_result.items[5]
        del self.cp_pods_list_result.items[4]
        del self.cp_pods_list_result.items[3]
        self.list_node_result = self.single_node_result

        result = self.kube_operator.kube_get_control_plane_pod_ready_status()
        assert result == {'kube-apiserver-test-node-1': 'True',
                          'kube-controller-manager-test-node-1': 'True',
                          'kube-scheduler-test-node-1': 'True'}

    def test_kube_get_control_plane_pod_ready_status_missing_pods(self):

        self.list_pod_for_all_namespaces_result = self.cp_pods_list_result
        del self.cp_pods_list_result.items[5]
        del self.cp_pods_list_result.items[1]
        self.list_node_result = self.multi_node_result

        result = self.kube_operator.kube_get_control_plane_pod_ready_status()
        assert result == {'kube-apiserver-test-node-1': 'True',
                          'kube-controller-manager-test-node-1': None,
                          'kube-scheduler-test-node-1': 'True',
                          'kube-apiserver-test-node-2': 'True',
                          'kube-controller-manager-test-node-2': 'True',
                          'kube-scheduler-test-node-2': None}

    def test_kube_get_control_plane_versions(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.single_node_result

        result = self.kube_operator.kube_get_control_plane_versions()
        assert result == {'test-node-1': 'v1.42.1'}

    def test_kube_get_control_plane_versions_mixed_versions(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.single_node_result

        self.cp_pods_result['kube-controller-manager-test-node-1'].items[0].\
            spec.containers[0].image = "test-image-2:v1.42.0"

        result = self.kube_operator.kube_get_control_plane_versions()
        assert result == {'test-node-1': 'v1.42.0'}

    def test_kube_get_control_plane_versions_missing_component(self):

        self.list_namespaced_pod_result = self.cp_pods_missing_result
        self.list_node_result = self.multi_node_result

        self.cp_pods_missing_result['kube-apiserver-test-node-1'].\
            items[0].spec.containers[0].image = "test-image-1:v1.42.0"
        self.cp_pods_missing_result['kube-controller-manager-test-node-2'].\
            items[0].spec.containers[0].image = "test-image-3:v1.42.3"

        with mock.patch('retrying.time.sleep', return_value=None):
            self.assertRaises(ValueError,
                              self.kube_operator.kube_get_control_plane_versions)

    def test_kube_get_control_plane_versions_multi_node(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.multi_node_result

        result = self.kube_operator.kube_get_control_plane_versions()
        assert result == {'test-node-1': 'v1.42.1',
                          'test-node-2': 'v1.42.1'}

    def test_kube_get_control_plane_versions_multi_node_mixed_versions(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.multi_node_result

        self.cp_pods_result['kube-controller-manager-test-node-1'].items[0].\
            spec.containers[0].image = "test-image-2:v1.42.0"
        self.cp_pods_result['kube-scheduler-test-node-2'].items[0].\
            spec.containers[0].image = "test-image-3:v1.42.3"

        result = self.kube_operator.kube_get_control_plane_versions()
        assert result == {'test-node-1': 'v1.42.0',
                          'test-node-2': 'v1.42.1'}

    def test_kube_get_kubelet_versions(self):

        self.list_node_result = self.single_node_result

        result = self.kube_operator.kube_get_kubelet_versions()
        assert result == {'test-node-1': 'v1.42.4'}

    def test_kubelet_version_skew(self):

        self.list_node_result = self.single_node_result

        # same minor version
        result = self.kube_operator.kubelet_version_skew('v1.42.3', 'v1.42.0')
        assert result == 0

        # control plane newer than kubelet and skew 1, i.e., 43 - 42
        result = self.kube_operator.kubelet_version_skew('v1.43.1', 'v1.42.0')
        assert result == 1

        # kubelet newer than control plane by 1
        result = self.kube_operator.kubelet_version_skew('v1.41.1', 'v1.42.1')
        assert result == -1

        # kubelet much newer than control plane
        result = self.kube_operator.kubelet_version_skew('v1.0.0', 'v1.42.1')
        assert result == -42

        # no leading 'v' and skew 3, i.e., 44 - 41
        result = self.kube_operator.kubelet_version_skew('1.44.5', '1.41.1')
        assert result == 3

        # skew of 2, i.e., 45 - 43
        result = self.kube_operator.kubelet_version_skew('v1.45.1', 'v1.43.7')
        assert result == 2

        # major kubernetes version change
        result = self.kube_operator.kubelet_version_skew('v2.0.0', 'v1.42.1')
        assert result == 58

        # huge skew
        result = self.kube_operator.kubelet_version_skew('v1.42.1', 'v1.26.0')
        assert result == 16

    def test_control_plane_version_skew(self):

        # same minor version, patch differences are ignored
        result = self.kube_operator.control_plane_version_skew('v1.42.3',
                                                               'v1.42.0')
        assert result == 0

        # leader one minor ahead of the lagging control plane, i.e., 43 - 42
        result = self.kube_operator.control_plane_version_skew('v1.43.1',
                                                               'v1.42.0')
        assert result == 1

        # leader two minors ahead of the lagging control plane, i.e., 44 - 42
        result = self.kube_operator.control_plane_version_skew('v1.44.0',
                                                               'v1.42.7')
        assert result == 2

        # lagging control plane is the newer one
        result = self.kube_operator.control_plane_version_skew('v1.42.1',
                                                               'v1.43.1')
        assert result == -1

        # no leading 'v'
        result = self.kube_operator.control_plane_version_skew('1.43.2',
                                                               '1.42.1')
        assert result == 1

        # major version change always exceeds the minor tolerance
        result = self.kube_operator.control_plane_version_skew('v2.0.0',
                                                               'v1.42.1')
        assert result == 58

    def test_control_plane_version_skew_invalid(self):

        # missing newer_version
        self.assertRaisesRegex(ValueError,
                               "Invalid kubelet version skew input",
                               self.kube_operator.control_plane_version_skew,
                               None, 'v1.43.1')

        # invalid older_version
        self.assertRaisesRegex(ValueError,
                               "Invalid kubelet version skew input",
                               self.kube_operator.control_plane_version_skew,
                               'v1.43.1', 'v1')

    def test_kubelet_version_skew_invalid(self):

        self.list_node_result = self.single_node_result

        # missing kubeadm_version
        try:
            self.kube_operator.kubelet_version_skew(None, 'v1.43.1')
        except Exception as e:
            self.assertIn("Invalid kubelet version skew input", str(e))

        # missing kubelet_version
        try:
            self.kube_operator.kubelet_version_skew('v1.43.1', None)
        except Exception as e:
            self.assertIn("Invalid kubelet version skew input", str(e))

        # invalid kubeadm_version
        try:
            self.kube_operator.kubelet_version_skew('v1', 'v1.43.1')
        except Exception as e:
            self.assertIn("Invalid kubelet version skew input", str(e))

    def test_kube_get_higher_patch_version(self):

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.41.3', 'v1.43.1')
        assert result == ['v1.42.11', 'v1.43.1']

    def test_kube_get_higher_patch_version_increment_check(self):

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.41.3', 'v1.45.1')
        assert result == ['v1.42.11', 'v1.43.1', 'v1.44.0', 'v1.45.1']

    def test_kube_get_higher_patch_version_check_same_minor(self):

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.42.0', 'v1.42.3')
        assert result == ['v1.42.3']

    def test_kube_get_higher_patch_version_skip_same_minor_on_cross_minor(self):
        """Test that same-minor patches are skipped when upgrading across minors.
        """

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.42.1', 'v1.44.0')
        assert result == ['v1.43.1', 'v1.44.0']

    def test_kube_get_higher_patch_version_skip_intermediate_patches(self):
        """Test that only the highest patch version is returned for a
        same-minor upgrade with multiple patch versions available.
        """

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.42.1', 'v1.42.11')
        assert result == ['v1.42.11']

    def test_kube_get_higher_patch_version_multiple_target_minor_patches(self):
        """Test that only the highest patch of the target minor is returned
        when the target minor has multiple patch versions.
        """

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.43.1', 'v1.45.3')
        assert result == ['v1.44.0', 'v1.45.3']

    def test_kube_get_higher_patch_version_multiple_intermediate_minor_patches(self):
        """Test that only the highest patch of an intermediate minor is
        returned when it has multiple patch versions.
        """

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.41.3', 'v1.43.1')
        assert result == ['v1.42.11', 'v1.43.1']

    def test_kube_get_higher_patch_version_check_nohigher(self):

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_higher_patch_version('v1.43.1', 'v1.42.4')
        assert result == []

    def test_kube_get_higher_patch_version_multi_digit_patch(self):
        """Test that multi-digit patch versions (e.g. v1.42.11) are
        correctly compared as version string, not simple string."""

        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        # Check for version-sort: "v1.42.11" is lower than "v1.42.4"
        # if string sorted, but greater if version sorted.
        result = self.kube_operator.kube_get_higher_patch_version('v1.42.3', 'v1.42.11')
        assert result == ['v1.42.11']

    def test_kube_get_kubelet_versions_multi_node(self):

        self.list_node_result = self.multi_node_result

        result = self.kube_operator.kube_get_kubelet_versions()
        assert result == {'test-node-1': 'v1.42.4',
                          'test-node-2': 'v1.42.3'}

    def test_kube_get_version_states(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.single_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_version_states()

        assert result == {'v1.41.3': 'unavailable',
                          'v1.42.0': 'unavailable',
                          'v1.42.1': 'partial',
                          'v1.42.3': 'unavailable',
                          'v1.42.4': 'partial',
                          'v1.42.11': 'unavailable',
                          'v1.43.1': 'unavailable',
                          'v1.44.0': 'unavailable',
                          'v1.45.1': 'unavailable',
                          'v1.45.3': 'unavailable'}

    def active(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.single_node_result
        self.single_node_result.items[0].status.node_info.kubelet_version = \
            "v1.42.1"

        result = self.kube_operator.kube_get_version_states()
        assert result == {'v1.41.3': 'unavailable',
                          'v1.42.0': 'unavailable',
                          'v1.42.1': 'active',
                          'v1.42.3': 'available',
                          'v1.42.4': 'available',
                          'v1.42.11': 'available',
                          'v1.43.1': 'active',
                          'v1.44.0': 'active',
                          'v1.45.1': 'active',
                          'v1.45.3': 'active'}

    def test_kube_get_version_states_active_simplex(self):

        tsc.system_mode = constants.SYSTEM_MODE_SIMPLEX
        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.single_node_result
        self.single_node_result.items[0].status.node_info.kubelet_version = \
            "v1.42.1"

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_version_states()
        assert result == {'v1.41.3': 'unavailable',
                          'v1.42.0': 'unavailable',
                          'v1.42.1': 'active',
                          'v1.42.3': 'available',
                          'v1.42.4': 'available',
                          'v1.42.11': 'available',
                          'v1.43.1': 'available',
                          'v1.44.0': 'available',
                          'v1.45.1': 'available',
                          'v1.45.3': 'available'}

    def test_kube_get_version_states_multi_node(self):

        self.list_namespaced_pod_result = self.cp_pods_result
        self.list_node_result = self.multi_node_result

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_version_states()
        assert result == {'v1.41.3': 'unavailable',
                          'v1.42.0': 'unavailable',
                          'v1.42.1': 'partial',
                          'v1.42.3': 'partial',
                          'v1.42.4': 'partial',
                          'v1.42.11': 'unavailable',
                          'v1.43.1': 'unavailable',
                          'v1.44.0': 'unavailable',
                          'v1.45.1': 'unavailable',
                          'v1.45.3': 'unavailable'}

    def test_kube_get_version_states_ignore_unknown_version(self):
        tsc.system_mode = constants.SYSTEM_MODE_DUPLEX
        self.list_namespaced_pod_result = self.cp_pods_result
        self.cp_pods_result['kube-controller-manager-test-node-1'].items[0].\
            spec.containers[0].image = "test-image-2:v1.48.0"
        self.list_node_result = self.single_node_result
        self.single_node_result.items[0].status.node_info.kubelet_version = \
            "v1.49.1"

        p = mock.patch('sysinv.common.kubernetes.get_kube_versions',
                        mock_get_kube_versions)
        p.start()
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_version_states()
        assert result == {'v1.41.3': 'unavailable',
                          'v1.42.0': 'unavailable',
                          'v1.42.1': 'active',
                          'v1.42.3': 'available',
                          'v1.42.4': 'available',
                          'v1.42.11': 'available',
                          'v1.43.1': 'available',
                          'v1.44.0': 'available',
                          'v1.45.1': 'available',
                          'v1.45.3': 'available'}

    def test_kube_get_kubernetes_version(self):

        self.read_namespaced_config_map_result = self.config_map_result

        result = self.kube_operator.kube_get_kubernetes_version()
        assert result == 'v1.42.4'

    def test_kube_get_kubernetes_version_missing_version(self):

        self.read_namespaced_config_map_result = \
            self.config_map_result_no_version

        result = self.kube_operator.kube_get_kubernetes_version()
        assert result is None

    def test_kube_get_service_account_token_new(self):
        fakeTokenRequestStatus = kubernetes.client.V1TokenRequestStatus(
                                    expiration_timestamp=datetime.now(),
                                    token=FAKE_SERVICE_ACCOUNT_TOKEN,
                                 )
        self.read_namespaced_service_account_result = \
            self.service_account_result

        self.read_namespaced_secret_result = \
            self.service_account_token_result

        mock_kube_create_service_account_token = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_create_service_account_token',
                       mock_kube_create_service_account_token)
        p.start().return_value = fakeTokenRequestStatus
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_service_account_token(
            'test-service-account-1', kube.NAMESPACE_KUBE_SYSTEM)
        self.assertEqual(mock_kube_create_service_account_token.call_count, 2)
        self.assertEqual(result, FAKE_SERVICE_ACCOUNT_TOKEN)

    def test_kube_get_service_account_token_cached(self):
        fakeTokenRequestStatus = kubernetes.client.V1TokenRequestStatus(
                                    expiration_timestamp=datetime.now() + timedelta(days=1),
                                    token=FAKE_SERVICE_ACCOUNT_TOKEN,
                                 )
        self.read_namespaced_service_account_result = \
            self.service_account_result

        self.read_namespaced_secret_result = \
            self.service_account_token_result

        mock_kube_create_service_account_token = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.KubeOperator.kube_create_service_account_token',
                       mock_kube_create_service_account_token)
        p.start().return_value = fakeTokenRequestStatus
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_service_account_token(
            'test-service-account-1', kube.NAMESPACE_KUBE_SYSTEM)
        mock_kube_create_service_account_token.assert_called_once()
        self.assertEqual(result, FAKE_SERVICE_ACCOUNT_TOKEN)

    def test_kube_get_service_account_token_not_found(self):

        self.read_namespaced_service_account_result = None
        self.read_namespaced_secret_result = None

        result = self.kube_operator.kube_get_service_account_token(
            'test-service-account-1', kube.NAMESPACE_KUBE_SYSTEM)
        self.assertEqual(result, None)

    def mock_list_cluster_custom_resource(self, group, version, plural, pretty=False, label_selector="",
                                          resource_version="", watch=False):
        if plural.lower() in ("helmrepository", "helmrepositories"):
            return self.list_custom_resource_helmrepository

    @mock.patch('kubernetes.client.CustomObjectsApi.list_cluster_custom_object')
    def test_kube_list_custom_resource_single_helmrepository(self, mock_list_cluster_custom_object):
        mock_list_cluster_custom_object.side_effect = self.mock_list_cluster_custom_resource
        self.list_custom_resource_helmrepository = self.single_helmrepository_result

        result = self.kube_operator.list_custom_resources(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories'
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0],
            self.single_helmrepository_result.get("items")[0]
        )
        mock_list_cluster_custom_object.assert_called_once_with(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=False,
            label_selector="",
            resource_version="",
            watch=False
        )

    @mock.patch('kubernetes.client.CustomObjectsApi.list_cluster_custom_object')
    def test_kube_list_custom_resource_multiple_helmrepositores(self, mock_list_cluster_custom_object):
        mock_list_cluster_custom_object.side_effect = self.mock_list_cluster_custom_resource
        self.list_custom_resource_helmrepository = self.multiple_helmrepository_result

        result = self.kube_operator.list_custom_resources(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories'
        )
        self.assertEqual(len(result), 2)
        self.assertEqual(
            result[0],
            self.multiple_helmrepository_result.get("items")[0]
        )
        self.assertEqual(
            result[1],
            self.multiple_helmrepository_result.get("items")[1]
        )
        mock_list_cluster_custom_object.assert_called_once_with(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=False,
            label_selector="",
            resource_version="",
            watch=False
        )

    @mock.patch('kubernetes.client.CustomObjectsApi.list_cluster_custom_object')
    def test_kube_list_custom_resource_no_helmrepository(self, mock_list_cluster_custom_object):
        mock_list_cluster_custom_object.side_effect = self.mock_list_cluster_custom_resource
        self.list_custom_resource_helmrepository = self.no_helmrepository_result

        result = self.kube_operator.list_custom_resources(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories'
        )
        self.assertEqual(result, [])
        mock_list_cluster_custom_object.assert_called_once_with(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=False,
            label_selector="",
            resource_version="",
            watch=False
        )

    @mock.patch('kubernetes.client.CustomObjectsApi.list_cluster_custom_object')
    def test_kube_list_custom_resource_label_selector(self, mock_list_cluster_custom_object):
        mock_list_cluster_custom_object.side_effect = self.mock_list_cluster_custom_resource
        self.list_custom_resource_helmrepository = self.multiple_helmrepository_result

        self.kube_operator.list_custom_resources(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            label_selector=("app.kubernetes.io/name=test")
        )
        mock_list_cluster_custom_object.assert_called_once_with(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=False,
            label_selector=("app.kubernetes.io/name=test"),
            resource_version="",
            watch=False
        )

    @mock.patch('kubernetes.client.CustomObjectsApi.list_cluster_custom_object')
    def test_kube_list_custom_resource_pretty(self, mock_list_cluster_custom_object):
        mock_list_cluster_custom_object.side_effect = self.mock_list_cluster_custom_resource
        self.list_custom_resource_helmrepository = self.multiple_helmrepository_result

        self.kube_operator.list_custom_resources(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=True
        )
        mock_list_cluster_custom_object.assert_called_once_with(
            'source.toolkit.fluxcd.io',
            'v1beta1',
            'helmrepositories',
            pretty=True,
            label_selector="",
            resource_version="",
            watch=False
        )

    def test_kubeadm_configmap_reformat(self):
        mock_kube_patch_config_map = mock.MagicMock()
        p2 = mock.patch(
            'sysinv.common.kubernetes.KubeOperator.kube_patch_config_map',
            mock_kube_patch_config_map)
        p2.start().return_value = None
        self.addCleanup(p2.stop)

        # Test IPv4 only in block style
        self.read_namespaced_config_map_result = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs:\n"
                  "  - 127.0.0.1\n"
                  "  - 192.168.206.2\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )
        self.kube_operator.kubeadm_configmap_reformat('dummy')
        mock_kube_patch_config_map.assert_not_called()

        # Test IPv4 only in flow style
        self.read_namespaced_config_map_result = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs: [127.0.0.1, 192.168.206.2]\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )
        self.kube_operator.kubeadm_configmap_reformat('dummy')
        mock_kube_patch_config_map.assert_not_called()

        # Test IPv6 and IPv4 in block style
        self.read_namespaced_config_map_result = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs:\n"
                  "  - ::1\n"
                  "  - 192.168.206.2\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )
        self.kube_operator.kubeadm_configmap_reformat('dummy')
        mock_kube_patch_config_map.assert_not_called()

        # Test IPv6 and IPv4 in flow style
        self.read_namespaced_config_map_result = kubernetes.client.V1ConfigMap(
            api_version="v1",
            data={"ClusterConfiguration":
                  "apiServer:\n"
                  "  certSANs: [::1, 127.0.0.1]\n"
                  },
            metadata=kubernetes.client.V1ObjectMeta(
                name="kubeadm-config",
                namespace="kube-system"),
        )
        self.kube_operator.kubeadm_configmap_reformat('dummy')
        patch_config_map_arg = {
            'data': {
                'ClusterConfiguration':
                    'apiServer:\n  certSANs:\n  - ::1\n  - 127.0.0.1\n'}}
        mock_kube_patch_config_map.assert_called_with(
                'kubeadm-config', 'kube-system', patch_config_map_arg)

    def test_read_clusterrolebinding_success(self):
        mock_read_clusterrolebinding = mock.MagicMock()
        mocked_read_clusterrolebinding = mock.patch(
            'kubernetes.client.RbacAuthorizationV1Api.read_cluster_role_binding',
            mock_read_clusterrolebinding
        )
        mocked_read_clusterrolebinding.start().return_value = self.read_clusterrolebinding_result
        self.addCleanup(mocked_read_clusterrolebinding.stop)

        fake_clusterrole_binding_name = "test_system:test_node"
        result = self.kube_operator.kube_read_clusterrolebinding(fake_clusterrole_binding_name)
        mock_read_clusterrolebinding.assert_called_with(fake_clusterrole_binding_name)
        self.assertEqual(result, self.read_clusterrolebinding_result)

    def test_read_clusterrolebinding_exception(self):
        mock_read_clusterrolebinding = mock.MagicMock()
        mocked_read_clusterrolebinding = mock.patch(
            'kubernetes.client.RbacAuthorizationV1Api.read_cluster_role_binding',
            mock_read_clusterrolebinding
        )
        mocked_read_clusterrolebinding.start().side_effect = Exception("Fake Error")
        self.addCleanup(mocked_read_clusterrolebinding.stop)
        self.assertRaises(  # noqa: H202
            Exception,
            self.kube_operator.kube_read_clusterrolebinding,
        )

    def test_patch_clusterrolebinding_success(self):
        mock_patch_clusterrolebinding = mock.MagicMock()
        mocked_patch_clusterrolebinding = mock.patch(
            'kubernetes.client.RbacAuthorizationV1Api.patch_cluster_role_binding',
            mock_patch_clusterrolebinding
        )
        mocked_patch_clusterrolebinding.start().return_value = self.read_clusterrolebinding_result
        self.addCleanup(mocked_patch_clusterrolebinding.stop)
        fake_clusterrole_binding_name = "test_system:test_node"
        self.kube_operator.kube_patch_clusterrolebinding(fake_clusterrole_binding_name, {})
        mock_patch_clusterrolebinding.assert_called_with(fake_clusterrole_binding_name, {})

    def test_patch_clusterrolebinding_exception(self):
        mock_patch_clusterrolebinding = mock.MagicMock()
        mocked_patch_clusterrolebinding = mock.patch(
            'kubernetes.client.RbacAuthorizationV1Api.patch_cluster_role_binding',
            mock_patch_clusterrolebinding
        )
        mocked_patch_clusterrolebinding.start().side_effect = Exception("Fake Error")
        self.addCleanup(mocked_patch_clusterrolebinding.stop)
        self.assertRaises(     # noqa: H202
            Exception,
            self.kube_operator.kube_patch_clusterrolebinding,
        )

    def test_get_installed_kube_versions_success(self):
        """Test successful execution of method get_installed_kube_versions()
        """
        expected_versions = ['fake_version1', 'fake_version2']
        mock_os_listdir = mock.MagicMock()
        p = mock.patch('os.listdir', mock_os_listdir)
        p.start().return_value = expected_versions
        self.addCleanup(p.stop)

        mock_os_path_isdir = mock.MagicMock()
        p = mock.patch('os.path.isdir', mock_os_path_isdir)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start()
        self.addCleanup(p.stop)

        actual_versions = kube.get_installed_kube_versions()

        self.assertEqual(expected_versions, actual_versions)
        mock_os_listdir.assert_called()
        mock_os_path_isdir.assert_called()
        mock_os_path_join.assert_called()

    def test_get_installed_kube_versions_failure(self):
        """Test failure of method get_installed_kube_versions()
        """
        mock_os_listdir = mock.MagicMock()
        p = mock.patch('os.listdir', mock_os_listdir)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        mock_os_path_isdir = mock.MagicMock()
        p = mock.patch('os.path.isdir', mock_os_path_isdir)
        p.start().return_value = True
        self.addCleanup(p.stop)

        mock_os_path_join = mock.MagicMock()
        p = mock.patch('os.path.join', mock_os_path_join)
        p.start()
        self.addCleanup(p.stop)

        actual_versions = kube.get_installed_kube_versions()

        self.assertEqual([], actual_versions)
        mock_os_listdir.assert_called()
        mock_os_path_isdir.assert_called()
        mock_os_path_join.assert_not_called()

    def test_get_k8s_images_success(self):
        """Test successful execution of method get_k8s_images()
        """
        fake_output = 'fake_registry1/fake_image1:fake_tag1\nfake_registry2/fake_image2:fake_tag2\n'
        expected_result = {'fake_image1': 'fake_registry1/fake_image1:fake_tag1',
                           'fake_image2': 'fake_registry2/fake_image2:fake_tag2'}

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().return_value = (fake_output, None)
        self.addCleanup(p.stop)

        actual_result = kube.get_k8s_images('fake_version')

        self.assertEqual(expected_result, actual_result)
        mock_utils_execute.assert_called_once()

    def test_get_k8s_images_failure(self):
        """Test failure of method get_k8s_images()
        """
        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          kube.get_k8s_images,
                          'fake_version')
        mock_utils_execute.assert_called_once()

    def test_get_k8s_images_default_excludes_etcd(self):
        """Test that get_k8s_images() by default excludes etcd container images
        """
        fake_output = ('registry.k8s.io/kube-apiserver:v1.32.2\n'
                       'registry.k8s.io/etcd:3.5.16-0\n'
                       'registry.k8s.io/pause:3.10\n')
        expected_result = {
            'kube-apiserver': 'registry.k8s.io/kube-apiserver:v1.32.2',
            'pause': 'registry.k8s.io/pause:3.10'
        }

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().return_value = (fake_output, None)
        self.addCleanup(p.stop)

        actual_result = kube.get_k8s_images('fake_version')

        self.assertEqual(expected_result, actual_result)
        self.assertNotIn('etcd', actual_result)

    def test_get_k8s_images_include_all(self):
        """Test that get_k8s_images() includes all when include_all=True
        """
        fake_output = ('registry.k8s.io/kube-apiserver:v1.32.2\n'
                       'registry.k8s.io/etcd:3.5.16-0\n'
                       'registry.k8s.io/pause:3.10\n')
        expected_result = {
            'kube-apiserver': 'registry.k8s.io/kube-apiserver:v1.32.2',
            'etcd': 'registry.k8s.io/etcd:3.5.16-0',
            'pause': 'registry.k8s.io/pause:3.10'
        }

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().return_value = (fake_output, None)
        self.addCleanup(p.stop)

        actual_result = kube.get_k8s_images('fake_version', include_all=True)

        self.assertEqual(expected_result, actual_result)
        self.assertIn('etcd', actual_result)

    def test_get_k8s_images_for_all_versions(self):
        """Test successful execution of method get_k8s_images_for_all_versions()
        """
        fake_versions = ['fake_version1', 'fake_version2']
        fake_images = {'fake_image1': 'fake_registry1/fake_image1:fake_tag1',
                           'fake_image2': 'fake_registry2/fake_image2:fake_tag2'}
        expected_result = {
            'fake_version1': {'fake_image1': 'fake_registry1/fake_image1:fake_tag1',
                              'fake_image2': 'fake_registry2/fake_image2:fake_tag2'},
            'fake_version2': {'fake_image1': 'fake_registry1/fake_image1:fake_tag1',
                              'fake_image2': 'fake_registry2/fake_image2:fake_tag2'},
        }

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = fake_versions
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().return_value = fake_images
        self.addCleanup(p.stop)

        actual_result = kube.get_k8s_images_for_all_versions()

        self.assertEqual(expected_result, actual_result)
        mock_get_installed_kube_versions.assert_called_once()
        self.assertEqual(mock_get_k8s_images.call_count, 2)
        mock_get_k8s_images.assert_called()

    def test_get_k8s_images_for_all_versions_failure(self):
        """Test failure of method get_k8s_images_for_all_versions()
        """
        fake_versions = ['fake_version1', 'fake_version2']

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = fake_versions
        self.addCleanup(p.stop)

        mock_get_k8s_images = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_k8s_images', mock_get_k8s_images)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException, kube.get_k8s_images_for_all_versions)
        mock_get_installed_kube_versions.assert_called_once()
        mock_get_k8s_images.assert_called()

    def test_disable_kubelet_garbage_collection_success(self):
        """Test successful execution of method disable_kubelet_garbage_collection()
        """
        expected_config_update = \
                'KUBELET_KUBEADM_ARGS="--image-gc-high-threshold 100 --fake-flag=fake_value"\n'

        mock_file_open = mock.mock_open(read_data='KUBELET_KUBEADM_ARGS="--fake-flag=fake_value"\n')
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        kube.disable_kubelet_garbage_collection()

        mock_file_open.return_value.write.assert_called_with(expected_config_update)
        self.assertEqual(mock_file_open.call_count, 2)

    def test_disable_kubelet_garbage_collection_success_with_no_prior_config(self):
        """Test successful execution of method disable_kubelet_garbage_collection() with no prior
           config flags
        """
        expected_config_update = \
                'KUBELET_KUBEADM_ARGS="--image-gc-high-threshold 100 "\n'

        mock_file_open = mock.mock_open(read_data='KUBELET_KUBEADM_ARGS=""\n')
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        kube.disable_kubelet_garbage_collection()

        mock_file_open.return_value.write.assert_called_with(expected_config_update)
        self.assertEqual(mock_file_open.call_count, 2)

    def test_disable_kubelet_garbage_collection_failure(self):
        """Test failure of method disable_kubelet_garbage_collection()
        """
        mock_file_open = mock.mock_open()
        p = mock.patch('builtins.open', mock_file_open)
        p.start().return_value.read.side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException, kube.disable_kubelet_garbage_collection)
        mock_file_open.return_value.write.assert_not_called()

    def test_enable_kubelet_garbage_collection_success(self):
        """Test successful execution of method enable_kubelet_garbage_collection()
        """
        expected_config_update = \
                'KUBELET_KUBEADM_ARGS="--fake-flag=fake_value"\n'

        mock_file_open = mock.mock_open(
            read_data='KUBELET_KUBEADM_ARGS="--image-gc-high-threshold 100 --fake-flag=fake_value"\n')  # pylint: disable=line-too-long # noqa: E501
        p = mock.patch('builtins.open', mock_file_open)
        p.start()
        self.addCleanup(p.stop)

        kube.enable_kubelet_garbage_collection()

        mock_file_open.return_value.write.assert_called_with(expected_config_update)
        self.assertEqual(mock_file_open.call_count, 2)

    def test_enable_kubelet_garbage_collection_failure(self):
        """Test failure of method enable_kubelet_garbage_collection()
        """
        mock_file_open = mock.mock_open()
        p = mock.patch('builtins.open', mock_file_open)
        p.start().return_value.read.side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException, kube.enable_kubelet_garbage_collection)
        mock_file_open.return_value.write.assert_not_called()

    def test_kubectl_apply_success_integer_timeout(self):
        """Test kubectl apply successful execution: integer timeout
        """
        fake_manifest = "fake manifest"
        fake_timeout = 150
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, f"--request-timeout={fake_timeout}s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_apply(fake_manifest, fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_apply_success_float_timeout(self):
        """Test kubectl apply successful execution: float timeout
        """
        fake_manifest = "fake manifest"
        fake_timeout = 150.49345
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, f"--request-timeout={fake_timeout}s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_apply(fake_manifest, fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_apply_success_string_timeout(self):
        """Test kubectl apply successful execution: valid string input for timeout
        """
        fake_manifest = "fake manifest"
        fake_timeout = '80'
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, f"--request-timeout={fake_timeout}s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_apply(fake_manifest, fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_apply_success_bool_timeout(self):
        """Test kubectl apply successful execution: bool timeout (invalid input)
        """
        fake_manifest = "fake manifest"
        fake_timeout = True
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, "--request-timeout=60s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_apply(fake_manifest, fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_merge_patch_success(self):
        """Test kubectl merge patch successful execution
        """
        fake_resource = "installations.operator.tigera.io/default"
        fake_manifest = "fake manifest"
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "patch",
               fake_resource, "--type", "merge", "--patch-file", fake_manifest,
               "--request-timeout=60s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_merge_patch(fake_resource, fake_manifest)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_merge_patch_failure(self):
        """Test kubectl merge patch raises SysinvException on command failure
        """
        mock_utils_execute = mock.MagicMock(side_effect=Exception("fake error"))
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        ex = self.assertRaises(exception.SysinvException, kube.kubectl_merge_patch,
                               "installations.operator.tigera.io/default", "fake manifest")
        self.assertEqual(
            "Failed to merge patch kubernetes resource "
            "[installations.operator.tigera.io/default] with: [fake manifest] "
            "error: [fake error]", str(ex))

    def test_kubectl_apply_success_random_invalid_string(self):
        """Test kubectl apply successful execution: random string (invalid input)
        """
        fake_manifest = "fake manifest"
        fake_timeout = "fake invalid string"
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, "--request-timeout=60s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        kube.kubectl_apply(fake_manifest, fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_apply_failure(self):
        """Test kubectl apply failure
        """
        fake_manifest = "fake manifest"
        fake_timeout = 150
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, f"--request-timeout={fake_timeout}s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().side_effect = Exception("fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          kube.kubectl_apply,
                          fake_manifest,
                          fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kubectl_apply_failure_command_timeout(self):
        """Test kubectl apply failure
        """
        fake_manifest = "fake manifest"
        fake_timeout = 150
        cmd = ["kubectl", f"--kubeconfig={kube.KUBERNETES_ADMIN_CONF}", "apply",
               "-f", fake_manifest, f"--request-timeout={fake_timeout}s"]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().side_effect = subprocess.TimeoutExpired(cmd, fake_timeout)
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          kube.kubectl_apply,
                          fake_manifest,
                          fake_timeout)

        mock_utils_execute.assert_called_once_with(
            *cmd, attempts=5, delay_on_retry=True, check_exit_code=0)

    def test_kube_patch_service_account_success(self):
        """Test successful execution of kube_patch_service_account
        """
        mock_patch_namespaced_service_account = mock.MagicMock()
        p = mock.patch('kubernetes.client.CoreV1Api.patch_namespaced_service_account',
                        mock_patch_namespaced_service_account)
        p.start()
        self.addCleanup(p.stop)

        fake_service_account_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.kube_operator.kube_patch_service_account(fake_service_account_name,
                                                      fake_namespace_name,
                                                      fake_body)
        mock_patch_namespaced_service_account.assert_called_once_with(fake_service_account_name,
                                                                      fake_namespace_name,
                                                                      fake_body)

    def test_kube_patch_service_account_exception(self):
        """Test failed execution of kube_patch_service_account
        """
        mock_patch_namespaced_service_account = mock.MagicMock()
        p = mock.patch('kubernetes.client.CoreV1Api.patch_namespaced_service_account',
                        mock_patch_namespaced_service_account)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        fake_service_account_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.assertRaises(Exception,  # noqa: H202
                          self.kube_operator.kube_patch_service_account,
                          fake_service_account_name,
                          fake_namespace_name,
                          fake_body)
        mock_patch_namespaced_service_account.assert_called_once_with(fake_service_account_name,
                                                                      fake_namespace_name,
                                                                      fake_body)

    def test_kube_patch_deployment_success(self):
        """Test successful execution of kube_patch_deployment
        """
        mock_patch_namespaced_deployment = mock.MagicMock()
        p = mock.patch('kubernetes.client.AppsV1Api.patch_namespaced_deployment',
                        mock_patch_namespaced_deployment)
        p.start()
        self.addCleanup(p.stop)

        fake_deployment_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.kube_operator.kube_patch_deployment(fake_deployment_name,
                                                 fake_namespace_name,
                                                 fake_body)
        mock_patch_namespaced_deployment.assert_called_once_with(fake_deployment_name,
                                                                 fake_namespace_name,
                                                                 fake_body)

    def test_kube_patch_deployment_exception(self):
        """Test failed execution of kube_patch_service_account
        """
        mock_patch_namespaced_deployment = mock.MagicMock()
        p = mock.patch('kubernetes.client.AppsV1Api.patch_namespaced_deployment',
                        mock_patch_namespaced_deployment)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        fake_deployment_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.assertRaises(Exception,  # noqa: H202
                          self.kube_operator.kube_patch_deployment,
                          fake_deployment_name,
                          fake_namespace_name,
                          fake_body)
        mock_patch_namespaced_deployment.assert_called_once_with(fake_deployment_name,
                                                                      fake_namespace_name,
                                                                      fake_body)

    def test_kube_patch_daemonset_success(self):
        """Test successful execution of kube_patch_daemonset
        """
        mock_patch_namespaced_daemonset = mock.MagicMock()
        p = mock.patch('kubernetes.client.AppsV1Api.patch_namespaced_daemon_set',
                        mock_patch_namespaced_daemonset)
        p.start()
        self.addCleanup(p.stop)

        fake_deployment_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.kube_operator.kube_patch_daemonset(fake_deployment_name,
                                                fake_namespace_name,
                                                fake_body)
        mock_patch_namespaced_daemonset.assert_called_once_with(fake_deployment_name,
                                                                fake_namespace_name,
                                                                fake_body)

    def test_kube_patch_daemonset_exception(self):
        """Test failed execution of kube_patch_daemonset
        """
        mock_patch_namespaced_daemonset = mock.MagicMock()
        p = mock.patch('kubernetes.client.AppsV1Api.patch_namespaced_daemon_set',
                        mock_patch_namespaced_daemonset)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        fake_deployment_name = "fake_name"
        fake_namespace_name = "fake_namespace"
        fake_body = {"fake_key": "fake_value"}

        self.assertRaises(Exception,  # noqa: H202
                          self.kube_operator.kube_patch_daemonset,
                          fake_deployment_name,
                          fake_namespace_name,
                          fake_body)
        mock_patch_namespaced_daemonset.assert_called_once_with(fake_deployment_name,
                                                                fake_namespace_name,
                                                                fake_body)

    def test_kube_get_all_configmaps_success(self):
        """Test successful execution of kube_get_all_configmaps
        """
        configmap1 = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='fake_name',
                            namespace='fake_namespace',
                            resource_version='1614'
                        ),
                    )

        configmap2 = kubernetes.client.V1ConfigMap(
                        kind="ConfigMap",
                        metadata=kubernetes.client.V1ObjectMeta(
                            name='fake_name2',
                            namespace='fake_namespace',
                            resource_version='1614'
                        ),
                    )

        all_configmaps = kubernetes.client.V1ConfigMapList(kind='ConfigMapList',
                                                           api_version='v1',
                                                           metadata=kubernetes.client.V1ObjectMeta(
                                                                resource_version='1614'),
                                                           items=[configmap1, configmap2])

        mock_list_config_map_for_all_namespaces = mock.MagicMock()
        p = mock.patch('kubernetes.client.CoreV1Api.list_config_map_for_all_namespaces',
                        mock_list_config_map_for_all_namespaces)
        p.start().return_value = all_configmaps
        self.addCleanup(p.stop)

        result = self.kube_operator.kube_get_all_configmaps()
        self.assertEqual(all_configmaps.items, result)
        mock_list_config_map_for_all_namespaces.assert_called_once()

    def test_kube_get_all_configmaps_exception(self):
        """Test failed execution of kube_get_all_configmaps
        """
        mock_list_config_map_for_all_namespaces = mock.MagicMock()
        p = mock.patch('kubernetes.client.CoreV1Api.list_config_map_for_all_namespaces',
                        mock_list_config_map_for_all_namespaces)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(Exception, self.kube_operator.kube_get_all_configmaps)  # noqa: H202
        mock_list_config_map_for_all_namespaces.assert_called_once()

    def test_get_kube_version_from_symlink_success_stage1(self):
        """Test successful execution of test_get_kube_version_from_symlink
        """
        stage_number = 1
        link = "/usr/local/kubernetes/1.34.1/stage1"
        expected_output = "1.34.1"

        mock_os_readlink = mock.MagicMock()
        p = mock.patch('os.readlink', mock_os_readlink)
        p.start().return_value = link
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_version_from_symlink(stage_number)

        mock_os_readlink.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_kube_version_from_symlink_success_stage2(self):
        """Test successful execution of test_get_kube_version_from_symlink
        """
        stage_number = 2
        link = "/usr/local/kubernetes/1.34.1/stage2"
        expected_output = "1.34.1"

        mock_os_readlink = mock.MagicMock()
        p = mock.patch('os.readlink', mock_os_readlink)
        p.start().return_value = link
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_version_from_symlink(stage_number)

        mock_os_readlink.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_kube_version_from_symlink_failure_invalid_stage_input(self):
        """Test failed execution of test_get_kube_version_from_symlink
        """
        stage_number = 3

        mock_os_readlink = mock.MagicMock()
        p = mock.patch('os.readlink', mock_os_readlink)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          kube.get_kube_version_from_symlink,
                          stage_number)

        mock_os_readlink.assert_not_called()

    def test_get_kube_version_from_symlink_failure_read_linking(self):
        """Test failed execution of test_get_kube_version_from_symlink
        """
        stage_number = 3

        mock_os_readlink = mock.MagicMock()
        p = mock.patch('os.readlink', mock_os_readlink)
        p.start().side_effect = exception.SysinvException
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          kube.get_kube_version_from_symlink,
                          stage_number)

        mock_os_readlink.assert_not_called()

    def test_get_min_kube_version_success(self):
        """Test successful execution of test_get_min_kube_version
        """
        installed_versions = ['1.32.2', '1.33.0', '1.34.1']
        expected_output = '1.32.2'

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = installed_versions
        self.addCleanup(p.stop)

        actual_output = kube.get_min_kube_version()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_min_kube_version_failure(self):
        """Test failed execution of test_get_min_kube_version
        """
        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().side_effect = Exception("Fake Error")
        self.addCleanup(p.stop)

        actual_output = kube.get_min_kube_version()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(actual_output, None)

    def test_get_max_kube_version_success(self):
        """Test successful execution of test_get_max_kube_version
        """
        installed_versions = ['1.32.2', '1.33.0', '1.34.1']
        expected_output = '1.34.1'

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = installed_versions
        self.addCleanup(p.stop)

        actual_output = kube.get_max_kube_version()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_max_kube_version_failure(self):
        """Test failed execution of test_get_max_kube_version
        """
        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().side_effect = Exception("Fake Error")
        self.addCleanup(p.stop)

        actual_output = kube.get_max_kube_version()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(actual_output, None)

    def test_get_kube_versions_success(self):
        """Test successful execution of test_get_kube_versions
        """
        installed_versions = ['1.32.2', '1.33.0', '1.34.1']

        expected_output = [{
                    "version": "v1.32.2",
                    "upgrade_from": [],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }, {
                    "version": "v1.33.0",
                    "upgrade_from": ["v1.32.2"],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }, {
                    "version": "v1.34.1",
                    "upgrade_from": ["v1.33.0"],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }]

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = installed_versions
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_versions()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_kube_versions_single_version_success(self):
        """Test successful execution of test_get_kube_versions
        """
        installed_versions = ['1.32.2']

        expected_output = [{
                    "version": "v1.32.2",
                    "upgrade_from": [],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }]

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = installed_versions
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_versions()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_kube_versions_failure(self):
        """Test failed execution of test_get_kube_versions
        """
        expected_output = []

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_versions()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_get_kube_versions_multiple_patches_per_minor(self):
        """Test get_kube_versions with multiple patch versions per minor.
        Verifies upgrade_from includes all previous minor patches and
        all lower same-minor patches.
        """
        installed_versions = ['1.41.3', '1.42.0', '1.42.1', '1.43.1']

        expected_output = [{
                    "version": "v1.41.3",
                    "upgrade_from": [],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }, {
                    "version": "v1.42.0",
                    "upgrade_from": ["v1.41.3"],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }, {
                    "version": "v1.42.1",
                    "upgrade_from": ["v1.41.3", "v1.42.0"],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }, {
                    "version": "v1.43.1",
                    "upgrade_from": ["v1.42.0", "v1.42.1"],
                    "downgrade_to": [],
                    "applied_patches": [],
                    "available_patches": [],
        }]

        mock_get_installed_kube_versions = mock.MagicMock()
        p = mock.patch('sysinv.common.kubernetes.get_installed_kube_versions',
                       mock_get_installed_kube_versions)
        p.start().return_value = installed_versions
        self.addCleanup(p.stop)

        actual_output = kube.get_kube_versions()

        mock_get_installed_kube_versions.assert_called()
        self.assertEqual(expected_output, actual_output)

    def test_kube_create_secret_already_exists(self):
        """
        Test kube_create_secret when secret already exists
        """
        fake_namespace = "fake-namespace"
        fake_body = {'metadata': {'name': 'fake-secret'}, 'data': {'key': 'value'}}

        mock_create_namespaced_secret = mock.MagicMock()
        p = mock.patch(
            'kubernetes.client.CoreV1Api.create_namespaced_secret',
            mock_create_namespaced_secret
        )
        p.start().side_effect = kubernetes.client.rest.ApiException(status=409)
        self.addCleanup(p.stop)
        result = self.kube_operator.kube_create_secret(  # pylint: disable=assignment-from-none
            fake_namespace, fake_body
        )
        self.assertIsNone(result)
        mock_create_namespaced_secret.assert_called_once_with(fake_namespace, fake_body)

    def test_kube_create_secret_api_exception(self):
        """
        Test kube_create_secret raises ApiException for non-conflict errors
        """
        fake_namespace = "fake-namespace"
        fake_body = {'metadata': {'name': 'fake-secret'}, 'data': {'key': 'value'}}

        mock_create_namespaced_secret = mock.MagicMock()
        p = mock.patch(
            'kubernetes.client.CoreV1Api.create_namespaced_secret',
            mock_create_namespaced_secret
        )
        p.start().side_effect = kubernetes.client.rest.ApiException(status=500)
        self.addCleanup(p.stop)
        self.assertRaises(
            kubernetes.client.rest.ApiException,
            self.kube_operator.kube_create_secret,
            fake_namespace,
            fake_body
        )
        mock_create_namespaced_secret.assert_called_once_with(fake_namespace, fake_body)

    def test_kube_create_secret_general_exception(self):
        """
        Test kube_create_secret raises on general Exception
        """
        fake_namespace = "fake-namespace"
        fake_body = {'metadata': {'name': 'fake-secret'}, 'data': {'key': 'value'}}

        mock_create_namespaced_secret = mock.MagicMock()
        p = mock.patch(
            'kubernetes.client.CoreV1Api.create_namespaced_secret',
            mock_create_namespaced_secret
        )
        p.start().side_effect = Exception("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(  # noqa: H202
            Exception,
            self.kube_operator.kube_create_secret,
            fake_namespace,
            fake_body
        )
        mock_create_namespaced_secret.assert_called_once_with(fake_namespace, fake_body)


class TestKubernetesUtilities(base.TestCase):
    def test_is_kube_version_supported(self):
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', 'v1.42.1', 'v1.43.1'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', 'v1.42.3', 'v1.42.3'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', 'v1.42.1', None))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', None, 'v1.43.1'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', None, None))
        self.assertFalse(kube.is_kube_version_supported('v1.42.3', 'v1.42.1', 'v1.42.2'))
        self.assertFalse(kube.is_kube_version_supported('v1.42.3', 'v1.42.2', 'v1.42.2'))
        self.assertFalse(kube.is_kube_version_supported('v1.42.3', 'v1.43.1', None))
        self.assertFalse(kube.is_kube_version_supported('v1.42.3', None, 'v1.41.5'))

    def test_is_kube_version_supported_max_version_without_patch(self):
        """A maximum declared as major.minor covers the whole minor series

        See https://bugs.launchpad.net/starlingx/+bug/2165067
        """

        # every patch release of the maximum minor series is supported
        self.assertTrue(kube.is_kube_version_supported('v1.42.0', 'v1.41.1', 'v1.42'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', 'v1.41.1', 'v1.42'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.11', 'v1.41.1', 'v1.42'))
        self.assertTrue(kube.is_kube_version_supported('v1.42.3', None, 'v1.42'))
        self.assertTrue(kube.is_kube_version_supported('v1.42', None, 'v1.42'))

        # releases beyond the maximum minor series are still rejected
        self.assertFalse(kube.is_kube_version_supported('v1.43.0', 'v1.41.1', 'v1.42'))
        self.assertFalse(kube.is_kube_version_supported('v1.43.1', None, 'v1.42'))

        # a minimum declared as major.minor is still equivalent to major.minor.0
        self.assertTrue(kube.is_kube_version_supported('v1.42.0', 'v1.42', None))
        self.assertFalse(kube.is_kube_version_supported('v1.41.9', 'v1.42', None))

        # single digit minor releases are not mistaken for higher ones
        self.assertTrue(kube.is_kube_version_supported('v1.9.3', None, 'v1.42'))
        self.assertFalse(kube.is_kube_version_supported('v1.42.3', None, 'v1.9'))

    def test_exceeds_max_kube_version(self):
        # a bound declared as major.minor covers the whole minor series
        self.assertFalse(kube.exceeds_max_kube_version('v1.42.0', 'v1.42'))
        self.assertFalse(kube.exceeds_max_kube_version('v1.42.11', 'v1.42'))
        self.assertTrue(kube.exceeds_max_kube_version('v1.43.0', 'v1.42'))

        # a bound declaring a patch component is compared as is
        self.assertFalse(kube.exceeds_max_kube_version('v1.42.2', 'v1.42.2'))
        self.assertTrue(kube.exceeds_max_kube_version('v1.42.3', 'v1.42.2'))

        # patch numbers are compared numerically, not as strings
        self.assertFalse(kube.exceeds_max_kube_version('v1.42.9', 'v1.42.10'))


class TestFilterHighestPatchVersions(base.TestCase):
    def test_filter_highest_patch_versions(self):
        ver_list = ['v1.42.0', 'v1.42.1', 'v1.42.3', 'v1.42.4', 'v1.42.11', 'v1.43.1']
        self.assertEqual(
            kube.filter_highest_patch_versions(ver_list, 'v1.41.3', 'v1.43.1'),
            ['v1.42.11', 'v1.43.1'])
        self.assertEqual(
            kube.filter_highest_patch_versions(['v1.42.4'], 'v1.41.3', 'v1.42.4'),
            ['v1.42.4'])
        self.assertEqual(
            len(kube.filter_highest_patch_versions(
                ['1.42.3', '1.42.11'], '1.41.3', '1.42.11')),
            2)
        self.assertEqual(
            kube.filter_highest_patch_versions([], 'v1.41.3', 'v1.43.1'),
            [])

    def test_filter_highest_patch_versions_multiple_target_minor(self):
        """Test with multiple patch versions of the target minor.
        Should return only the highest patch of the target minor,
        skipping same-minor-as-current patches on cross-minor upgrade.
        """
        ver_list = ['v1.42.0', 'v1.42.1', 'v1.42.3', 'v1.43.1', 'v1.43.2']
        self.assertEqual(
            kube.filter_highest_patch_versions(ver_list, 'v1.42.1', 'v1.43.2'),
            ['v1.43.2'])

    def test_filter_highest_patch_versions_multiple_intermediate_minor(self):
        """Test with multiple patch versions of an intermediate minor.
        Should return only the highest patch of the intermediate minor,
        skipping same-minor-as-current patches on cross-minor upgrade.
        """
        ver_list = ['v1.42.0', 'v1.42.1', 'v1.42.3', 'v1.43.1', 'v1.43.2', 'v1.44.0']
        self.assertEqual(
            kube.filter_highest_patch_versions(ver_list, 'v1.42.1', 'v1.44.0'),
            ['v1.43.2', 'v1.44.0'])


class TestKubeletConfigBackup(base.TestCase):
    """Tests for backup_kubelet_config."""

    @staticmethod
    def _exists_side_effect(backup_exists, source_exists=True):
        """os.path.exists side_effect: backup checked first, then source."""
        def _se(path):
            if path == kube.KUBELET_CONFIG_BACKUP_FILE:
                return backup_exists
            if path == kube.KUBELET_CONFIG_FILE:
                return source_exists
            return False
        return _se

    def test_backup_copies_config_when_no_prior_backup(self):
        tmp_path = '/opt/backups/kubelet/.kubelet-config.abc123'
        with mock.patch('os.path.exists',
                        side_effect=self._exists_side_effect(False, True)), \
                mock.patch('os.makedirs') as mock_mkdir, \
                mock.patch('tempfile.mkstemp',
                           return_value=(99, tmp_path)) as mock_mkstemp, \
                mock.patch('os.close') as mock_close, \
                mock.patch('shutil.copy2') as mock_copy, \
                mock.patch('os.replace') as mock_replace:
            kube.backup_kubelet_config()
        mock_mkdir.assert_called_once()
        mock_mkstemp.assert_called_once_with(
            prefix='.kubelet-config.', dir=kube.KUBE_KUBELET_BACKUP_PATH)
        mock_close.assert_called_once_with(99)
        # Source is copied into the temp file, then atomically renamed
        # into the final backup path.
        mock_copy.assert_called_once_with(kube.KUBELET_CONFIG_FILE, tmp_path)
        mock_replace.assert_called_once_with(
            tmp_path, kube.KUBELET_CONFIG_BACKUP_FILE)

    def test_backup_is_idempotent_when_backup_exists(self):
        # Second/retry/multi-hop call must NOT overwrite the pre-upgrade backup.
        with mock.patch('os.path.exists',
                        side_effect=self._exists_side_effect(True, True)), \
                mock.patch('shutil.copy2') as mock_copy, \
                mock.patch('os.replace') as mock_replace, \
                mock.patch('tempfile.mkstemp') as mock_mkstemp, \
                mock.patch('os.makedirs') as mock_mkdir:
            kube.backup_kubelet_config()
        mock_copy.assert_not_called()
        mock_replace.assert_not_called()
        mock_mkstemp.assert_not_called()
        mock_mkdir.assert_not_called()

    def test_backup_raises_when_config_missing(self):
        with mock.patch('os.path.exists',
                        side_effect=self._exists_side_effect(False, False)):
            self.assertRaises(exception.SysinvException,
                              kube.backup_kubelet_config)

    def test_backup_unlinks_tmp_and_raises_when_copy_fails(self):
        # If shutil.copy2 fails mid-write, the temp file must be removed
        # so the final backup path never contains partial content and no
        # stale .kubelet-config.* files accumulate.
        tmp_path = '/opt/backups/kubelet/.kubelet-config.xyz'
        with mock.patch('os.path.exists',
                        side_effect=self._exists_side_effect(False, True)), \
                mock.patch('os.makedirs'), \
                mock.patch('tempfile.mkstemp',
                           return_value=(99, tmp_path)), \
                mock.patch('os.close'), \
                mock.patch('shutil.copy2',
                           side_effect=IOError("disk full")), \
                mock.patch('os.replace') as mock_replace, \
                mock.patch('os.unlink') as mock_unlink:
            self.assertRaises(exception.SysinvException,
                              kube.backup_kubelet_config)
        mock_replace.assert_not_called()
        mock_unlink.assert_called_once_with(tmp_path)
