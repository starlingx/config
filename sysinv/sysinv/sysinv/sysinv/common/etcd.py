#
# Copyright (c) 2025-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

# All Rights Reserved.
#

""" System Inventory Etcd Utilities and helper functions."""

import ipaddress
import json
import os
import re
import socket
import subprocess
import time

from distutils.version import LooseVersion
from oslo_log import log
from urllib.parse import urlparse

from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import kubernetes
from sysinv.common import utils
from sysinv.common.utils import get_debian_codename

LOG = log.getLogger(__name__)

codename = get_debian_codename()

# Import ruamel.yaml based on Debian version
if codename == constants.OS_DEBIAN_BULLSEYE:
    import ruamel.yaml as yaml
    from ruamel.yaml.compat import StringIO
else:
    from ruamel.yaml import YAML
    from io import StringIO

# Passed explicitly to the one command that sets it. etcdctl defaults to the
# v3 API from etcd 3.4 onward, so the remaining invocations do not need it.
ETCD_API_ENV_VAR = {"ETCDCTL_API": "3"}
ETCD_SNAPSHOT_FILE_NAME = "stx_etcd.snap"
ETCD_SNAPSHOT_FULL_FILE_PATH = os.path.join(
    kubernetes.KUBE_CONTROL_PLANE_ETCD_BACKUP_PATH, ETCD_SNAPSHOT_FILE_NAME)
ETCD_VERSION_FILE_NAME = "etcd_version"
ETCD_VERSION_FULL_FILE_PATH = os.path.join(
    kubernetes.KUBE_CONTROL_PLANE_ETCD_BACKUP_PATH, ETCD_VERSION_FILE_NAME)
ETCD_DB_FILE_NAME = 'controller.etcd'
ETCD_BACKUP_FILE_NAME = 'controller.etcd.bck'
ETCD_CONFIG_FILE_PATH = '/etc/default/etcd'
# Per-controller fixed etcd member. When this file names a data directory, the
# fixed member (etcd-fixed.service) is the local etcd, not the legacy 'etcd'
# service whose data lives in /opt/etcd/db/controller.etcd.
ETCD_FIXED_CONFIG_FILE_PATH = '/etc/default/etcd-fixed'
ETCD_FIXED_SYSTEMD_SERVICE_NAME = 'etcd-fixed'
ETCD_CONFIG_CA_FILE = 'caFile'
ETCD_CONFIG_CERT_FILE = 'certFile'
ETCD_CONFIG_KEY_FILE = 'keyFile'
ETCD_CONFIG_ENDPOINTS = 'endpoints'

# Default etcd client service port.
ETCD_SERVICE_PORT = '2379'

# etcd versioned directories and symlinks paths
ETCD_CA_FILE = '/etc/etcd/ca.crt'
ETCD_CLIENT_CERT = '/etc/etcd/etcd-client.crt'
ETCD_CLIENT_KEY = '/etc/etcd/etcd-client.key'

# Cluster-host names for every member. Present in /etc/hosts on all
# controllers, and correct in every system mode: on simplex both the floating
# and controller-0 names resolve to the same address.
ETCD_CLUSTER_HOST_NAMES = (
    'controller-cluster-host',
    'controller-0-cluster-host',
    'controller-1-cluster-host',
)

# etcdctl's own timeouts are used rather than only a wall-clock bound on the
# subprocess: --dial-timeout bounds reaching the endpoint and --command-timeout
# bounds the operation once connected. Values match those agreed for the
# external migration script so the two sources stay aligned.
#
# etcd is an HA-critical service. A member that has not answered a read within
# a couple of seconds is overloaded rather than slow, so the defaults are short
# and only the operations that genuinely take longer raise them.
ETCDCTL_COMMAND_TIMEOUT = '5s'
ETCDCTL_DIAL_TIMEOUT = '2s'

# Seconds to wait for a TCP connection before an etcd endpoint is taken as
# not answering.
ETCD_PROBE_TIMEOUT = 1

# Membership changes are committed through raft before the leader replies, and
# a snapshot save streams the whole keyspace.
ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT = '15s'
ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT = '30s'

# Restoring a snapshot is local and offline: there is no endpoint, so this
# bounds the process rather than an etcdctl command. It is larger than the
# save timeout because the whole keyspace is written to disk.
ETCD_SNAPSHOT_RESTORE_TIMEOUT = 60      # seconds

# Outer bound on the subprocess, so a client that ignores its own timeouts
# cannot hold the conductor greenthread: dial + command + a safety margin.
ETCD_SUBPROCESS_MARGIN = 1


def _seconds(value):
    """Seconds as an int from an etcdctl duration string such as '5s'."""
    return int(value.rstrip('s'))


def subprocess_timeout(command_timeout=ETCDCTL_COMMAND_TIMEOUT):
    """Outer subprocess bound for an etcdctl call."""
    return (_seconds(command_timeout) + _seconds(ETCDCTL_DIAL_TIMEOUT)
            + ETCD_SUBPROCESS_MARGIN)


def etcdctl_timeouts(command_timeout=None, dial_timeout=None):
    """Return timeout flags for etcdctl commands."""
    ct = command_timeout or ETCDCTL_COMMAND_TIMEOUT
    dt = dial_timeout or ETCDCTL_DIAL_TIMEOUT
    return ['--command-timeout', ct, '--dial-timeout', dt]


ETCD_VERSIONED_BINARIES_ROOT = '/usr/local/etcd/'
ETCD_SYMLINKS_ROOT = '/var/lib/etcd/'
ETCD_SYMLINKS_STAGE_0 = os.path.join(ETCD_SYMLINKS_ROOT, 'stage0')


def get_cluster_information():
    """Retrieve configured cluster endpoints and certs information
    from the kubeadm-configmap

    :returns: etcd_config: OrderedDict containing cluster information
    """
    etcd_config = {}
    try:
        if utils.is_debian_bullseye():
            newyaml = yaml.YAML()
        else:
            newyaml = YAML()
        kube_operator = kubernetes.KubeOperator()
        configmap_data = kube_operator.kube_read_config_map(
            'kubeadm-config', kubernetes.NAMESPACE_KUBE_SYSTEM)
        stream = StringIO(configmap_data.data['ClusterConfiguration'])
        config = newyaml.load(stream)
        etcd_config = config['etcd']['external']
    except Exception as e:
        LOG.warning('Error retrieving etcd cluster details from kubeadm-config configmap: %s' % e)

    if not etcd_config:
        try:
            env_config = utils.read_key_value_config(ETCD_CONFIG_FILE_PATH)
            if env_config:
                if 'ETCD_CERT_FILE' in env_config:
                    etcd_config.update({ETCD_CONFIG_CERT_FILE: env_config['ETCD_CERT_FILE']})
                if 'ETCD_KEY_FILE' in env_config:
                    etcd_config.update({ETCD_CONFIG_KEY_FILE: env_config['ETCD_KEY_FILE']})
                if 'ETCD_TRUSTED_CA_FILE' in env_config:
                    etcd_config.update({ETCD_CONFIG_CA_FILE: env_config['ETCD_TRUSTED_CA_FILE']})
                if 'ETCD_LISTEN_CLIENT_URLS' in env_config:
                    # Omit https://[127.0.0.1]:2379"
                    endpoint = [env_config['ETCD_LISTEN_CLIENT_URLS'].split(',')[0]]
                    etcd_config.update({ETCD_CONFIG_ENDPOINTS: endpoint})
            else:
                raise exception.SysinvException("Etcd certs and endpoint information not found "
                                                "in %s" % (ETCD_CONFIG_FILE_PATH))
        except Exception as ex:
            raise exception.SysinvException("Error retrieving etcd cluster details from the etcd "
                                            "config file: %s" % (ex))
    return etcd_config


def get_cluster_endpoints_from_db(dbapi, port=ETCD_SERVICE_PORT):
    """Return all etcd cluster endpoints on the cluster-host network.

    Returns the fixed-0, fixed-1 and floating endpoints for the 3-member
    etcd cluster. The fixed instances are addressed by their per-controller
    cluster-host unit IPs; the floating instance uses the floating IP.
    On multiplex there is one fixed endpoint per controller in the
    inventory and no floating endpoint.

    A fixed member's address that does not exist is left out: controller-1
    during an SX to DX conversion, or a deleted controller. A missing
    floating address raises AddressNotFoundByName.

    :param dbapi: the database api reference used to resolve addresses.
    :param port: etcd client service port.
    :returns: list of ``https://<addr>:<port>`` endpoint URLs, with IPv6
              addresses formatted per RFC 2732.
    """
    def _address(hostname):
        name = utils.format_address_name(
            hostname, constants.NETWORK_TYPE_CLUSTER_HOST)
        return utils.get_primary_address_by_name(
            dbapi, name, constants.NETWORK_TYPE_CLUSTER_HOST,
            raise_exc=True).address

    if utils.is_multiplex_system(dbapi):
        addresses = []
        # Multiplex has no floating member: each controller in the
        # inventory runs a fixed member at its own cluster-host address.
        for host in dbapi.ihost_get_by_personality(constants.CONTROLLER):
            try:
                addresses.append(_address(host.hostname))
            except exception.AddressNotFoundByName:
                LOG.debug("No cluster-host address for %s, leaving it out of "
                          "the etcd endpoint list", host.hostname)
        return [
            "https://%s:%s" % (utils.format_url_address(address), port)
            for address in addresses
        ]

    addresses = []
    for hostname in (constants.CONTROLLER_0_HOSTNAME,
                     constants.CONTROLLER_1_HOSTNAME):
        try:
            addresses.append(_address(hostname))
        except exception.AddressNotFoundByName:
            LOG.debug("No cluster-host address for %s, leaving it out of "
                      "the etcd endpoint list", hostname)
    addresses.append(_address(constants.CONTROLLER_HOSTNAME))

    return [
        "https://%s:%s" % (utils.format_url_address(address), port)
        for address in addresses
    ]


def _url_key(url):
    """Return (address, port) of a URL, with IPv6 in canonical form."""
    parsed = urlparse(url)
    host = parsed.hostname or ''
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass
    return host, parsed.port


def same_endpoints(first, second):
    """Return True when two endpoint URL lists name the same servers."""
    return set(map(_url_key, first)) == set(map(_url_key, second))


def get_voting_endpoints_from_db(dbapi, port=ETCD_SERVICE_PORT, members=None):
    """Return the endpoints of get_cluster_endpoints_from_db() that vote.

    A learner rejects client requests, so it is left out until it has
    been promoted. When membership cannot be read, or no endpoint is a
    voter, every endpoint is returned so the list is never empty.

    :param dbapi: the database api reference used to resolve addresses.
    :param port: etcd client service port.
    :param members: member list from get_members(), read from the endpoints
                    that answer when not given.
    :returns: list of ``https://<addr>:<port>`` endpoint URLs.
    """
    endpoints = get_cluster_endpoints_from_db(dbapi, port)
    if members is None:
        members = get_members_at(endpoints)
    voting = set(_url_key(url)
                 for member in members if is_voting_member(member)
                 for url in member.get('clientURLs', []))
    selected = [ep for ep in endpoints if _url_key(ep) in voting]
    if not selected:
        LOG.warning("No voting etcd member matches %s, using all of them",
                    endpoints)
        return endpoints
    return selected


def get_apiserver_endpoints(hostname):
    """Return the etcd servers a controller's kube-apiserver runs with.

    Read from the kube-apiserver mirror pod of that controller, which
    follows its static pod manifest. Each controller has its own manifest,
    so the shared kubeadm-config list does not show what a given
    controller runs.

    :param hostname: controller hostname.
    :returns: list of endpoint URLs, or None when the pod cannot be read.
    """
    try:
        pod = kubernetes.KubeOperator().kube_get_pod(
            'kube-apiserver-%s' % hostname, kubernetes.NAMESPACE_KUBE_SYSTEM)
        command = pod.spec.containers[0].command if pod else None
    except Exception as e:
        LOG.warning("Cannot read kube-apiserver pod of %s: %s", hostname, e)
        return None
    for arg in command or []:
        if arg.startswith('--etcd-servers='):
            return arg.split('=', 1)[1].split(',')
    return None


def get_etcd_version_from_symlink():
    """Retrieve current etcd version based on the stage symlink.

    Expecting the following symlink, e.g., for version 3.4.37
    /var/lib/etcd/stage0 -> /usr/local/etcd/3.4.37/stage0

    :returns: etcd_version string
    """
    # Read the etcd stage0 symlink
    try:
        target = os.readlink(ETCD_SYMLINKS_STAGE_0)
    except OSError as ex:
        raise exception.SysinvException(
                "Failed to read symlink %s. Error: %s"
                % (ETCD_SYMLINKS_STAGE_0, ex))

    # Parse the etcd_version from the symlink target
    pattern = r"/usr/local/etcd/(.*)/stage0"
    match = re.search(pattern, target)
    if match is None:
        LOG.error("Unable to find etcd version in symlink target %s" %
                  target)
        return None
    else:
        return match.group(1)


def get_min_etcd_version():
    """Retrieve minimum installed etcd version.

    Determine the minumum version of installed etcd packages under the
    directory: /usr/local/etcd/<version>

    :returns: etcd_version string
    """

    path = ETCD_VERSIONED_BINARIES_ROOT
    directories = []
    try:
        if os.path.isdir(path):
            for entry in os.listdir(path):
                full_path = os.path.join(path, entry)
                if os.path.isdir(full_path):
                    directories.append(entry)
    except Exception as e:
        LOG.error("Failed to get etcd version from: %s, %s." % (path, e))

    etcd_version = min(directories, key=LooseVersion, default=None)
    LOG.debug("Installed etcd version directories: %s, MIN etcd_version = %s"
              % (directories, etcd_version))
    return etcd_version


def get_max_etcd_version():
    """Retrieve maximum installed etcd version.

    Determine the maximum version of installed etcd packages under the
    directory: /usr/local/etcd/<version>

    :returns: etcd_version string
    """

    path = ETCD_VERSIONED_BINARIES_ROOT
    directories = []
    try:
        if os.path.isdir(path):
            for entry in os.listdir(path):
                full_path = os.path.join(path, entry)
                if os.path.isdir(full_path):
                    directories.append(entry)
    except Exception as e:
        LOG.error("Failed to get etcd version from: %s, %s." % (path, e))

    etcd_version = max(directories, key=LooseVersion, default=None)
    LOG.debug("Installed etcd version directories: %s, MAX etcd_version = %s"
              % (directories, etcd_version))
    return etcd_version


def get_supported_etcd_version(target_kube_version=None):
    """Retrieve the supported etcd version for a given kubernetes version.

    Determines the correct etcd version by querying the target kubernetes
    version (if provided) or the current kubernetes version, and its
    associated etcd image version, then selecting the highest installed
    etcd binary matching that major.minor.

    :param target_kube_version: target kubernetes version for upgrade
    (e.g. 'v1.33.1'). If None, uses current version from symlink.

    :returns: etcd_version string
    """
    try:
        if target_kube_version:
            kube_version = target_kube_version
        else:
            kube_version = kubernetes.get_kube_version_from_symlink()
        if kube_version:
            kube_ver = kube_version.lstrip('v')

            # Determine the supported etcd major.minor version based on
            # the Kubernetes version and the images configured via kubeadm.
            images = kubernetes.get_k8s_images(kube_ver, include_all=True)
            etcd_image = images.get('etcd', '')
            if etcd_image:
                # etcd image tag format: "registry.k8s.io/etcd:3.5.10-0"
                # Extract version, stripping the trailing build suffix
                tag = etcd_image.split(':')[-1]
                supported_ver = tag.split('-')[0]
                supported_major_minor = LooseVersion(
                    supported_ver).version[:2]

                # Pick the highest installed version whose major.minor
                # does not exceed the kubernetes-expected major.minor
                installed = get_installed_etcd_versions()
                etcd_version = None
                for v in sorted(installed, key=LooseVersion):
                    if LooseVersion(v).version[:2] <= supported_major_minor:
                        etcd_version = v
                if etcd_version:
                    LOG.info("Supported etcd version %s "
                             "(major.minor %s from k8s %s)"
                             % (etcd_version,
                                '.'.join(str(x) for x in supported_major_minor),
                                kube_ver))
                    return etcd_version
    except Exception as e:
        LOG.warning("Unable to determine supported etcd version from "
                    "kubernetes: %s. Falling back to max." % e)

    return get_max_etcd_version()


def get_installed_etcd_versions():
    """Retrieve list of installed etcd versions.

    Determines the list of installed etcd package versions under the
    directory: /usr/local/etcd/<version>

    :returns: etcd_versions list of string
    """

    path = ETCD_VERSIONED_BINARIES_ROOT
    directories = []
    try:
        if os.path.isdir(path):
            for entry in os.listdir(path):
                full_path = os.path.join(path, entry)
                if os.path.isdir(full_path):
                    directories.append(entry)
    except Exception as e:
        LOG.error("Failed to get etcd version from: %s, %s." % (path, e))

    etcd_versions = sorted(directories, key=LooseVersion)
    LOG.debug("Installed etcd version directories (sorted): %s"
              % (etcd_versions))
    return etcd_versions


def snapshot_etcd(snapshot_file):
    """"Snapshot etcd to a file

    :param snapshot_file: Full path of the snapshot file
    """
    try:
        etcd_config = get_cluster_information()

        ca_cert = etcd_config[ETCD_CONFIG_CA_FILE]
        cert_file = etcd_config[ETCD_CONFIG_CERT_FILE]
        key_file = etcd_config[ETCD_CONFIG_KEY_FILE]
        endpoints = etcd_config[ETCD_CONFIG_ENDPOINTS]
        if len(endpoints) < 1:
            raise exception.SysinvException("Endpoints not found in the etcd cluster details: %s"
                                            % (etcd_config))
        endpoint = endpoints[0]

        snapshot_path = os.path.dirname(snapshot_file)
        if not os.path.exists(snapshot_path):
            os.makedirs(snapshot_path)

        command = (["etcdctl", "--cert", cert_file, "--key", key_file,
                    "--cacert", ca_cert, "--endpoints", endpoint]
                   + etcdctl_timeouts(ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT)
                   + ["snapshot", "save", snapshot_file])
        proc = subprocess.Popen(command, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=ETCD_API_ENV_VAR)
        try:
            stdout, stderr = proc.communicate(
                timeout=subprocess_timeout(ETCDCTL_SNAPSHOT_COMMAND_TIMEOUT))
        except subprocess.TimeoutExpired:
            proc.kill()
            LOG.error("Command %s: timed out." % command)
            raise
    except Exception as e:
        LOG.error("Failed to snapshot etcd: %s" % e)
        raise
    if 'Snapshot saved at' in str(stdout):
        LOG.info("Etcd backup successful at %s" % snapshot_file)
    else:
        LOG.error("Failed to save etcd backup with error %s" % stderr)
        raise exception.EtcdOperationFailure(operation=command, error=str(stderr))


def store_etcd_version():
    """"Store current etcd binary version to a backup state file
    """
    try:
        etcd_version = get_etcd_version_from_symlink()

        version_path = os.path.dirname(ETCD_VERSION_FULL_FILE_PATH)
        if not os.path.exists(version_path):
            os.makedirs(version_path)

        # Write the current etcd binary version to backup file
        with open(ETCD_VERSION_FULL_FILE_PATH, "w") as file:
            file.write(etcd_version)
        LOG.info("Write etcd_version %s to %s"
                 % (etcd_version, ETCD_VERSION_FULL_FILE_PATH))
    except Exception as ex:
        raise exception.SysinvException(
            "Failed to store etcd binary version: [%s]" % (ex))


def retrieve_etcd_version():
    """Retrieve etcd binary version stored in version state file

    :returns: string: etcd binary version associated with etcd snapshot
    """
    try:
        with open(ETCD_VERSION_FULL_FILE_PATH, "r") as file:
            etcd_version = file.read()
        LOG.info("Read etcd_version %s from %s"
                 % (etcd_version, ETCD_VERSION_FULL_FILE_PATH))
    except Exception as ex:
        raise exception.SysinvException(
            "Failed to read etcd version. Error: [%s]" % (ex))
    return etcd_version


def _use_etcdutl_for_restore():
    """Determine whether to use etcdutl for snapshot restore.

    Starting from etcd 3.6, 'etcdctl snapshot restore' has been removed.
    The offline tool 'etcdutl snapshot restore' must be used instead.

    :returns: True if etcdutl should be used, False for etcdctl
    """
    etcd_version = get_etcd_version_from_symlink()
    if etcd_version and LooseVersion(etcd_version) >= LooseVersion("3.6.0"):
        return True
    return False


def get_fixed_member_config():
    """Read the environment file of the local fixed etcd member

    :returns: dict of the ETCD_* settings, or None when this host does not run
              a fixed etcd member
    """
    try:
        config = utils.read_key_value_config(ETCD_FIXED_CONFIG_FILE_PATH)
    except (IOError, OSError):
        return None
    if not config.get('ETCD_DATA_DIR'):
        return None
    return config


def restore_etcd_snapshot(snapshot_file, restore_to_file, member_name=None, peer_url=None):
    """"Restore an etcd snapshot

    :param snapshot_file: Full path of the snapshot file
    :param restore_to_file: Full path of the restore to file
    :param member_name: Name of the member to restore as. When given with
                        peer_url, the restored single-member cluster keeps
                        the identity of that member instead of etcd's
                        'default' member on http://localhost:2380.
    :param peer_url: Peer URL advertised by that member
    """
    command = None
    member_args = []
    if member_name and peer_url:
        member_args = ["--name", member_name,
                       "--initial-cluster", "%s=%s" % (member_name, peer_url),
                       "--initial-advertise-peer-urls", peer_url]
    try:
        restore_path = os.path.dirname(restore_to_file)
        if not os.path.exists(restore_path):
            os.makedirs(restore_path)

        if _use_etcdutl_for_restore():
            # etcd 3.6+: use etcdutl (offline utility, no TLS/endpoint flags)
            command = ["etcdutl", "snapshot", "restore", snapshot_file,
                       "--data-dir", restore_to_file] + member_args
        else:
            # etcd 3.5 and earlier: use etcdctl with cluster credentials
            etcd_config = get_cluster_information()

            ca_cert = etcd_config[ETCD_CONFIG_CA_FILE]
            cert_file = etcd_config[ETCD_CONFIG_CERT_FILE]
            key_file = etcd_config[ETCD_CONFIG_KEY_FILE]
            endpoints = etcd_config[ETCD_CONFIG_ENDPOINTS]
            if len(endpoints) < 1:
                raise exception.SysinvException(
                    "Endpoints not found in the etcd cluster details: %s"
                    % (etcd_config))
            endpoint = endpoints[0]

            command = ["etcdctl", "--cert", cert_file, "--key", key_file,
                       "--cacert", ca_cert, "--endpoints", endpoint,
                       "snapshot", "restore", snapshot_file,
                       "--data-dir", restore_to_file] + member_args
        utils.execute(*command, check_exit_code=0,
                      timeout=ETCD_SNAPSHOT_RESTORE_TIMEOUT)
    except FileExistsError as ex:
        # Restore file already exists
        raise exception.SysinvException(ex)
    except FileNotFoundError as ex:
        # Snapshot file not found
        raise exception.SysinvException(ex)
    except exception.SysinvException as ex:
        raise ex
    except exception.ProcessExecutionError as ex:
        raise exception.EtcdOperationFailure(operation=command, error=ex)
    except Exception as ex:
        raise exception.SysinvException("Error restoring etcd snapshot: [%s]" % (ex))


# ============================================================================
# etcd cluster membership management
#
# Architecture (founder-first):
#   The fixed etcd instance on controller-0 (fixed-0) founds the cluster as a
#   single-node seed at bootstrap. Additional members join the running cluster
#   through 'etcdctl member add':
#     - duplex/standard: the DRBD-backed floating instance ('controller')
#     - duplex/standard: the fixed instance on controller-1 (fixed-1)
#   Members are added with --initial-cluster-state=existing.
# ============================================================================

# Loopback is served by the FIXED instance, which lists
# https://127.0.0.1:2379 in its ETCD_LISTEN_CLIENT_URLS. The floating
# instance listens only on the cluster-host floating address, so loopback is
# not a general way to reach the cluster: during an upgrade activate the fixed
# instances are deliberately not started yet and nothing answers on it. Kept
# as the last-resort fallback for when no cluster-host name resolves.
ETCD_LOCAL_ENDPOINT = 'https://127.0.0.1:2379'
ETCD_FIXED_NAME_PREFIX = 'fixed'
ETCD_FLOATING_NAME = 'controller'
ETCD_PORT = 2379
ETCD_PEER_PORT = 2380
ETCD_HEALTH_TIMEOUT = 60      # seconds
ETCD_HEALTH_POLL_INTERVAL = 5  # seconds
# The error etcd returns while a learner has not caught up with the leader.
ETCD_LEARNER_NOT_READY = 'in sync with leader'

# Configured cluster size by system mode. Simplex runs the fixed member
# alone; duplex and standard run fixed-0, fixed-1 and the floating member.
# Multiplex has no floating member: every controller runs a fixed instance,
# so the size is the controller count and is not a constant.
ETCD_MEMBERS_SIMPLEX = 1
ETCD_MEMBERS_DUPLEX = 3
# Joined controllers needed before an etcd learner is promoted.
ETCD_PROMOTION_MIN_CONTROLLERS = 2

# etcd's own default for --max-learners. Members are therefore added,
# started and promoted one at a time; registering two learners together
# is rejected.
ETCD_MAX_LEARNERS = 1


def _etcdctl_base(endpoint=None, command_timeout=None):
    """Build the common etcdctl argument list for an endpoint."""
    # Resolved here rather than at each call site so every helper reaches the
    # cluster the same way. get_cluster_endpoints() names every member's
    # address and etcdctl tolerates the ones that do not answer.
    if endpoint is None:
        endpoint = get_cluster_endpoints()

    return (['etcdctl', '--endpoints', endpoint]
            + etcdctl_timeouts(command_timeout)
            + ['--cacert', ETCD_CA_FILE,
               '--cert', ETCD_CLIENT_CERT,
               '--key', ETCD_CLIENT_KEY])


def get_members(endpoint=None):
    """Return the etcd cluster members as a list of dicts.

    Each dict carries the raw etcdctl JSON keys: ID, name, peerURLs,
    clientURLs, isLearner.

    :param endpoint: etcd client endpoint to query
    :returns: list of member dicts, empty list on failure
    """
    cmd = _etcdctl_base(endpoint) + ['member', 'list', '-w', 'json']
    try:
        out, _ = utils.execute(*cmd, run_as_root=True,
                               timeout=subprocess_timeout())
        return json.loads(out).get('members', [])
    except Exception as e:
        LOG.warning("Failed to list etcd members via %s: %s", endpoint, e)
        return []


def _is_endpoint_listening(endpoint, timeout=ETCD_PROBE_TIMEOUT):
    """Return True when a TCP connection to the etcd endpoint URL succeeds."""
    parsed = urlparse(endpoint)
    if not parsed.hostname or not parsed.port:
        return False
    try:
        with socket.create_connection((parsed.hostname, parsed.port),
                                      timeout=timeout):
            return True
    except OSError:
        return False


def get_members_at(endpoints):
    """Return the etcd cluster members, asked at the endpoints that answer.

    etcdctl retries an endpoint that refuses connections until its command
    timeout, and resolving a name that is not in /etc/hosts waits on DNS. The
    hieradata generation runs this for every runtime manifest, when etcd may
    not be up yet, so only endpoints that accept a connection are asked and
    the addresses are used as given. The probes run one after another, so an
    endpoint that drops packets adds ETCD_PROBE_TIMEOUT: up to 3 s with the
    three duplex endpoints. The loopback refuses at once when etcd is down.

    :param endpoints: etcd client endpoint URLs holding IP addresses.
    :returns: list of member dicts, empty when neither an endpoint nor the
              loopback accepts a connection, or the query fails.
    """
    reachable = [ep for ep in endpoints if _is_endpoint_listening(ep)]
    if not reachable and _is_endpoint_listening(ETCD_LOCAL_ENDPOINT):
        # The unit address may not be on the interface yet while the local
        # member already answers on the loopback.
        reachable = [ETCD_LOCAL_ENDPOINT]
    if not reachable:
        LOG.debug("No etcd endpoint accepts a connection: %s", endpoints)
        return []
    return get_members(','.join(reachable))


def _member_id(member):
    """Return a member's ID as the hex string etcdctl uses.

    Raises rather than returning a placeholder: the ID is passed to
    promote_member() and member remove, and '0' matches no member, so a
    substituted default would turn a missing ID into an operation against
    nothing.
    """
    member_id = member.get('ID')
    if not member_id:
        raise exception.SysinvException(
            "etcd member %s has no ID" % (member.get('name') or
                                          member.get('peerURLs') or 'unknown'))
    return format(member_id, 'x')


def member_exists(name, peer_url=None, endpoint=None):
    """Return True when the member is already in the cluster.

    Matched on peer URL as well as name. A member that has been registered
    but has not yet started carries no name: etcd only learns the name when
    the member starts and introduces itself, so a member list shows it as
    unstarted with an empty name and its peer URL alone identifying it.

    add_member() registers members as learners by default, which means a
    name-only check reports a freshly added member as absent. The caller then
    concludes the add did not take -- either adding it again, which etcd
    rejects for the duplicate peer URL, or treating the add as failed and
    never starting the member.

    :param name: member name, matched when the member has started
    :param peer_url: member peer URL, which identifies it before it starts
    :param endpoint: etcd client endpoint(s) to query
    """
    return find_member(name, peer_url=peer_url, endpoint=endpoint) is not None


def find_member(name, peer_url=None, endpoint=None):
    """Return the member dict for a member already in the cluster, or None.

    Matched on peer URL as well as name, for the same reason member_exists()
    is: a registered member that has not started carries no name.

    Returning the member rather than a boolean lets add_member() report the
    member ID for a member it finds already registered, which the caller needs
    in order to promote it.

    :param name: member name, matched once the member has started
    :param peer_url: member peer URL, which identifies it before it starts
    :param endpoint: etcd client endpoint(s) to query
    :returns: the member dict, or None when the member is not registered
    """
    for member in get_members(endpoint):
        if name and member.get('name') == name:
            return member
        if peer_url and peer_url in (member.get('peerURLs') or []):
            return member
    return None


def add_member(name, peer_url, endpoint=None, learner=True):
    """Add a member to the running cluster via 'etcdctl member add'.

    Members are added as learners by default. A learner replicates the raft
    log but does not vote, so registering one leaves the quorum requirement
    unchanged. This matters because a member's registration changes the
    quorum requirement the moment it happens rather than when the member
    starts: registering a voter into a cluster of N voters makes the
    requirement (N+1)/2+1 while only N members are running, and for the
    smallest clusters that is immediately fatal. Adding a voter to a
    single-member cluster costs quorum outright until the new member
    starts, taking the leader down with it.

    The caller starts the member and then calls promote_member() once it is
    serving, which is the point at which it begins counting towards quorum.

    Note that etcd permits ETCD_MAX_LEARNERS learners at a time, so members
    must be added, started and promoted one at a time rather than
    registered together.

    Idempotent: returns the existing member ID if the member is already
    registered.

    :param name: member name (for example 'fixed-1' or 'controller')
    :param peer_url: the member's peer URL, https://<addr>:2380
    :param endpoint: an endpoint of the running cluster
    :param learner: add as a non-voting learner (default) or as a voter
    :returns: member ID string
    :raises: SysinvException on failure
    """
    # Matched on peer URL as well as name: a member registered on an earlier
    # pass that has not started yet carries no name, so a name-only check
    # reports it absent and the add is retried, which etcd then rejects for the
    # duplicate peer URL.
    existing = find_member(name, peer_url=peer_url, endpoint=endpoint)
    if existing is not None:
        LOG.info("etcd member '%s' already registered as %s, skipping add",
                 name, _member_id(existing))
        return _member_id(existing)

    cmd = _etcdctl_base(
        endpoint,
        command_timeout=ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT) + [
        'member', 'add', name, '--peer-urls=%s' % peer_url]
    if learner:
        cmd.append('--learner')
    try:
        utils.execute(*cmd, run_as_root=True,
                      timeout=subprocess_timeout(
                          ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT))
        LOG.info("Added etcd member '%s'%s with peer URL %s", name,
                 " as a learner" if learner else "", peer_url)
    except Exception as e:
        raise exception.SysinvException(
            "Failed to add etcd member '%s': %s" % (name, e))

    # The member has been registered but has not started, so it has no name
    # yet and can only be found by its peer URL. Checking the name alone here
    # always failed and raised, leaving the caller to conclude the add had not
    # taken: it never started the member, the member never acquired a name and
    # the audit retried indefinitely.
    added = find_member(name, peer_url=peer_url, endpoint=endpoint)
    if added is not None:
        return _member_id(added)

    raise exception.SysinvException(
        "etcd member '%s' with peer URL %s not present after add"
        % (name, peer_url))


def promote_member(name, peer_url=None, endpoint=None):
    """Promote a learner to a voting member.

    etcd accepts the promotion only once the learner has caught up with the
    leader, so a successful promotion is also the evidence that the member
    is in sync. This is the point at which the member starts counting
    towards quorum, which is why it is deferred until after the member is
    serving rather than done at registration time.

    Matched on peer URL as well as name, as find_member() is: a learner
    that has not started yet carries no name. etcd refuses such a learner
    with ETCD_LEARNER_NOT_READY, which wait_for_promotion() retries.

    Idempotent: a member that already votes is left alone.

    :param name: member name to promote
    :param peer_url: the member's peer URL, which identifies it before it
                     starts
    :param endpoint: an endpoint of the running cluster
    :raises: SysinvException if the member is absent or cannot be promoted
    """
    member = find_member(name, peer_url=peer_url, endpoint=endpoint)
    if member is None:
        raise exception.SysinvException(
            "etcd member '%s' is not in the cluster, cannot promote" % name)

    if is_voting_member(member):
        LOG.info("etcd member '%s' is already a voter", name)
        return

    member_id = _member_id(member)

    cmd = _etcdctl_base(
        endpoint,
        command_timeout=ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT) + [
        'member', 'promote', member_id]
    try:
        utils.execute(*cmd, run_as_root=True,
                      timeout=subprocess_timeout(
                          ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT))
        LOG.info("Promoted etcd member '%s' (id %s) to a voting member",
                 name, member_id)
    except Exception as e:
        raise exception.SysinvException(
            "Failed to promote etcd member '%s': %s" % (name, e))


def remove_member(name, peer_url=None, endpoint=None):
    """Remove a member from the cluster, by name or by peer URL.

    The peer URL is accepted because a member that was registered but never
    started carries no name, and those are exactly the members a rollback has
    to clear: a name-only lookup reported them absent, so the removal did
    nothing and left a stale member registered against the cluster.

    Idempotent: does nothing if the member is not in the cluster.

    :param name: member name to remove
    :param peer_url: the member's peer URL, which identifies it before it
                     starts
    :param endpoint: an endpoint of the running cluster
    :raises: SysinvException on failure
    """
    member = find_member(name, peer_url=peer_url, endpoint=endpoint)
    if member is None:
        LOG.info("etcd member '%s' not in cluster, nothing to remove", name)
        return

    member_id = _member_id(member)

    cmd = _etcdctl_base(
        endpoint,
        command_timeout=ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT) + [
        'member', 'remove', member_id]
    try:
        utils.execute(*cmd, run_as_root=True,
                      timeout=subprocess_timeout(
                          ETCDCTL_MEMBERSHIP_COMMAND_TIMEOUT))
        LOG.info("Removed etcd member '%s' (id %s)", name, member_id)
    except Exception as e:
        raise exception.SysinvException(
            "Failed to remove etcd member '%s': %s" % (name, e))


def is_endpoint_healthy(endpoint):
    """Return True if the given etcd endpoint reports healthy."""
    cmd = _etcdctl_base(endpoint) + ['endpoint', 'health']
    try:
        utils.execute(*cmd, run_as_root=True,
                      timeout=subprocess_timeout())
        return True
    except Exception:
        return False


def wait_for_endpoint(endpoint, timeout=ETCD_HEALTH_TIMEOUT):
    """Poll an endpoint until it is healthy or the timeout elapses.

    :returns: True if the endpoint became healthy, False on timeout
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if is_endpoint_healthy(endpoint):
            return True
        time.sleep(ETCD_HEALTH_POLL_INTERVAL)
    return False


def wait_for_promotion(name, timeout=ETCD_HEALTH_TIMEOUT, endpoint=None,
                       peer_url=None):
    """Promote a learner as soon as etcd accepts it, or until the timeout.

    A learner does not serve the read that 'etcdctl endpoint health' makes,
    so a health check never shows a learner as ready. etcd refuses a
    promotion until the learner has caught up with the leader, so retrying
    the promotion is the readiness check.

    The peer URL finds a learner that is registered but has not started
    yet, so it has no name, and its promotion is retried like any other
    learner that has not caught up.

    :param name: member name to promote
    :param timeout: seconds to keep retrying
    :param endpoint: an endpoint of the running cluster
    :param peer_url: the member's peer URL, which identifies it before it
                     starts
    :returns: True once the member votes, False on timeout
    :raises: SysinvException for any failure other than a learner that has
             not caught up yet
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            promote_member(name, peer_url=peer_url, endpoint=endpoint)
            return True
        except exception.SysinvException as e:
            if ETCD_LEARNER_NOT_READY not in str(e):
                raise
            last_error = e
        if time.monotonic() >= deadline:
            LOG.info("etcd learner '%s' was not promoted within %s "
                     "seconds: %s", name, timeout, last_error)
            return False
        time.sleep(ETCD_HEALTH_POLL_INTERVAL)


def get_configured_member_count(system_mode, controller_count=None):
    """Return the number of etcd members the system is configured for.

    The cluster size follows the system mode rather than the number of
    members currently registered: simplex runs the fixed member alone,
    while duplex and standard run fixed-0, fixed-1 and the floating member.

    Reporting against the configured size is what makes the health alarm
    usable during the procedures that grow or shrink the cluster. While
    membership is deliberately in transition the registered count is not the
    final count, so an alarm keyed to it would assert continuously and gate
    the very steps it exists to protect.

    :param system_mode: the system mode, e.g. 'simplex', 'duplex' or
                        'multiplex'
    :param controller_count: number of configured controllers. Required on
                             multiplex, where the member count equals the
                             number of configured controllers (one fixed
                             member each, no floating member). Ignored for
                             simplex and duplex, whose sizes are fixed.
    :returns: expected member count for the given system mode
    """
    if system_mode == constants.SYSTEM_MODE_SIMPLEX:
        return ETCD_MEMBERS_SIMPLEX
    elif system_mode == constants.SYSTEM_MODE_MULTIPLEX:
        # No floating member on multiplex, so the size is one fixed instance
        # per controller. The caller supplies the count because this module
        # deliberately holds no database handle; falling back to the duplex
        # size keeps an uninformed caller reporting the smaller cluster it
        # would have reported before rather than asserting a false shortfall.
        if controller_count:
            return controller_count
        # No count supplied. Returning the duplex size here would report a
        # three-member cluster on a system that has no floating member at
        # all, and would silently under-report a five-controller system as
        # 'n/3'. Log it: a caller that omits the count on multiplex is a bug
        # in the caller, and the wrong total is otherwise indistinguishable
        # from a correct one.
        LOG.warning("controller_count not supplied on multiplex; reporting "
                    "against the duplex cluster size (%s). The caller should "
                    "pass the configured controller count.",
                    ETCD_MEMBERS_DUPLEX)
        return ETCD_MEMBERS_DUPLEX
    return ETCD_MEMBERS_DUPLEX


def is_voting_member(member):
    """Whether a member counts towards quorum.

    A learner replicates the log but does not vote, and etcd refuses every
    write and linearizable RPC against one. It is therefore neither able to
    answer a health check nor able to keep the cluster available, and must
    not be reported as healthy.

    :param member: member dict as returned by get_members()
    :returns: True when the member is a voter
    """
    return not member.get('isLearner', False)


def _resolve_name(name):
    """Return the address a cluster-host name resolves to, or None.

    The address is returned rather than the name because the etcd
    certificates carry IP subjectAltNames and no DNS names, so an endpoint
    given as a hostname fails verification:

      x509: certificate is not valid for any names, but wanted to match
            controller-0-cluster-host

    Names that do not resolve are reported as None, which keeps
    unprovisioned or mode-inapplicable controllers out of the endpoint list
    rather than having etcdctl wait on them.
    """
    try:
        info = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return None
    if not info:
        return None
    family, _, _, _, sockaddr = info[0]
    address = sockaddr[0]
    if family == socket.AF_INET6:
        return '[%s]' % address
    return address


def _controller_hostnames_in_hosts_file(hosts_file='/etc/hosts'):
    """Return the controller-N names that have a cluster-host entry.

    Unit numbers may have gaps and have no upper bound, so the names come
    from what the system resolves, not from a fixed list.
    """
    suffix = '-%s' % constants.NETWORK_TYPE_CLUSTER_HOST
    names = set()
    try:
        with open(hosts_file) as hosts:
            for line in hosts:
                for token in line.split('#')[0].split()[1:]:
                    if token.endswith(suffix):
                        host = token[:-len(suffix)]
                        if utils.get_controller_unit_from_hostname(
                                host) is not None:
                            names.add(host)
    except OSError as e:
        LOG.warning("Cannot read %s: %s", hosts_file, e)
    return sorted(names, key=utils.get_controller_unit_from_hostname)


def get_cluster_endpoints():
    """Return a comma-separated endpoint list covering every member.

    The health audit must not depend on the local member being up. Querying
    only the loopback endpoint means that when the local member is the one
    that has failed, the member list comes back empty and the cluster appears
    entirely down -- reporting nothing healthy and naming no failed member,
    which is the least useful answer at exactly the moment it matters most.

    etcdctl accepts a list of endpoints for a member list and tolerates
    entries that do not answer, so naming every controller lets the audit see
    the cluster through whichever members remain. Names that do not resolve
    are skipped, which keeps the list correct on simplex and during the window
    before a controller has been provisioned.
    """
    # Deduplicated: on simplex the floating and controller-0 names resolve to
    # the same address, and listing it twice would have etcdctl weigh one
    # member twice. The SM pair and floating names come first; the multiplex
    # controller names follow, so a 5- or 7-controller cluster can still be
    # reached when controller-0 and controller-1 are both down.
    candidate_names = list(ETCD_CLUSTER_HOST_NAMES)
    for hostname in _controller_hostnames_in_hosts_file():
        name = utils.format_address_name(hostname,
                                         constants.NETWORK_TYPE_CLUSTER_HOST)
        if name not in candidate_names:
            candidate_names.append(name)

    addresses = []
    for name in candidate_names:
        address = _resolve_name(name)
        if address and address not in addresses:
            addresses.append(address)

    endpoints = ['https://%s:%s' % (utils.format_url_address(a), ETCD_PORT)
                 for a in addresses]

    if not endpoints:
        LOG.warning("No cluster-host name resolved; falling back to %s for "
                    "the etcd cluster health query", ETCD_LOCAL_ENDPOINT)
        return ETCD_LOCAL_ENDPOINT

    return ','.join(endpoints)


def get_cluster_health(endpoint=None, system_mode=None, controller_count=None):
    """Return (healthy_count, total_count, unhealthy_names) for the cluster.

    A member is counted healthy when it is a voting member and its
    advertised client endpoint responds to an endpoint-health check. A
    learner is never counted healthy: it does not contribute to quorum, and
    etcd rejects the health RPC against it regardless.

    total_count is the number of members the system is configured for, not
    the number currently registered, so that the count remains stable while
    membership is being changed.

    :param endpoint: etcd client endpoint(s) to query; when omitted every
                     member's cluster-host endpoint is used
    :param system_mode: system mode used to derive the configured size;
                        when omitted the registered count is used
    :param controller_count: number of configured controllers, required on
                             multiplex where the cluster size is not fixed
    """
    if endpoint is None:
        endpoint = get_cluster_endpoints()

    if system_mode is None:
        total = None
    else:
        total = get_configured_member_count(system_mode,
                                            controller_count=controller_count)

    members = get_members(endpoint)
    if not members:
        return 0, total or 0, []

    healthy = 0
    unhealthy = []
    for member in members:
        name = member.get('name') or '<unnamed>'

        if not is_voting_member(member):
            # Named separately from an unreachable member: a learner is
            # reachable but cannot vote, and needs promoting rather than
            # recovering.
            unhealthy.append("%s (learner)" % name)
            continue

        client_urls = member.get('clientURLs') or []
        if not client_urls:
            unhealthy.append(name)
            continue
        if is_endpoint_healthy(client_urls[0]):
            healthy += 1
        else:
            unhealthy.append(name)

    if total is None:
        total = len(members)
    elif system_mode == constants.SYSTEM_MODE_MULTIPLEX:
        # Never report fewer than the voters actually registered. A voter
        # left behind by a removed controller still counts towards quorum,
        # so against the configured size alone it would go unreported:
        # two controllers configured, two healthy, the third voter dead.
        voters = sum(1 for member in members if is_voting_member(member))
        total = max(total, voters)

    # A member that should exist but was never registered is missing rather
    # than unhealthy; report it so the count and the names agree.
    missing = total - len(members)
    if missing > 0:
        unhealthy.append("%d member(s) not registered" % missing)

    return healthy, total, unhealthy
