#
# Copyright (c) 2025-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

# vim: tabstop=4 shiftwidth=4 softtabstop=4

# All Rights Reserved.
#

"""Kubernetes operations on a host """

import datetime
import os
import re
import shutil
import time
import tsconfig.tsconfig as tsc

from oslo_log import log as logging
from operator import attrgetter
from sysinv.common import constants
from sysinv.common import containers
from sysinv.common import etcd
from sysinv.common import exception
from sysinv.common import kubernetes
from sysinv.common import utils
from sysinv.common.utils import get_debian_codename

LOG = logging.getLogger(__name__)

codename = get_debian_codename()

# Import ruamel.yaml based on Debian version
if codename == constants.OS_DEBIAN_BULLSEYE:
    from ruamel import yaml
else:
    from ruamel.yaml import YAML

CONTAINERD_CLEANUP_SCRIPT_PATH = '/usr/sbin/k8s-container-cleanup.sh'
CONTAINERD_CLEANUP_FORCE_CLEAN_CMD = 'force-clean'
KUBEADM_UPGRADE_COMMAND_TIMEOUT = 210

# Preflight readiness wait before a control-plane upgrade hop
PREFLIGHT_TIMEOUT = 120
PREFLIGHT_INTERVAL = 5


class ContainerdOperator(object):
    '''Class to encapsulate containerd operations for Sysinv Agent'''

    def __init__(self):
        pass

    def _get_auth(self):
        """Get auth credentials for crictl
        """
        crictl_auth = None
        hieradata_secure_system = ""
        try:
            with open(constants.TMP_HIERADATA_SECURE_SYSTEM_YAML, 'r') as file:
                if utils.is_debian_bullseye():
                    hieradata_secure_system = yaml.safe_load(file)
                else:
                    newyaml = YAML()
                    hieradata_secure_system = newyaml.load(file)
            if hieradata_secure_system:
                username = hieradata_secure_system.get(
                        'platform::dockerdistribution::params::registry_username', None)
                password = hieradata_secure_system.get(
                        'platform::dockerdistribution::params::registry_password', None)
                if username and password:
                    crictl_auth = (f"{username}:{password}")
                else:
                    LOG.error("Registry credentials not found in the hieradata.")
            else:
                LOG.error("Registry credentials not found in the hieradata file.")
        except Exception as ex:
            LOG.error("Failed to fetch registry credentials with error: [%s]" % (ex))
        return crictl_auth

    def stop_all(self):
        """Stop all containers and pods
        """
        try:
            cmd = [CONTAINERD_CLEANUP_SCRIPT_PATH, CONTAINERD_CLEANUP_FORCE_CLEAN_CMD]
            utils.execute(*cmd, check_exit_code=0)
        except Exception as ex:
            raise exception.SysinvException("Failed to stop containerd containers and pods. "
                                            "Error: [%s]" % (ex))

    def pull_images(self, images, crictl_auth):
        """ Pull images to crictl

        :param: images: List of images to be downloaded.
        :param: crictl_auth: Auth string to pull kubernetes images

        :returns: True if image download succeeds False otherwise
        """
        try:

            if not crictl_auth:
                LOG.error("Auth credentials to pull images not found.")
                return False

            try:
                crictl_images = containers.get_crictl_image_list()
            except Exception as ex:
                # Ignore and proceed
                LOG.warning("Failed to get existing crictl image list. Error: [%s]. "
                            "Proceeding anyways ..." % (ex))
                crictl_images = []

            for image in images:
                image = f"{constants.DOCKER_REGISTRY_SERVER}/{image}"
                if image not in crictl_images:
                    containers.pull_image_to_crictl(image, crictl_auth)
                else:
                    LOG.info("Image [%s] is already present in crictl. "
                             "No need to download. Continuing..." % (image))

        except Exception as ex:
            LOG.exception("Failed to pull kubernetes images: [%s]" % (ex))
            return False
        return True


class EtcdOperator(object):
    '''Class to encapsulate etcd operations for Sysinv Agent

    Hosts with a fixed etcd member run etcd-fixed.service with its data in the
    directory named by ETCD_DATA_DIR. Older hosts run the sm-managed 'etcd'
    service with its data in /opt/etcd/db/controller.etcd.

    The fixed member's environment file is read on use rather than once when
    the agent starts, because the platform upgrade activate can create it
    while sysinv-agent is running.
    '''

    @property
    def _fixed_member_config(self):
        return etcd.get_fixed_member_config()

    @property
    def service_name(self):
        if self._fixed_member_config:
            return etcd.ETCD_FIXED_SYSTEMD_SERVICE_NAME
        return kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME

    @property
    def _etcd_db_path(self):
        fixed_member_config = self._fixed_member_config
        if fixed_member_config:
            return fixed_member_config['ETCD_DATA_DIR'].rstrip('/')
        return os.path.join(
                constants.ETCD_PATH, constants.ETCD_DIR_NAME, etcd.ETCD_DB_FILE_NAME)

    @property
    def _etcd_bkp_path(self):
        fixed_member_config = self._fixed_member_config
        if fixed_member_config:
            return fixed_member_config['ETCD_DATA_DIR'].rstrip('/') + '.bck'
        return os.path.join(
                constants.ETCD_PATH, constants.ETCD_DIR_NAME, etcd.ETCD_BACKUP_FILE_NAME)

    def cleanup_etcd(self):
        """Remove backed up etcd artifacts
        """
        try:
            shutil.rmtree(self._etcd_bkp_path)
            LOG.info("Removed etcd backed up at [%s]" % (self._etcd_bkp_path))
        except Exception as ex:
            LOG.warning("Failed to remove saved file(s) at [%s] after kubernetes upgrade "
                        "abort. Error: [%s]. Please remove manually to save disk space."
                        % (self._etcd_bkp_path, ex))

    def get_etcd_version_from_symlink(self):
        """Retrieve current etcd version based on the stage symlink.

        :returns: etcd_version string
        """
        return etcd.get_etcd_version_from_symlink()

    def get_installed_etcd_versions(self):
        """Retrieve list of installed etcd versions.

        :returns: etcd_versions list of string
        """
        return etcd.get_installed_etcd_versions()

    def move_etcd(self):
        """Save etcd for recovery
        """
        try:
            if os.path.exists(self._etcd_bkp_path):
                LOG.info("Etcd was saved already for the recovery purpose, continuing...")
                # In case, if the previous run of the abort failed (all 3 attempts), followed by
                # the recovery also failed *AFTER* recovering etcd, we'd have unintended version of
                # the etcd which will fail the snapshot restore operation. So, remove it here.
                if os.path.exists(self._etcd_db_path):
                    shutil.rmtree(self._etcd_db_path)
                return
            if os.path.exists(self._etcd_db_path):
                shutil.move(self._etcd_db_path, self._etcd_bkp_path)
                LOG.info("Etcd at %s moved to %s" % (self._etcd_db_path, self._etcd_bkp_path))
            else:
                raise exception.SysinvException("Etcd not found at %s" % (self._etcd_db_path))
        except Exception as ex:
            raise exception.SysinvException("Failed to move etcd with error: [%s]" % (ex))

    def restart_etcd(self, force=False):
        """Restart etcd service

        :param: force: True restart service regardless of active status,
                       False check status before trying to restart
        """
        service = self.service_name
        try:
            if force or utils.systemctl_is_active_service(service):
                if self._fixed_member_config:
                    # The fixed member is managed by systemd, not by sm.
                    utils.systemctl_restart_service(service)
                else:
                    utils.sm_restart_service(service)
            else:
                LOG.info("Etcd service is not active")
        except Exception as ex:
            raise exception.SysinvException(
                    "Error restarting service %s: Error [%s]" % (service, ex))

    def retrieve_etcd_version(self):
        """Retrieve etcd binary version stored in version state file

        :returns: string: etcd binary version associated with etcd snapshot
        """
        return etcd.retrieve_etcd_version()

    def update_etcd_symlink(self, to_etcd_version):
        """Update symlink /var/lib/etcd/stage0 to etcd binary version

        :param: to_etcd_version: etcd binary version to be linked
        """
        try:
            source = os.path.join(etcd.ETCD_VERSIONED_BINARIES_ROOT,
                                  to_etcd_version, 'stage0')

            # Remove previous etcd version symlink
            if os.path.islink(etcd.ETCD_SYMLINKS_STAGE_0):
                os.remove(etcd.ETCD_SYMLINKS_STAGE_0)
            os.symlink(source, etcd.ETCD_SYMLINKS_STAGE_0)
            LOG.info("etcd binary symlink [%s] is updated to [%s] "
                     % (etcd.ETCD_SYMLINKS_STAGE_0, source))
        except Exception as ex:
            raise exception.SysinvException("Failed to update symlink [%s]. Error: [%s]"
                                            % (etcd.ETCD_SYMLINKS_STAGE_0, ex))

    def recover_etcd(self):
        """Recover etcd
        """
        try:
            if not os.path.exists(self._etcd_bkp_path):
                raise exception.SysinvException("Saved etcd for recovery purpose not found at %s"
                                                % (self._etcd_bkp_path))
            if os.path.exists(self._etcd_db_path):
                shutil.rmtree(self._etcd_db_path)
            shutil.copytree(self._etcd_bkp_path, self._etcd_db_path)
            LOG.info("Kubernetes: etcd recovered successfully from %s to %s."
                    % (self._etcd_bkp_path, self._etcd_db_path))
        except Exception as ex:
            raise exception.SysinvException("Failed to recover etcd. Error: [%s]" % (ex))

    def restore_etcd_snapshot(self):
        """Restore etcd snapshot

        This method restores the snapshot of the etcd database running before kubernetes upgrade
        was started. The snapshot was taken during kubernetes networking upgrade stage.
        """
        try:
            if os.path.exists(self._etcd_db_path):
                shutil.rmtree(self._etcd_db_path)
                LOG.info("Previous etcd database removed from %s" % (self._etcd_db_path))
            member_name = None
            peer_url = None
            fixed_member_config = self._fixed_member_config
            if fixed_member_config:
                member_name = fixed_member_config.get('ETCD_NAME')
                peer_url = fixed_member_config.get('ETCD_INITIAL_ADVERTISE_PEER_URLS')
            etcd.restore_etcd_snapshot(etcd.ETCD_SNAPSHOT_FULL_FILE_PATH, self._etcd_db_path,
                                       member_name=member_name, peer_url=peer_url)
            LOG.info("Etcd snapshot restored successfully to %s" % (self._etcd_db_path))
        except Exception as ex:
            raise exception.SysinvException("Failed to restore etcd snapshot. Error: [%s]" % (ex))

    def upgrade_etcd_binary(self, to_etcd_version, force=False):
        """Upgrade etcd binary version on this controller

        :param: to_etcd_version: etcd binary version being upgraded to
        :param: force: True restart service regardless of active status,
                       False check status before trying to restart
        """
        try:
            self.update_etcd_symlink(to_etcd_version)
            self.restart_etcd(force=force)
        except Exception as ex:
            raise exception.SysinvException("Error upgrading etcd version: %s" % (ex))


class KubeHostOperator(object):
    '''Class to abstract kubernetes host operations for Sysinv'''

    def __init__(self, context, host_uuid, host_name):
        self.context = context
        self._host_uuid = host_uuid
        self._host_name = host_name
        self._system_mode = tsc.system_mode
        self.current_stage1_link_version = None
        self.current_stage2_link_version = None
        self._containerd_operator = ContainerdOperator()
        self._kubernetes_operator = kubernetes.KubeOperator()

    def _mask_stop_service(self, service, runtime=False, now=False):
        """Mask and stop services
        """
        try:
            utils.systemctl_mask_service(service, runtime=runtime, now=now)
            utils.pmon_stop_service(service)
        except Exception as ex:
            raise exception.SysinvException("Failed to mask and stop service %s. Error: [%s]"
                                            % (service, ex))

    def _unmask_start_service(self, service, runtime=False, now=False):
        """Unmask and start services
        """
        try:
            utils.systemctl_unmask_service(service, runtime=runtime, now=now)
            utils.pmon_start_service(service)
            if utils.systemctl_is_enabled_service(service) and \
                    not utils.systemctl_is_active_service(service):
                utils.systemctl_start_service(service)
        except Exception as ex:
            raise exception.SysinvException("Failed to unmask and start service %s. Error: [%s]"
                                            % (service, ex))

    def _update_kube_symlink(self, link, to_kube_version):
        """Update symlinks to kubernetes binaries

        :param: link: string. Either a stage1 or stage2 link at /var/lib/kubernetes
        :param: to_kube_version: Kubernetes version to be updated symlinks to...
        """
        try:
            to_kube_version = to_kube_version.strip('v')
            if link == kubernetes.KUBERNETES_SYMLINKS_STAGE_1:
                stage_dir_name = 'stage1'
            elif link == kubernetes.KUBERNETES_SYMLINKS_STAGE_2:
                stage_dir_name = 'stage2'
            else:
                raise exception.SysinvException("Invalid link path: %s" % (link))

            versioned_stage = \
                    os.path.join(kubernetes.KUBERNETES_VERSIONED_BINARIES_ROOT,
                                    to_kube_version, stage_dir_name)

            # Remove symlink for previous kuberbetes version
            if os.path.islink(link):
                os.remove(link)
            os.symlink(versioned_stage, link)
            LOG.info("Kubernetes symlink [%s] is updated to [%s] "
                     % (link, versioned_stage))
        except Exception as ex:
            raise exception.SysinvException("Failed to update symlink [%s]. Error: [%s]"
                                            % (link, ex))

    def kubeadm_upgrade_node(self, to_kube_version):
        """Runs kubeadm upgrade node command on a host.

        The command "kubeadm upgrade node" is used to upgrade both control plane
        components and kubelet on a kubernetes node.

        :param: to_kube_version: kubernetes version string to be upgraded to.

        :raises: SysinvException in case of failure.
        """
        try:
            to_kube_version = to_kube_version.strip('v')

            LOG.info("Performing 'kubeadm upgrade node' operation on host: [%s]..."
                     % (self._host_name))

            cmd = [constants.KUBEADM_PATH_FORMAT_STR.format(kubeadm_ver=to_kube_version),
                   "--kubeconfig=%s" % (self._kubeconfig), '-v4', 'upgrade', 'node']

            utils.execute_and_watch(
                cmd, timeout=KUBEADM_UPGRADE_COMMAND_TIMEOUT, log_prefix="kubeadm-upgrade-node")

            LOG.info("'kubeadm upgrade node' operation successful on host: %s" % (self._host_name))

        except Exception as ex:
            raise exception.SysinvException("'kubeadm upgrade node' operation failed "
                                            "with error: [%s]" % (ex))

    def _update_pause_image_in_containerd(self, target_pause_image):
        """Update pause image in containerd config file

        :param: target_pause_image: full pause image name with tag to be replaced. String

        :return: None. Raises SysinvException on failure.
        """
        try:
            stream = ""
            with open(containers.CONTAINERD_CONFIG_FULL_PATH, 'r') as file:
                stream = file.read()
            if stream != "":
                update_sandbox_image = (
                    f'sandbox_image = "{constants.DOCKER_REGISTRY_SERVER}/{target_pause_image}"'
                )
                # containerd config.toml has a single sandbox_image entry
                stream = re.sub(r'sandbox_image\s*=\s*".*?"', update_sandbox_image, stream, count=1)
                with open(containers.CONTAINERD_CONFIG_FULL_PATH, 'w') as file:
                    file.write(stream + '\n')
                LOG.info("Successfully updated pause image version in the "
                         "containerd config.")
            else:
                raise exception.SysinvException("Could not properly read containerd config file: "
                                                "[%s]. "
                                                % (containers.CONTAINERD_CONFIG_FULL_PATH))
        except Exception as ex:
            raise exception.SysinvException("Failed to update containerd config file [%s] with the "
                                            "new pause image version [%s], Error: [%s]"
                                            % (containers.CONTAINERD_CONFIG_FULL_PATH,
                                               target_pause_image, ex))

    def upgrade_kubelet(
            self, from_kube_version, to_kube_version, current_pause_image, target_pause_image):
        """Upgrade the kubernetes kubelet on this host

        Common operations for both controller and worker personalities

        :param: from_kube_version: current kubernetes version
        :param: to_kube_version: kubernetes version being upgraded to
        """
        # Update pause image
        if current_pause_image == target_pause_image:
            LOG.info("No need to update 'pause' image inside containerd config. Proceeding...")
        else:
            self._update_pause_image_in_containerd(target_pause_image)

        # update stage2 symlink.
        self._update_kube_symlink(kubernetes.KUBERNETES_SYMLINKS_STAGE_2, to_kube_version)


class KubeWorkerOperator(KubeHostOperator):
    '''Class for kubernetes worker operations in Sysinv '''

    def __init__(self, context, host_uuid, host_name):
        self._host_personality = constants.WORKER
        self._kubeconfig = kubernetes.KUBERNETES_KUBELET_CONF
        super().__init__(context, host_uuid, host_name)

    def upgrade_kubelet(self, from_kube_version, to_kube_version, is_final_version):
        """Upgrade the kubernetes kubelet on this worker

        Upgrade kubelet on worker hosts.

        :param: from_kube_version: current kubernetes version
        :param: to_kube_version: kubernetes version being upgraded to
        :param: is_final_version: True if to_kube_version is the final version in the
                                  current kubernetes upgrade attempt else False
        """
        try:
            from_kube_version = from_kube_version.strip('v')
            to_kube_version = to_kube_version.strip('v')

            current_images = kubernetes.get_k8s_images(from_kube_version)
            current_pause_image = current_images['pause']

            target_images = kubernetes.get_k8s_images(to_kube_version)
            target_pause_image = target_images['pause']

            # pull pause image if required
            if current_pause_image != target_pause_image:
                local_registry_auth = utils.get_local_docker_registry_auth()
                crictl_auth = (
                    f"{local_registry_auth['username']}:{local_registry_auth['password']}"
                )
                if not self._containerd_operator.pull_images([target_pause_image], crictl_auth):
                    raise exception.SysinvException("Failed to pull the pause image required for "
                                                    "the kubelet upgrade.")
            else:
                LOG.info("No need to update the pause image. Skip pulling ...")

            # Snapshot on-disk kubelet config before kubeadm rewrites it.
            kubernetes.backup_kubelet_config()

            # kubeadm upgrade node
            self.kubeadm_upgrade_node(to_kube_version)

            # update stage1 symlink.
            self._update_kube_symlink(kubernetes.KUBERNETES_SYMLINKS_STAGE_1, to_kube_version)

            super().upgrade_kubelet(
                    from_kube_version, to_kube_version, current_pause_image, target_pause_image)

            utils.pmon_restart_service(kubernetes.KUBELET_SYSTEMD_SERVICE_NAME)

        except Exception as ex:
            raise exception.SysinvException("Error upgrading kubelet: [%s]. " % (ex))


class KubeControllerOperator(KubeHostOperator):
    '''Class for kubernetes controller operations in Sysinv '''

    def __init__(self, context, host_uuid, host_name):
        self._host_personality = constants.CONTROLLER
        self._abort_attempt = 1
        self._kubeconfig = kubernetes.KUBERNETES_ADMIN_CONF
        self._etcd_operator = EtcdOperator()
        super().__init__(context, host_uuid, host_name)

    def _backup_kubeconfig_files(self):
        """Backup admin.conf and super-admin.conf
        """
        try:
            os.makedirs(kubernetes.KUBE_CONFIG_BACKUP_PATH, exist_ok=True)
            admin_files = [kubernetes.KUBERNETES_ADMIN_CONF, kubernetes.KUBERNETES_SUPER_ADMIN_CONF]
            for file in admin_files:
                if os.path.exists(file):
                    shutil.copy2(file, kubernetes.KUBE_CONFIG_BACKUP_PATH)
                    LOG.info("File %s copied to %s" % (file, kubernetes.KUBE_CONFIG_BACKUP_PATH))
                else:
                    raise exception.SysinvException("Kubernetes admin file %s not found." % (file))
        except Exception as ex:
            raise exception.SysinvException("Failed to backup kubeconfig files. Error: [%s]" % (ex))

    def _move_control_plane_manifests(self):
        """Move static pod manifests

        Move static pod manifests of current kubernetes version so that they can be restored
        back in case the abort operation is failed.
        """
        try:
            os.makedirs(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT, exist_ok=True)
            if os.path.exists(kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH):
                manifests = os.listdir(kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH)
                for file_name in manifests:
                    source_file = os.path.join(
                            kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH, file_name)
                    dest_file = os.path.join(
                            kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT, file_name)
                    if not os.path.exists(dest_file):
                        shutil.move(source_file, dest_file)
                        LOG.info("File %s moved to %s" % (source_file, dest_file))
                    else:
                        LOG.info("File %s already saved to %s for the recovery purpose."
                                 % (source_file, dest_file))
                kubernetes.k8s_wait_for_control_plane_terminated()
                LOG.info("All control plane pods are now terminated.")
            else:
                raise exception.SysinvException("Static pod manifests not present at %s."
                            % (kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH))

        except Exception as ex:
            raise exception.SysinvException("Failed to move control plane manifests. "
                                            "Error: [%s]" % (ex))

    def restore_backed_up_static_pod_manifests(self):
        """Restore backed up static pod manifests

        This restores static pod manifests of the original kubernetes version
        backed up during networking upgrade.
        """
        try:
            if os.path.exists(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH):
                if len(os.listdir(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH)) == 0:
                    raise exception.SysinvException("Static pod manifests not present at the "
                                                    "backup location %s"
                                        % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH))
            else:
                raise exception.SysinvException("Static pod manifests backup path %s does not exist"
                                        % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH))
            for file in os.listdir(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH):
                file_path = os.path.join(
                        kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH, file)
                shutil.copy2(file_path, kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH)
            LOG.info("Static pod manifests restored successfully from %s to %s"
                     % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_BACKUP_PATH,
                        kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH))
        except Exception as ex:
            raise exception.SysinvException("Failed to restore static pod manifests. "
                                            "Error: [%s]" % (ex))

    def restore_kubelet_config(self):
        """Restore the kubelet config backed up before the kubernetes upgrade.

        On a kube-upgrade-abort the kubelet binary is reverted to the original
        version. The on-disk kubelet config (/var/lib/kubelet/config.yaml) may
        still contain keys written for the newer upgrade target that the older
        kubelet does not recognize (e.g. imagePullCredentialsVerificationPolicy,
        which requires the KubeletEnsureSecretPulledImages feature gate added in
        k8s 1.35). If left in place the kubelet fails config validation,
        crash-loops, and the control plane never comes back up. Restoring the
        pre-upgrade config avoids that, without needing to know which keys are
        version-specific.

        Best effort: does not raise, so it cannot fail the abort. If the backup
        is missing the current config is left in place.
        """
        try:
            if not os.path.exists(kubernetes.KUBELET_CONFIG_BACKUP_FILE):
                LOG.warning("Kubelet config backup %s not found; skipping restore."
                            % (kubernetes.KUBELET_CONFIG_BACKUP_FILE))
                return
            shutil.copy2(kubernetes.KUBELET_CONFIG_BACKUP_FILE,
                         kubernetes.KUBELET_CONFIG_FILE)
            LOG.info("Kubelet config restored from %s to %s"
                     % (kubernetes.KUBELET_CONFIG_BACKUP_FILE,
                        kubernetes.KUBELET_CONFIG_FILE))
        except Exception as ex:
            LOG.warning("Failed to restore kubelet config from %s during abort. "
                        "Error: [%s]" % (kubernetes.KUBELET_CONFIG_BACKUP_FILE, ex))

    def _prepare_for_abort_recovery(self):
        """Save control plane manifests, admin.conf and super-admin.conf and etcd

        These artifacts are saved for recovery in case the abort operation is failed.
        """
        self._backup_kubeconfig_files()
        self._move_control_plane_manifests()
        self._etcd_operator.move_etcd()

    def _cleanup_backed_up_artifacts(self):
        """Remove backed up artifacts upon successful abort
        """
        try:
            shutil.rmtree(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT)
            LOG.info("Removed backed up static pod manifests at %s"
                     % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT))
        except Exception as ex:
            LOG.warning("Failed to remove saved file(s) at [%s] after kubernetes upgrade "
                        "abort. Error: [%s]. Please remove manually to save disk space."
                        % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT, ex))

        try:
            shutil.rmtree(kubernetes.KUBE_CONFIG_BACKUP_PATH)
            LOG.info("Removed kubeconfig files saved at: [%s]"
                     % (kubernetes.KUBE_CONFIG_BACKUP_PATH))
        except Exception as ex:
            LOG.warning("Failed to remove backed up file(s) at [%s] after kubernetes upgrade "
                        "abort. Error: [%s]. Please remove manually to save disk space."
                        % (kubernetes.KUBE_CONFIG_BACKUP_PATH, ex))

        self._etcd_operator.cleanup_etcd()

    def upgrade_abort(self, current_kube_version, back_to_kube_version):
        """Procedure to abort a kubernetes upgrade

        :param: current_kube_version: current kubernetes version
        :param: back_to_kube_version: kubernetes version to roll back to
        """
        abort = True

        recovery = False

        recovery_possible = True

        restart_services_for_recovery = False

        # "current_kube_version" is set to final kubernetes version being upgraded to.
        # In case of multi-version AIO-SX, abort may be called at any stage.
        # e.g. For kubernetes upgrade from 1.29.2 to 1.32.2, if abort is called after
        # control-plane upgrade to 1.31.5 and kubelet still running on 1.29.2 and fails,
        # recovery should be done to the state at which abort was called and not to
        # "current_kube_version" which must have set to 1.32.2.
        # This also applies to pinning and unpinning control-plane images of appropriate versions.
        try:
            current_link = os.readlink(kubernetes.KUBERNETES_SYMLINKS_STAGE_1)
            self.current_stage1_link_version = current_link.split('/')[4]

            current_link = os.readlink(kubernetes.KUBERNETES_SYMLINKS_STAGE_2)
            self.current_stage2_link_version = current_link.split('/')[4]
        except Exception as ex:
            LOG.warning("Failed to get current kubeadm and kubelet binaries version. If the abort "
                        "operation fails, recovery will not be possible. Error was: [%s]" % (ex))
            recovery_possible = False

        # etcd doesn't have downgrade mechanism, so we can only revert to the
        # to the snapshot version. If no upgrade actually occurred, we can
        # attempt to restore the binary and restart it before drain-node.
        service = self._etcd_operator.service_name
        try:
            restore_etcd_version = self._etcd_operator.retrieve_etcd_version()
            active = utils.systemctl_is_active_service(service)
            if not active:
                self._etcd_operator.upgrade_etcd_binary(restore_etcd_version, force=True)
                active = utils.systemctl_wait_is_active_service(service, timeout=15)
            LOG.info("Service %s is active: %s" % (service, active))
        except Exception as ex:
            LOG.warning("Failed to restore the etcd binary. If the abort operation fails, "
                        "recovery will not be possible. Error was: [%s]" % (ex))
            recovery_possible = False

        while self._abort_attempt <= constants.AUTO_RECOVERY_COUNT:

            LOG.info("Trying kubernetes upgrade abort... Attempt %s of %s."
                    % (self._abort_attempt, constants.AUTO_RECOVERY_COUNT))

            try:
                if kubernetes.k8s_health_check(tries=3, try_sleep=1, log=False):
                    if not kubernetes.is_node_cordoned(self._host_name):
                        is_simplex = (self._system_mode ==
                                      constants.SYSTEM_MODE_SIMPLEX)
                        kubernetes.kube_drain_node_with_options(
                            self._host_name, disable_eviction=is_simplex)
                else:
                    if self._abort_attempt == 1:
                        raise exception.SysinvException("Kube-apiserver is not running."
                                                        "Cannot drain the node %s ."
                                                        % (self._host_name))
                    else:
                        LOG.warning("Kube-apisever is not running. This is likely because it was "
                                    "brought down in the previous attempt. Continuing...")

                self._prepare_for_abort_recovery()

                for service in [kubernetes.KUBE_ISOLCPU_PLUGIN_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBELET_SYSTEMD_SERVICE_NAME]:
                    self._mask_stop_service(service, runtime=True, now=True)

                self._containerd_operator.stop_all()

                LOG.info("All containerd pods and containers stopped successfully.")

                for service in [kubernetes.KUBE_CONTAINERD_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBE_DOCKER_SYSTEMD_SERVICE_NAME,
                                self._etcd_operator.service_name]:
                    self._mask_stop_service(service, runtime=True, now=True)

                restart_services_for_recovery = False

                self._etcd_operator.restore_etcd_snapshot()
                self._etcd_operator.update_etcd_symlink(restore_etcd_version)

                self.restore_backed_up_static_pod_manifests()

                back_to_kube_version = back_to_kube_version.strip('v')

                for link in [kubernetes.KUBERNETES_SYMLINKS_STAGE_1,
                             kubernetes.KUBERNETES_SYMLINKS_STAGE_2]:
                    self._update_kube_symlink(link, back_to_kube_version)

                self.restore_kubelet_config()

                kubernetes.enable_kubelet_garbage_collection()

                for service in [self._etcd_operator.service_name,
                                kubernetes.KUBE_DOCKER_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBE_CONTAINERD_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBELET_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBE_ISOLCPU_PLUGIN_SYSTEMD_SERVICE_NAME]:
                    self._unmask_start_service(service, runtime=True, now=True)

                # If abort fails after services are started above, call to _unmask_start_service
                # in the upgrade_abort_recovery method is ineffective. In this case, services rather
                # need to be restarted. This flag is indicative of whether services needs to be
                # started or restarted.
                restart_services_for_recovery = True

                k8s_health = kubernetes.k8s_wait_for_endpoints_health(quiet=True)
                if k8s_health:
                    LOG.info("All control plane pods are back, up and running")
                else:
                    raise exception.SysinvException(
                        "Kubernetes control plane pods not back after kubernetes abort procedure.")

                kubernetes.kube_uncordon_node(self._host_name)

                self._cleanup_backed_up_artifacts()

                abort = True

                break
            except Exception as ex:
                LOG.error("Kubernetes upgrade abort attempt %s of %s failed. Error: [%s]"
                        % (self._abort_attempt, constants.AUTO_RECOVERY_COUNT, ex))
                abort = False
                self._abort_attempt += 1

        # Do best effort to recover to the state just before abort was executed
        if not abort:
            try:
                if recovery_possible:
                    self.upgrade_abort_recovery(back_to_kube_version, restart_services_for_recovery)
                    recovery = True
                else:
                    raise exception.SysinvException("Version to recover kubernetes cluster is "
                                                    "unavailable. Recovery is not possible.")
            except Exception as ex:
                LOG.error(ex)
                recovery = False
        return abort, recovery

    def _recover_kubeconfig_files(self):
        """Recover admin.conf and super-admin.conf
        """
        try:
            if os.path.exists(kubernetes.KUBE_CONFIG_BACKUP_PATH):
                files = os.listdir(kubernetes.KUBE_CONFIG_BACKUP_PATH)
                if len(files) == 0:
                    raise exception.SysinvException("Kubeconfig files not found at %s"
                                                    % (kubernetes.KUBE_CONFIG_BACKUP_PATH))
            else:
                raise exception.SysinvException("Path %s does not exists where kubeconfig files "
                                                "were saved for the recovery purpose."
                                    % (kubernetes.KUBE_CONFIG_BACKUP_PATH))
            for file_name in files:
                source_file_path = os.path.join(kubernetes.KUBE_CONFIG_BACKUP_PATH, file_name)
                dest_file_path = os.path.join(kubernetes.KUBERNETES_CONF_DIR, file_name)
                shutil.move(source_file_path, dest_file_path)
                LOG.info("Kubernetes kubeconfig file recovered successfully from %s to %s."
                        % (source_file_path, dest_file_path))
        except Exception as ex:
            raise exception.SysinvException("Failed to recover kubeconfig files. "
                                            "Error: [%s]" % (ex))

    def _recover_static_pod_manifests(self):
        """Recover static pod manifests
        """
        try:
            if os.path.exists(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT):
                files = os.listdir(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT)
                if len(files) == 0:
                    raise exception.SysinvException("Saved static pod manifests not found at %s"
                                    % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT))
            else:
                raise exception.SysinvException("Path %s does not exists where static pod manifest "
                                                "were saved for recovery purpose."
                                    % (kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT))

            for file_name in files:
                src_path = os.path.join(kubernetes.KUBE_CONTROL_PLANE_STATIC_PODS_MANIFESTS_ABORT,
                                         file_name)
                dest_path = os.path.join(kubernetes.KUBE_CONTROL_PLANE_MANIFESTS_PATH, file_name)
                shutil.move(src_path, dest_path)
                LOG.info("Kubernetes static pod manifest %s recovered successfully to %s."
                            % (src_path, dest_path))
        except Exception as ex:
            raise exception.SysinvException("Failed to recover static pod manifests. "
                                            "Error: [%s]" % (ex))

    def upgrade_abort_recovery(
            self, recover_from_kube_version, restart_services):
        """Recover a failed abort attempt
        """
        try:

            LOG.info("Starting kubernetes upgrade abort recovery to version [%s]."
                     % (self.current_stage1_link_version))

            self._recover_kubeconfig_files()

            self._recover_static_pod_manifests()

            self._etcd_operator.recover_etcd()

            # Abort recovery should be done to the state at which abort was initiated.
            links = {
                kubernetes.KUBERNETES_SYMLINKS_STAGE_1: self.current_stage1_link_version,
                kubernetes.KUBERNETES_SYMLINKS_STAGE_2: self.current_stage2_link_version
            }

            for link, version in links.items():
                self._update_kube_symlink(link, version)

            kubernetes.enable_kubelet_garbage_collection()

            if restart_services:
                # Among etcd, docker, kubelet, containerd and isolcpu_plugin, only etcd
                # is managed by sm. Kubelet, containerd, docker and isolcpu_plugin are managed
                # by pmon, but docker is not actually restarted by the 'pmon-restart' command.
                # So restart docker using systemctl and restart rest using pmon-restart.
                self._etcd_operator.restart_etcd(force=True)
                utils.systemctl_restart_service(kubernetes.KUBE_DOCKER_SYSTEMD_SERVICE_NAME)
                # kubelet restart also restarts isolcpu_plugin using systemd dependency config.
                for service in [kubernetes.KUBE_CONTAINERD_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBELET_SYSTEMD_SERVICE_NAME]:
                    utils.pmon_restart_service(service)
            else:
                for service in [self._etcd_operator.service_name,
                                kubernetes.KUBE_DOCKER_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBE_CONTAINERD_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBELET_SYSTEMD_SERVICE_NAME,
                                kubernetes.KUBE_ISOLCPU_PLUGIN_SYSTEMD_SERVICE_NAME]:
                    self._unmask_start_service(service, runtime=True, now=True)

            k8s_health = kubernetes.k8s_wait_for_endpoints_health()
            if k8s_health:
                LOG.info("All control plane pods are back, up and running")
            else:
                raise exception.SysinvException("Kubernetes control plane pods not back after "
                                                "kubernetes abort recovery procedure.")

            kubernetes.kube_uncordon_node(self._host_name)

            self._cleanup_backed_up_artifacts()

        except Exception as ex:
            raise exception.SysinvException("Error performing kubernetes upgrade abort recovery: "
                                            "[%s]" % (ex))

    def wait_for_kube_upgrade_preflight_readiness(self):
        """Wait for kubeadm preflight preconditions before control-plane upgrade.

        Waits for the same conditions that kubeadm's own preflight checks
        validate (see upstream health.go CheckClusterHealth):
        1. Static pods healthy - kube-apiserver, kube-controller-manager,
           kube-scheduler, kubelet endpoints respond healthy
        2. ControlPlaneNodesReady - control-plane node is Ready

        Endpoints health is checked first because after a failed upgrade
        attempt the kube-apiserver may still be restarting (connection
        refused), making it impossible to query node status via the API.

        Note: kubeadm's CreateJob check is not replicated here. On simplex
        the node is cordoned so kubeadm skips it. On multi-node the other
        controller is always schedulable during this operation.

        This prevents failures during multi-hop upgrades (e.g., v1.32 ->
        v1.33 -> v1.34) where the kubelet may not have re-registered
        the node as Ready between upgrade hops, and also prevents retry
        failures when a previous attempt left the API server temporarily
        unavailable due to partial static pod restarts.

        :raises: SysinvException if preconditions not met within timeout
        """
        LOG.info("Preflight readiness: waiting for node '%s' "
                 "(timeout: %ds)..." % (self._host_name, PREFLIGHT_TIMEOUT))

        start_time = time.time()
        deadline = start_time + PREFLIGHT_TIMEOUT
        while time.time() < deadline:
            node_ready = False
            endpoints_healthy = False

            # Check 1: Static pods + kubelet healthy (uses existing utility)
            # This must be checked first because after a failed upgrade
            # attempt the kube-apiserver may be down, making the node
            # status query impossible (ECONNREFUSED).
            try:
                endpoints_healthy = kubernetes.k8s_wait_for_endpoints_health(
                    tries=1, try_sleep=1, timeout=5, quiet=True)
            except Exception as ex:
                LOG.warning("Preflight readiness: error checking endpoints "
                            "health: %s" % ex)

            # Check 2: ControlPlaneNodesReady (only if API is reachable)
            if endpoints_healthy:
                try:
                    node_status = \
                        self._kubernetes_operator.kube_get_node_status(
                            self._host_name)
                    if (node_status and node_status.status and
                            node_status.status.conditions):
                        for condition in node_status.status.conditions:
                            if (condition.type == 'Ready' and
                                    condition.status == 'True'):
                                node_ready = True
                                break
                except Exception as ex:
                    LOG.warning("Preflight readiness: error querying node "
                                "status for '%s': %s"
                                % (self._host_name, ex))

            if endpoints_healthy and node_ready:
                LOG.info("Preflight readiness: node '%s' passed all "
                         "checks." % self._host_name)
                return

            time.sleep(PREFLIGHT_INTERVAL)
            elapsed = int(time.time() - start_time)
            LOG.info("Preflight readiness: node '%s' not ready "
                     "(endpoints_healthy=%s, node_ready=%s). "
                     "Waited %d/%d seconds." %
                     (self._host_name, endpoints_healthy, node_ready,
                      elapsed, PREFLIGHT_TIMEOUT))

        raise exception.SysinvException(
            "Preflight readiness failed: node '%s' did not pass all "
            "checks within %d seconds." % (self._host_name, PREFLIGHT_TIMEOUT))

    def kubeadm_upgrade_apply(self, to_kube_version):
        """Runs kubeadm upgrade apply command on a controller host.

        The command "kubeadm upgrade apply" is used to upgrade first control plane
        node of the kubernetes cluster.

        :param: to_kube_version: kubernetes version string to be upgraded to.

        :raises: SysinvException in case of failure.
        """
        try:
            to_kube_version = to_kube_version.strip('v')

            LOG.info("Performing 'kubeadm upgrade apply' operation on host: [%s] ..."
                     % (self._host_name))

            cmd = [constants.KUBEADM_PATH_FORMAT_STR.format(kubeadm_ver=to_kube_version),
                   "--kubeconfig=%s" % (self._kubeconfig), '-v4', 'upgrade', 'apply',
                   to_kube_version, '--allow-experimental-upgrades',
                   '--allow-release-candidate-upgrades', '-y']

            utils.execute_and_watch(
                cmd, timeout=KUBEADM_UPGRADE_COMMAND_TIMEOUT, log_prefix="kubeadm-upgrade-apply")

            LOG.info("'kubeadm upgrade apply' operation successful on host: %s" % (self._host_name))

        except Exception as ex:
            raise exception.SysinvException("'kubeadm upgrade apply' operation failed "
                                            "with error: [%s]" % (ex))

    def _remove_older_kubelet_config_configmaps(self):
        """Remove all kubelet-config configmaps and just keep the latest one
        """
        try:
            configmaps = self._kubernetes_operator.kube_get_all_configmaps()
            kubelet_confs = [cm for cm in configmaps if 'kubelet-config' in cm.metadata.name]
            configmap_to_keep = max(kubelet_confs, key=attrgetter('metadata.creation_timestamp',
                                                                  'metadata.resource_version'))
            for cm in kubelet_confs:
                if cm.metadata.name != configmap_to_keep.metadata.name:
                    self._kubernetes_operator.kube_delete_config_map(
                        cm.metadata.name, kubernetes.NAMESPACE_KUBE_SYSTEM)
        except Exception as ex:
            raise exception.SysinvException("Failed to remove older kubelet-config configmaps with"
                                            " error: [%s]" % (ex))

    def _update_kube_proxy_service_account(self):
        """Update ImagePullSecrets field in kube-proxy in service account
        """
        try:
            patch_kube_proxy_sa = {
                "imagePullSecrets": [{"name": "registry-local-secret"}]
            }

            self._kubernetes_operator.kube_patch_service_account(
                "kube-proxy", kubernetes.NAMESPACE_KUBE_SYSTEM, body=patch_kube_proxy_sa)
            LOG.info("kube-proxy service account updated successfully.")
        except Exception as ex:
            raise exception.SysinvException("Failed to update image pull secrets in kube-proxy "
                                            "service account with error: [%s]" % (ex))

    def _update_coredns_service_account(self):
        """Update coredns service account labels and ImagePullSecrets
        """
        try:
            patch_coredns_sa = {
                "metadata": {
                    "labels": {
                        "kubernetes.io/cluster-service": "true",
                        "addonmanager.kubernetes.io/mode": "Reconcile"
                    }
                },
                "imagePullSecrets": [{
                    "name": "default-registry-key"
                }]
            }
            self._kubernetes_operator.kube_patch_service_account(
                "coredns", kubernetes.NAMESPACE_KUBE_SYSTEM, body=patch_coredns_sa)
            LOG.info("Coredns service account updated successfully.")
        except Exception as ex:
            raise exception.SysinvException("Failed to update coredns service account "
                                            "with error: [%s]" % (ex))

    def _update_coredns_deployment_with_rollout_restart(self):
        """Update and rollout restart coredns deployment
        """
        try:
            now = datetime.datetime.now()
            now_iso_format = now.isoformat("T") + "Z"
            patch_corens_deployment = {
                "spec": {
                    "template": {
                        "spec": {
                            "nodeSelector": {
                                "node-role.kubernetes.io/control-plane": ""
                            },
                            "affinity": {
                                "podAntiAffinity": {
                                    "requiredDuringSchedulingIgnoredDuringExecution": [{
                                        "labelSelector": {
                                            "matchExpressions": [{
                                                "key": "k8s-app",
                                                "operator": "In",
                                                "values": ["kube-dns"]
                                            }]
                                        },
                                        "topologyKey": "kubernetes.io/hostname"
                                    }]
                                }
                            }
                        },
                        'metadata': {
                            'annotations': {
                                'kubectl.kubernetes.io/restartedAt': now_iso_format
                            }
                        }
                    },
                }
            }

            if self._system_mode == constants.SYSTEM_MODE_SIMPLEX:
                patch_corens_deployment['spec'].update({"replicas": 1})

            self._kubernetes_operator.kube_patch_deployment(
                "coredns", kubernetes.NAMESPACE_KUBE_SYSTEM, body=patch_corens_deployment)
            LOG.info("Coredns deployment updated and rolllout restarted successfully.")
        except Exception as ex:
            raise exception.SysinvException("Failed to update coredns deployment with "
                                            "error: [%s]" % (ex))

    def _rollout_restart_kube_proxy_daemonset(self):
        """Rollout restart kube-proxy daemonset
        """
        try:
            now = datetime.datetime.now()
            now_iso_format = now.isoformat("T") + "Z"
            patch_kube_proxy_daemonset = {
                'spec': {
                    'template': {
                        'metadata': {
                            'annotations': {
                                'kubectl.kubernetes.io/restartedAt': now_iso_format
                            }
                        }
                    }
                }
            }

            self._kubernetes_operator.kube_patch_daemonset(
                "kube-proxy", kubernetes.NAMESPACE_KUBE_SYSTEM, body=patch_kube_proxy_daemonset)

            LOG.info("Kube-proxy deployment rollout restarted successfully.")

        except Exception as ex:
            raise exception.SysinvException("Failed to update coredns deployment with "
                                            "error: [%s]" % (ex))

    def _pin_unpin_control_plane_images(self, pin_images_version=None, unpin_images_version=None):
        """Pin and/or unpin static pod images of the specified kubernetes versions

        Following images are pinned/unpinned for versions specified
        - kube-apiserver
        - kube-controller-manager
        - kube-scheduler
        - pause

        If pin_images_version is specified, above images for the specified version are pinned
        If unpin_images_version is specified, above images for the specified version are unpinned
        If none of them is specified, no action is taken.
        pin_images_version and unpin_images_version must be different.

        :param: pin_images_version: version for which above images need to be pinned
        :param: unpin_images_version: version for which above images need to be unpinned
        :raises: SysinvException in case of error
        """
        try:
            if not pin_images_version and not unpin_images_version:
                raise exception.SysinvException("Kubernetes version not specified to pin or unpin "
                                                "control plane images. Nothing to do.")

            if pin_images_version == unpin_images_version:
                raise exception.SysinvException("Specified same kubernetes version: %s to pin and "
                                                "unpin images. Operation invalid."
                                                % (pin_images_version))

            def _pin_unpin_operation(operation, version):
                version = version.strip('v')
                images = kubernetes.get_k8s_images(version)
                target_images = [
                    images['kube-apiserver'],
                    images['kube-controller-manager'],
                    images['kube-scheduler'],
                    images['pause']
                ]

                for image in target_images:
                    image = f"{constants.DOCKER_REGISTRY_SERVER}/{image}"
                    operation(image)

            if pin_images_version:
                _pin_unpin_operation(containers.pin_ctr_image, pin_images_version)

            if unpin_images_version:
                _pin_unpin_operation(containers.unpin_ctr_image, unpin_images_version)

        except Exception as ex:
            raise exception.SysinvException("Failed to pin/unpin control plane images. "
                                            "Error: [%s]" % (ex))

    def upgrade_etcd(self, target_etcd_version):
        """Upgrade etcd binary version on this controller

        The etcd binary version on controller host is upgraded from the
        current version through each intermediate version up to the target
        version. At each binary upgrade step, etcd service is restarted,
        and we wait for etcd and Kubernetes services to be healthy.

        :param: target_etcd_version: target etcd binary version being upgraded to
        :return: True if successful, False otherwise
        """
        try:
            success = True

            # Determine etcd binary versions available for upgrade
            etcd_versions = self._etcd_operator.get_installed_etcd_versions()
            from_etcd_version = self._etcd_operator.get_etcd_version_from_symlink()

            # filter versions > from_etcd_version and <= target_etcd_version
            filter_versions = utils.filter_versions(etcd_versions,
                    from_etcd_version, target_etcd_version)
            if filter_versions:
                LOG.info("etcd binary upgrade from: %s through versions = %s"
                        % (from_etcd_version, filter_versions))
            else:
                LOG.info("etcd binary upgrade not required from: %s"
                        % (from_etcd_version))

            service = self._etcd_operator.service_name
            for to_etcd_version in filter_versions:
                try:
                    # Determine whether this controller has an active etcd.service,
                    # it will be 'inactive' on the standby.
                    active = utils.systemctl_is_active_service(service)

                    LOG.info("etcd binary upgrade to %s started on this %s controller"
                            % (to_etcd_version, 'active' if active else 'standby'))

                    self._etcd_operator.upgrade_etcd_binary(to_etcd_version)

                    LOG.info("etcd binary upgrade to version %s successful on this host."
                            % (to_etcd_version))

                    if active:
                        # This is active controller. Wait for the etcd.service to
                        # transition from 'activating' to 'active'.
                        active = utils.systemctl_wait_is_active_service(service, timeout=30)

                        # Wait for K8S health
                        if active:
                            k8s_health = kubernetes.k8s_wait_for_endpoints_health(quiet=True)
                            if k8s_health:
                                LOG.info("All control plane pods are back, up and running")
                                success = True

                                # The floating member shares the etcd binary.
                                floating = kubernetes.KUBE_ETCD_SYSTEMD_SERVICE_NAME
                                if (service != floating and
                                        utils.systemctl_is_active_service(floating)):
                                    utils.sm_restart_service(floating)
                                    if not (utils.systemctl_wait_is_active_service(
                                                floating, timeout=30) and
                                            kubernetes.k8s_wait_for_endpoints_health(
                                                quiet=True)):
                                        LOG.error("Floating etcd not healthy after "
                                                  "upgrade to %s" % (to_etcd_version))
                                        success = False
                                        break
                            else:
                                LOG.error("Kubernetes control plane pods not back after "
                                          "etcd upgrade procedure.")
                                success = False
                                break
                        else:
                            LOG.error("etcd service did not become active after upgrade. "
                                      "Kubernetes control plane unhealthy.")
                            success = False
                            break
                    else:
                        # This is standby controller, no need to wait.
                        LOG.info("etcd service is standby, no need to wait")
                        success = True
                except Exception as ex:
                    LOG.error("etcd upgrade to binary version %s failed "
                              "on this host. Error: [%s]" % (to_etcd_version, ex))
                    success = False
                    break

            if not success:
                LOG.error("etcd upgrade to binary version %s failed on this host."
                          % (target_etcd_version))

        except Exception as ex:
            LOG.error("etcd upgrade to binary version %s failed "
                      "on this host. Error: [%s]" % (target_etcd_version, ex))
            success = False

        return success

    def upgrade_control_plane(self, from_kube_version, to_kube_version, is_first_master):
        """Upgrade kubernetes control-plane components on this controller

        :param: from_kube_version: current kubernetes version
        :param: to_kube_version: kubernetes version being upgraded to
        :param: is_first_master: True if this is the first controller being upgraded else False
        """
        try:
            # Snapshot on-disk kubelet config before kubeadm rewrites it.
            kubernetes.backup_kubelet_config()

            if is_first_master:
                self.kubeadm_upgrade_apply(to_kube_version)
            else:
                self.kubeadm_upgrade_node(to_kube_version)

            if self._system_mode == constants.SYSTEM_MODE_SIMPLEX or not is_first_master:

                self._remove_older_kubelet_config_configmaps()

                self._update_coredns_service_account()

                self._update_kube_proxy_service_account()

                self._update_coredns_deployment_with_rollout_restart()

                self._rollout_restart_kube_proxy_daemonset()

            self._update_kube_symlink(kubernetes.KUBERNETES_SYMLINKS_STAGE_1, to_kube_version)

        except Exception as ex:
            raise exception.SysinvException("Error upgrading control plane components: %s" % (ex))

    def upgrade_kubelet(self, from_kube_version, to_kube_version, is_final_version):
        """Upgrade the kubernetes kubelet on this controller

        Upgrade kubelet on controller hosts.
        pause image pull, execution of command 'kubeadm upgrade node' and 'stage1' symlink update
        etc. operations are already done on controller nodes during previous stages of kubernetes
        upgrade.

        :param: from_kube_version: current kubernetes version
        :param: to_kube_version: kubernetes version being upgraded to
        :param: is_final_version: True if to_kube_version is the final version in the
                                  current kubernetes upgrade attempt else False
        """
        try:
            from_kube_version = from_kube_version.strip('v')
            to_kube_version = to_kube_version.strip('v')

            current_images = kubernetes.get_k8s_images(from_kube_version)
            current_pause_image = current_images['pause']

            target_images = kubernetes.get_k8s_images(to_kube_version)
            target_pause_image = target_images['pause']

            super().upgrade_kubelet(
                    from_kube_version, to_kube_version, current_pause_image, target_pause_image)

            # GC was disabled during image download to prevent undesirable image removal before
            # control plane and kubelet upgrade. Reenable if this is the final kubernetes version
            # in upgrade sequence.
            if is_final_version:
                kubernetes.enable_kubelet_garbage_collection()

            utils.pmon_restart_service(kubernetes.KUBELET_SYSTEMD_SERVICE_NAME)

        except Exception as ex:
            raise exception.SysinvException("Error upgrading kubelet: [%s]. " % (ex))
