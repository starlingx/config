# vim: tabstop=4 shiftwidth=4 softtabstop=4
# coding=utf-8

# Copyright 2013 Hewlett-Packard Development Company, L.P.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.
#
# Copyright (c) 2013-2026 Wind River Systems, Inc.
#

"""
Client side of the conductor RPC API.
"""

from oslo_log import log
from sysinv.common import constants
from sysinv.objects import base as objects_base
import sysinv.openstack.common.rpc.proxy

LOG = log.getLogger(__name__)

MANAGER_TOPIC = 'sysinv.conductor_manager'
RPC_TIMEOUT = 300


class ConductorAPI(sysinv.openstack.common.rpc.proxy.RpcProxy):
    """Client side of the conductor RPC API.

    API version history:

        1.0 - Initial version.
        1.1 - Used for R5
    """

    RPC_API_VERSION = '1.1'

    def __init__(self, topic=None):
        if topic is None:
            topic = MANAGER_TOPIC

        super(ConductorAPI, self).__init__(
            topic=topic,
            serializer=objects_base.SysinvObjectSerializer(),
            default_version='1.0',
            version_cap=self.RPC_API_VERSION)

    def handle_dhcp_lease(self, context, tags, mac, ip_address, cid=None):
        """Synchronously, have a conductor handle a DHCP lease update.

        Handling depends on the interface:
        - management interface: creates an ihost

        :param context: request context.
        :param tags: specifies the interface type (mgmt)
        :param mac: MAC for the lease
        :param ip_address: IP address for the lease
        :param cid: Client ID for the lease
        """
        return self.call(context,
                         self.make_msg('handle_dhcp_lease',
                                       tags=tags,
                                       mac=mac,
                                       ip_address=ip_address,
                                       cid=cid))

    def create_ihost(self, context, values):
        """Synchronously, have a conductor create an ihost.

        Create an ihost in the database and return an object.

        :param context: request context.
        :param values: dictionary with initial values for new ihost object
        :returns: created ihost object, including all fields.
        """
        return self.call(context,
                         self.make_msg('create_ihost',
                                       values=values))

    def update_ihost(self, context, ihost_obj):
        """Synchronously, have a conductor update the ihosts's information.

        Update the ihost's information in the database and return an object.

        :param context: request context.
        :param ihost_obj: a changed (but not saved) ihost object.
        :returns: updated ihost object, including all fields.
        """
        return self.call(context,
                         self.make_msg('update_ihost',
                                       ihost_obj=ihost_obj))

    def configure_ihost(self, context, host,
                        do_worker_apply=False):
        """Synchronously, have a conductor configure an ihost.

        Does the following tasks:
        - Update puppet hiera configuration files for the ihost.
        - Add (or update) a host entry in the dnsmasq.conf file.
        - Set up PXE configuration to run installer

        :param context: request context.
        :param host: an ihost object.
        :param do_worker_apply: apply the newly created worker manifests.
        """
        return self.call(context,
                         self.make_msg('configure_ihost',
                                       host=host,
                                       do_worker_apply=do_worker_apply),
                         timeout=RPC_TIMEOUT)

    def remove_host_config(self, context, host_uuid):
        """Synchronously, have a conductor remove configuration for a host.

        Does the following tasks:
        - Remove the hiera config files for the host.

        :param context: request context.
        :param host_uuid: uuid of the host.
        """
        return self.call(context,
                         self.make_msg('remove_host_config',
                                       host_uuid=host_uuid))

    def unconfigure_ihost(self, context, ihost_obj):
        """Synchronously, have a conductor unconfigure an ihost.

        Does the following tasks:
        - Remove hiera config files for the ihost.
        - Remove the host entry from the dnsmasq.conf file.
        - Remove the PXE configuration

        :param context: request context.
        :param ihost_obj: an ihost object.
        """
        return self.call(context,
                         self.make_msg('unconfigure_ihost',
                                       ihost_obj=ihost_obj))

    def create_controller_filesystems(self, context, rootfs_device):
        """Synchronously, create the controller file systems.

        Does the following tasks:
        - queries OS for root disk size
        - creates the controller file systems.
        - queries system to get region info for img_conversion_size setup.


        :param context: request context..
        :param rootfs_device: the root disk device
        """
        return self.call(context,
                         self.make_msg('create_controller_filesystems',
                                       rootfs_device=rootfs_device))

    def create_host_filesystems(self, context, ihost_uuid, fs_dict_array):
        """Create or update the filesystem for an ihost with the supplied
        data.

        This method allows records for a filesystem for ihost to be
        created, or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param fs_dict_array: initial values for the filesystems
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('create_host_filesystems',
                                       ihost_uuid=ihost_uuid,
                                       fs_dict_array=fs_dict_array))

    def get_isystem(self, context):
        """Return isystem object

        This method returns a isystem object

        :returns: isystem object, including all fields
        """
        return self.call(context, self.make_msg('get_isystem',))

    def get_iuser(self, context):
        """Return iuser object

        This method returns an iuser object

        :returns: iuser object, including all field
        """
        return self.call(context, self.make_msg('get_iuser',))

    def get_ihost_by_macs(self, context, ihost_macs):
        """Finds ihost db entry based upon the mac list

        This method returns an ihost if it matches a mac

        :param context: an admin context
        :param ihost_macs: list of mac addresses
        :returns: ihost object, including all fields and mgmt address.
        """

        return self.call(context,
                         self.make_msg('get_ihost_by_macs',
                                       ihost_macs=ihost_macs))

    def get_ihost_by_hostname(self, context, ihost_hostname):
        """Finds ihost db entry based upon the ihost hostname

        This method returns an ihost if it matches the
        hostname.

        :param context: an admin context
        :param ihost_hostname: ihost hostname
        :returns: ihost object, including all fields.
        """

        return self.call(context,
                         self.make_msg('get_ihost_by_hostname',
                                       ihost_hostname=ihost_hostname))

    def get_address_by_host_networktype(self, context, name, networktype):
        """Finds ihost db entry based upon the ihost hostname

        This method returns an ihost if it matches the
        hostname.

        :param context: an admin context
        :param name: ihost hostname
        :param networktype: network type
        :returns: ihost object, including all fields.
        """

        return self.call(context,
                         self.make_msg('get_address_by_host_networktype',
                                       name=name,
                                       networktype=networktype))

    def iport_update_by_ihost(self, context,
                              ihost_uuid, inic_dict_array):
        """Create iports for an ihost with the supplied data.

        This method allows records for iports for ihost to be created.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param inic_dict_array: initial values for iport objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('iport_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       inic_dict_array=inic_dict_array))

    def lldp_agent_update_by_host(self, context,
                                  host_uuid, agent_dict_array):
        """Create lldp_agents for an ihost with the supplied data.

        This method allows records for lldp_agents for a host to be created.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param agent_dict_array: initial values for lldp_agent objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('lldp_agent_update_by_host',
                                       host_uuid=host_uuid,
                                       agent_dict_array=agent_dict_array))

    def lldp_neighbour_update_by_host(self, context,
                                      host_uuid, neighbour_dict_array):
        """Create lldp_neighbours for an ihost with the supplied data.

        This method allows records for lldp_neighbours for a host to be
        created.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param neighbour_dict_array: initial values for lldp_neighbour objects
        :returns: pass or fail
        """

        return self.call(
            context,
            self.make_msg('lldp_neighbour_update_by_host',
                          host_uuid=host_uuid,
                          neighbour_dict_array=neighbour_dict_array))

    def pci_device_update_by_host(self, context,
                                  host_uuid, pci_device_dict_array,
                                  cleanup_stale=False):
        """Create pci_devices for an ihost with the supplied data.

        This method allows records for pci_devices for ihost to be created.

        :param context: an admin context
        :param host_uuid: ihost uuid unique id
        :param pci_device_dict_array: initial values for device objects
        :param cleanup_stale: Do we want to clean up stale device entries
        :returns: pass or fail
        """
        try:
            return self.call(
                context,
                self.make_msg('pci_device_update_by_host',
                              host_uuid=host_uuid,
                              pci_device_dict_array=pci_device_dict_array,
                              cleanup_stale=cleanup_stale))
        except TypeError as exc:
            # Handle talking to sysinv-conductor that doesn't understand
            # the cleanup_stale parameter.
            exc = repr(exc)
            if "unexpected keyword argument" in exc and "cleanup_stale" in exc:
                LOG.info("retrying without cleanup_stale")
                return self.call(
                    context,
                    self.make_msg('pci_device_update_by_host',
                                  host_uuid=host_uuid,
                                  pci_device_dict_array=pci_device_dict_array))
            else:
                raise

    def inumas_update_by_ihost(self, context,
                               ihost_uuid, inuma_dict_array):
        """Create inumas for an ihost with the supplied data.

        This method allows records for inumas for ihost to be created.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param inuma_dict_array: initial values for inuma objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('inumas_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       inuma_dict_array=inuma_dict_array))

    def icpus_update_by_ihost(self, context,
                              ihost_uuid, icpu_dict_array,
                              force_grub_update,
                              ):
        """Create cpus for an ihost with the supplied data.

        This method allows records for cpus for ihost to be created.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param icpu_dict_array: initial values for cpu objects
        :param force_grub_update: bool value to force grub update
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('icpus_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       icpu_dict_array=icpu_dict_array,
                                       force_grub_update=force_grub_update),
                         timeout=120)

    def imemory_update_by_ihost(self, context,
                                ihost_uuid, imemory_dict_array,
                                force_update=False):
        """Create or update memory for an ihost with the supplied data.

        This method allows records for memory for ihost to be created,
        or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param imemory_dict_array: initial values for memory objects
        :param force_update: force a memory update
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('imemory_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       imemory_dict_array=imemory_dict_array,
                                       force_update=force_update))

    def idisk_update_by_ihost(self, context,
                              ihost_uuid, idisk_dict_array):
        """Create or update disk for an ihost with the supplied data.

        This method allows records for disk for ihost to be created,
        or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param idisk_dict_array: initial values for disk objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('idisk_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       idisk_dict_array=idisk_dict_array))

    def ilvg_update_by_ihost(self, context,
                             ihost_uuid, ilvg_dict_array):
        """Create or update local volume group for an ihost with the supplied
        data.

        This method allows records for a local volume group for ihost to be
        created, or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param ilvg_dict_array: initial values for local volume group objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('ilvg_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       ilvg_dict_array=ilvg_dict_array))

    def ipv_update_by_ihost(self, context,
                            ihost_uuid, ipv_dict_array):
        """Create or update physical volume for an ihost with the supplied
        data.

        This method allows records for a physical volume for ihost to be
        created, or updated.

        R5 - Moved to version 1.1 as partition schema is no longer applicable
        to R4

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param ipv_dict_array: initial values for physical volume objects
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('ipv_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       ipv_dict_array=ipv_dict_array),
                         version='1.1')

    def ipartition_update_by_ihost(self, context,
                                   ihost_uuid, ipart_dict_array, first_report=False):

        """Create or update partitions for an ihost with the supplied data.

        This method allows records for a host's partition to be created or
        updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param ipart_dict_array: initial values for partition objects
        :param first_report: first report from agent
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('ipartition_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       ipart_dict_array=ipart_dict_array,
                                       first_report=first_report))

    def hostfs_update_by_ihost(self, context, ihost_uuid, hostfs_dict_array):
        """Create or update the filesystem for an ihost with the supplied
        data.

        This method allows records for a host filesystem for ihost
        to be created, or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param hostfs_dict_array: initial values for the filesystems
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('hostfs_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       hostfs_dict_array=hostfs_dict_array))

    def update_partition_config(self, context, partition):
        """Asynchronously, have a conductor configure the physical volume
        partitions.

        :param context: request context.
        :param partition: dict with partition details.
        """
        LOG.debug("ConductorApi.update_partition_config: sending"
                  " partition to conductor")
        return self.cast(context, self.make_msg('update_partition_config',
                                                partition=partition))

    def iplatform_update_by_ihost(self, context,
                                  ihost_uuid, imsg_dict):
        """Create or update memory for an ihost with the supplied data.

        This method allows records for memory for ihost to be created,
        or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param imsg_dict: inventory message dict
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('iplatform_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       imsg_dict=imsg_dict))

    def upgrade_ihost(self, context, host, load):
        """Synchronously, have a conductor upgrade a host.

        Does the following tasks:
        - Update the pxelinux.cfg file.

        :param context: request context.
        :param host: an ihost object.
        :param load: a load object.
        """
        return self.call(context,
                         self.make_msg('upgrade_ihost_pxe_config', host=host, load=load))

    def configure_isystemname(self, context, systemname):
        """Synchronously, have a conductor configure the system name.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each update their /etc/platform/motd.system

        :param context: request context.
        :param systemname: the systemname
        """
        LOG.debug("ConductorApi.configure_isystemname: sending"
                  " systemname to conductor")
        return self.call(context,
                         self.make_msg('configure_isystemname',
                                       systemname=systemname))

    def configure_system_https(self, context):
        """Synchronously, have a conductor configure the system https/http
        configuration.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the https/http selected  manifests

        :param context: request context.
        """
        LOG.debug("ConductorApi.configure_system_https/http: sending"
                  " configure_system_https to conductor")
        return self.call(context, self.make_msg('configure_system_https'))

    def configure_system_timezone(self, context, timeout=None):
        """Synchronously, have a conductor configure the system timezone.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the timezone manifest

        :param context: request context.
        :param timeout: rpc call timeout in seconds
        """
        LOG.debug("ConductorApi.configure_system_timezone: sending"
                  " system_timezone to conductor")
        return self.call(context, self.make_msg('configure_system_timezone'),
                         timeout=timeout)

    def delete_flag_file(self, context, flag_file):
        """Synchronously, have a conductor delete a flag file.

        :param context: request context
        :param flag_file: path to the flag file
        """
        LOG.debug("ConductorApi.delete_flag_file: sending"
                  " delete_flag_file(%s) to conductor" % flag_file)
        return self.call(context,
                         self.make_msg('delete_flag_file',
                                       flag_file=flag_file))

    def update_route_config(self, context, host_id):
        """Synchronously, have a conductor configure static route.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the route manifest

        :param context: request context.
        :param host_id: the host id
        """
        LOG.debug("ConductorApi.update_route_config: sending "
                  " update_route_config to conductor for "
                  "host_id(%s)" % host_id)
        return self.call(context, self.make_msg('update_route_config',
                                                host_id=host_id))

    def update_sriov_config(self, context, host_uuid):
        """Synchronously, have a conductor configure sriov config.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the network manifest

        :param context: request context.
        :param host_uuid: the host unique uuid
        """
        LOG.debug("ConductorApi.update_sriov_config: sending "
                  "update_sriov_config to conductor")
        return self.call(context, self.make_msg('update_sriov_config',
                                                host_uuid=host_uuid))

    def update_sriov_vf_config(self, context, host_uuid):
        """Synchronously, have a conductor configure sriov vf config.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the network manifest

        :param context: request context.
        :param host_uuid: the host unique uuid
        """
        LOG.debug("ConductorApi.update_sriov_vf_config: sending "
                  "update_sriov_vf_config to conductor")
        return self.call(context, self.make_msg('update_sriov_vf_config',
                                                host_uuid=host_uuid))

    def update_pcidp_config(self, context, host_uuid):
        """Synchronously, have a conductor configure pcidp config.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who, upon receipt with matching host_uuid, applies the pcidp manifest

        :param context: request context.
        :param host_uuid: the host unique uuid
        """
        LOG.debug("ConductorApi.update_pcidp_config: sending "
                  "update_pcidp_config to conductor")
        return self.call(context,
                         self.make_msg('update_pcidp_config',
                                        host_uuid=host_uuid),
                         timeout=RPC_TIMEOUT)

    def update_platform_ratelimit_config(self, context, host_uuid):
        """Synchronously, have a conductor configure platform ratelimit.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the network manifest

        :param context: request context.
        :param host_uuid: the host unique uuid
        """
        LOG.debug("ConductorApi.update_platform_ratelimit_config: sending "
                  "update_platform_ratelimit_config to conductor")
        return self.call(context, self.make_msg('update_platform_ratelimit_config',
                                                host_uuid=host_uuid))

    def update_distributed_cloud_role(self, context):
        """Synchronously, have a conductor configure the distributed cloud
           role of the system.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the config manifest

        :param context: request context.
        """
        LOG.debug("ConductorApi.update_distributed_cloud_role: sending"
                  " distributed_cloud_role to conductor")
        return self.call(context, self.make_msg('update_distributed_cloud_role'))

    def subfunctions_update_by_ihost(self, context, ihost_uuid, subfunctions):
        """Create or update local volume group for an ihost with the supplied
        data.

        This method allows records for a local volume group for ihost to be
        created, or updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param subfunctions: subfunctions of the host
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('subfunctions_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       subfunctions=subfunctions))

    def unconfigure_osd_istor(self, context, istor_obj):
        """Synchronously, have a conductor unconfigure an istor.

        Does the following tasks:
        - Removes the OSD from the crush map.
        - Deletes the OSD's auth key.
        - Deletes the OSD.

        :param context: request context.
        :param istor_obj: an istor object.
        """
        return self.call(context,
                         self.make_msg('unconfigure_osd_istor',
                                       istor_obj=istor_obj))

    def get_ceph_tier_size(self, context, tier_name):
        """Get the size of a storage tier in the ceph cluster.

        :param context: request context.
        :param tier_name: name of the storage tier of interest.
        :returns: integer size in GB.
        """
        return self.call(context,
                         self.make_msg('get_ceph_tier_size',
                                       tier_name=tier_name))

    def get_ceph_pools_df_stats(self, context):
        """Get the usage information for the ceph pools.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('get_ceph_pools_df_stats'))

    def update_dns_config(self, context):
        """Synchronously, have the conductor update the DNS configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_dns_config'))

    def update_clock_synchronization_config(self, context, host):
        """Synchronously, have the conductor update the
        clock_synchronization configuration of a host.

        :param context: request context.
        :param host: the host to be modified.
        """
        return self.call(context,
                         self.make_msg('update_clock_synchronization_config',
                                       host=host))

    def update_ntp_config(self, context):
        """Synchronously, have the conductor update the NTP configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_ntp_config'))

    def update_ptp_instances_config(self, context):
        """Synchronously, have the conductor update PTP instance(s).

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_ptp_instances_config'))

    def update_system_mode_config(self, context):
        """Synchronously, have the conductor update the system mode
        configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_system_mode_config'))

    def update_security_feature_config(self, context):
        """Synchronously, have the conductor update the security_feature
        configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_security_feature_config'))

    def initialize_oam_config(self, context, host):
        """Synchronously, have the conductor create an OAM configuration.

        :param context: request context.
        :param host: an ihost object.
        """
        return self.call(context, self.make_msg('initialize_oam_config', host=host))

    def update_oam_config(self, context):
        """Synchronously, have the conductor update the OAM network configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_oam_config'))

    def update_kubernetes_dual_stack_config(self, context, family, disable=False):
        """Synchronously, have the conductor update the Dual-Stack config in kubernetes.

        :param context: request context.
        :param family:  IP address family.
        :param disable: type of operation.
        """
        return self.call(context, self.make_msg('update_kubernetes_dual_stack_config',
                                                family=family, disable=disable),
                         timeout=RPC_TIMEOUT)

    def update_mgmt_config(self, context):
        """Synchronously, have the conductor update the Management network configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_mgmt_config'))

    def update_mgmt_secondary_pool_config(self, context, family, disable=False):
        """Synchronously, have the conductor update the management secondary pool config.

        :param context: request context.
        :param family:  IP address family.
        :param disable: type of operation.
        """
        return self.call(context, self.make_msg('update_mgmt_secondary_pool_config',
                                                family=family, disable=disable))

    def update_storage_net_config(self, context):
        """Synchronously, have the conductor update the storage network.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_storage_net_config'))

    def update_user_config(self, context, host_uuids=None):
        """Synchronously, have the conductor update the user configuration.

        :param context: request context.
        :param host_uuids: list of host_uuids to run user puppet manifest
        """
        return self.call(
            context,
            self.make_msg('update_user_config', host_uuids=host_uuids)
        )

    def update_controller_rollback_flag(self, context):
        """Synchronously, have a conductor update controller rollback flag

        :param context: request context
         """
        return self.call(context,
                         self.make_msg('update_controller_rollback_flag'))

    def update_controller_upgrade_flag(self, context):
        """Synchronously, have a conductor update controller upgrade flag

        :param context: request context
         """
        return self.call(context,
                         self.make_msg('update_controller_upgrade_flag'))

    def update_storage_config(self, context, update_storage=False,
                              reinstall_required=False, reboot_required=True,
                              filesystem_list=None, sm_reconfig=False):
        """Synchronously, have the conductor update the storage configuration.

        :param context: request context.
        """
        return self.call(
            context, self.make_msg(
                'update_storage_config',
                update_storage=update_storage,
                reinstall_required=reinstall_required,
                reboot_required=reboot_required,
                filesystem_list=filesystem_list,
                sm_reconfig=sm_reconfig
            )
        )

    def update_admin_config(self, context, host, disable=False):
        """Synchronously, have the conductor update the admin configuration.

        :param context: request context.
        :param host: the host to update the admin network config on.
        :param disable: disable the admin network config on the given host.
        """
        return self.call(context, self.make_msg(
            'update_admin_config',
            host=host,
            disable=disable))

    def set_mgmt_network_reconfig_flag(self, context):
        """Synchronously, have the conductor update the mgmt network reconfig flag.
        :param context: request context.
        """
        return self.call(context, self.make_msg(
            'set_mgmt_network_reconfig_flag'))

    def update_interface_channel_config(self, context, host_uuid, ifclass):
        """Synchronously, have a conductor configure interface channels.

        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who each apply the network manifest

        :param context: request context.
        :param host_uuid: the host unique uuid
        :param ifclass: ifclass of the interface whose channels changed
        """
        LOG.debug("ConductorApi.update_interface_channel_config: sending "
                  "update_interface_channel_config to conductor")
        return self.call(context, self.make_msg('update_interface_channel_config',
                                                host_uuid=host_uuid,
                                                ifclass=ifclass))

    def update_host_filesystem_config(self, context,
                                      host=None,
                                      filesystem_list=None):
        """Synchronously, have the conductor update the host's filesystem.

        :param context: request context.
        :param host: the host to update the filesystems on.
        :param filesystem_list: list of host filesystems.
        """
        return self.call(
            context, self.make_msg(
                'update_host_filesystem_config',
                host=host,
                filesystem_list=filesystem_list
            )
        )

    def update_lvm_config(self, context):
        """Synchronously, have the conductor update the LVM configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_lvm_config'))

    def create_lvm_csi(self, context, host_uuid, pv, lvg_lvm_type):
        """Create a LVM Volume Group for CSI-Provisioning usage.

        :param context: request context.
        """
        return self.call(
            context,
            self.make_msg('create_lvm_csi', host_uuid=host_uuid, pv=pv,
                          lvg_lvm_type=lvg_lvm_type)
        )

    def update_lvm_storage_flag(self, context):
        """Update OS LVM Storage Backend Flag.

        :param context: request context.
        """
        return self.call(
            context,
            self.make_msg('update_lvm_storage_flag')
        )

    def delete_lvm_csi_lvg_pv(self, context, host_uuid, lvg, pv):
        """Delete a LVM Volume Group for CSI-Provisioning usage.

        :param context: request context.
        """
        return self.call(
            context,
            self.make_msg('delete_lvm_csi_lvg_pv', host_uuid=host_uuid,
                          lvg=lvg, pv=pv)
        )

    def update_cgts_vg_lvm_csi_capabilities(self, context, host_uuid, vg_uuid,
                                            resizing=False):
        """Update CGTS-VG capabilities for LVM-CSI."""

        return self.call(
            context,
            self.make_msg('update_cgts_vg_lvm_csi_capabilities',
                          host_uuid=host_uuid,
                          vg_uuid=vg_uuid,
                          resizing=resizing)
        )

    def update_ceph_base_config(self, context, personalities):
        """Synchronously, have the conductor update the configuration
        for monitors and ceph.conf.

        :param context: request context.
        :param personalities: list of host personalities.
        """
        return self.call(
            context, self.make_msg(
                'update_ceph_base_config',
                personalities=personalities
            )
        )

    def update_ceph_osd_config(self, context, host, stor_uuid, runtime_manifests):
        """Synchronously, have the conductor update the configuration
        for an OSD.

        :param context: request context.
        :param host: a host to update OSDs on.
        :param stor_uuid: uuid of a storage device
        :param runtime_manifests: True if puppet manifests are to be applied at
               runtime.
        """
        return self.call(
            context, self.make_msg(
                'update_ceph_osd_config',
                host=host,
                stor_uuid=stor_uuid,
                runtime_manifests=runtime_manifests
            )
        )

    def update_drbd_config(self, context):
        """Synchronously, have the conductor update the drbd configuration.

        :param context: request context.
        """
        return self.call(context, self.make_msg('update_drbd_config'))

    def update_remotelogging_config(self, context, timeout=None):
        """Synchronously, have the conductor update the remotelogging
        configuration.

        :param context: request context.
        :param ihost_uuid: ihost uuid unique id
        """
        return self.call(context,
                         self.make_msg('update_remotelogging_config'), timeout=timeout)

    def docker_registry_image_list(self, context, filter_out_untagged):
        """Synchronously, request a list of images from Docker Registry API

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('docker_registry_image_list',
                                       filter_out_untagged=filter_out_untagged))

    def docker_registry_image_tags(self, context, image_name):
        """Synchronously, request a list of tags from Docker Registry API for a given image

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('docker_registry_image_tags', image_name=image_name))

    def docker_registry_image_delete(self, context, image_name_and_tag):
        """Synchronously, delete the given image tag from the local docker registry

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('docker_registry_image_delete',
                                       image_name_and_tag=image_name_and_tag))

    def docker_registry_garbage_collect(self, context):
        """Asynchronously, run the docker registry garbage collector

        :param context: request context.
        """
        return self.cast(context,
                         self.make_msg('docker_registry_garbage_collect'))

    def docker_get_apps_images(self, context):
        """Synchronously, request a dictionary of all apps and associated images for all apps.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('docker_get_apps_images'))

    def update_lvm_cinder_config(self, context):
        """Synchronously, have the conductor update Cinder LVM on a controller.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_lvm_cinder_config'))

    def update_install_uuid(self, context, host_uuid, install_uuid):
        """Synchronously, have an agent update install_uuid on
           a host.

        :param context: request context.
        :parm host_uuid: host uuid to update the install_uuid
        :parm install_uuid: install_uuid
        """
        return self.call(context,
                         self.make_msg('update_install_uuid',
                                       host_uuid=host_uuid,
                                       install_uuid=install_uuid))

    def update_ceph_config(self, context, sb_uuid, services):
        """Synchronously, have the conductor update Ceph on a controller

        :param context: request context
        :param sb_uuid: uuid of the storage backed to apply the ceph config
        :param services: list of services using Ceph.
        """
        return self.call(context,
                         self.make_msg('update_ceph_config',
                                       sb_uuid=sb_uuid,
                                       services=services))

    def update_ceph_external_config(self, context, sb_uuid, services):
        """Synchronously, have the conductor update External Ceph on a controller

        :param context: request context
        :param sb_uuid: uuid of the storage backed to apply the external ceph config
        :param services: list of services using Ceph.
        """
        return self.call(context,
                         self.make_msg('update_ceph_external_config',
                                       sb_uuid=sb_uuid,
                                       services=services))

    def update_ceph_rook_config(self, context):
        """Synchronously, have the conductor update Rook Ceph on all k8s hosts"

        :param context: request context

        """
        return self.call(context,
                         self.make_msg('update_ceph_rook_config'))

    def update_external_cinder_config(self, context):
        """Synchronously, have the conductor update Cinder Exernal(shared)
           on a controller.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_external_cinder_config'))

    def get_k8s_namespaces(self, context):
        """Synchronously, get Kubernetes namespaces

        :returns: list of namespaces
        """
        return self.call(context,
                         self.make_msg('get_k8s_namespaces'))

    def report_config_status(self, context, iconfig,
                             status, error=None):
        """ Callback from Sysinv Agent on manifest apply success or failure

        Finalize configuration after manifest apply successfully or perform
        cleanup, log errors and raise alarms in case of failures.

        :param context: request context
        :param iconfig: configuration context
        :param status: operation status
        :param error: serialized exception as a dict of type:
                error = {
                        'class': str(ex.__class__.__name__),
                        'module': str(ex.__class__.__module__),
                        'message': six.text_type(ex),
                        'tb': traceback.format_exception(*ex),
                        'args': ex.args,
                        'kwargs': ex.kwargs
                        }

        The iconfig context is expected to contain a valid REPORT_TOPIC key,
        so that we can correctly identify the set of manifests executed.
        """
        return self.call(context,
                         self.make_msg('report_config_status',
                                       iconfig=iconfig,
                                       status=status,
                                       error=error))

    def update_grub_config(self, context, host_uuid, force=False,
                           cpu_driven=True):
        """Synchronously, have the conductor update the grub
        configuration.

        :param context: request context.
        :param host_uuid: host unique uuid
        :param force: whether force an update
        :param cpu_driven: whether this request originates from a
            cpu-driven path. Callers that are not about cpu allocation at
            all (e.g. label.py's nohz_full / power-management labels) must
            pass False, so the redundant-enqueue guard, which is keyed on
            the host's cpu updated_at, never suppresses their request.
        """
        return self.call(context, self.make_msg('update_grub_config',
                                                host_uuid=host_uuid,
                                                force_grub_update=force,
                                                cpu_driven=cpu_driven))

    def iconfig_update_by_ihost(self, context,
                                ihost_uuid, imsg_dict):
        """Create or update iconfig for an ihost with the supplied data.

        This method allows records for iconfig for ihost to be updated.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param imsg_dict: inventory message dict
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('iconfig_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       imsg_dict=imsg_dict))

    def initial_inventory_completed(self, context, host_uuid):
        """Notify of initial inventory completion for a host.

        :param context: an admin context
        :param host_uuid: host unique id
        """

        return self.call(context,
                         self.make_msg('initial_inventory_completed',
                                       host_uuid=host_uuid,
                                       ))

    def mgmt_ip_set_by_ihost(self,
                             context,
                             ihost_uuid,
                             interface_id,
                             mgmt_ip):
        """Call sysinv to update host mgmt_ip (removes previous entry if
           necessary)

        :param context: an admin context
        :param ihost_uuid: ihost uuid
        :param interface_id: interface id value
        :param mgmt_ip: mgmt_ip
        :returns: Address
        """

        return self.call(context,
                         self.make_msg('mgmt_ip_set_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       interface_id=interface_id,
                                       mgmt_ip=mgmt_ip))

    def is_virtual_system_config(self, context):
        """
        Gets the virtual system config from service parameter
        """
        return self.call(context,
                         self.make_msg('is_virtual_system_config'))

    def ilvg_get_nova_ilvg_by_ihost(self,
                                    context,
                                    ihost_uuid):
        """
        Gets the nova ilvg by ihost.

        returns the nova ilvg if added to the host else returns empty
        list

        """

        ilvgs = self.call(context,
                          self.make_msg('ilvg_get_nova_ilvg_by_ihost',
                                        ihost_uuid=ihost_uuid))

        return ilvgs

    def get_platform_interfaces(self, context, ihost_id):
        """Synchronously, have a agent collect platform interfaces for this
           ihost.

        Gets the mgmt interface names and numa node

        :param context: request context.
        :param ihost_id: id of this host
        :returns: a list of interfaces and their associated numa nodes.
        """
        return self.call(context,
                         self.make_msg('platform_interfaces',
                                       ihost_id=ihost_id))

    def ibm_deprovision_by_ihost(self, context, ihost_uuid, ibm_msg_dict):
        """Update ihost upon notification of board management controller
           deprovisioning.

        This method also allows a dictionary of values to be passed in to
        affort additional controls, if and as needed.

        :param context: an admin context
        :param ihost_uuid: ihost uuid unique id
        :param ibm_msg_dict: values for additional controls or changes
        :returns: pass or fail
        """

        return self.call(context,
                         self.make_msg('ibm_deprovision_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       ibm_msg_dict=ibm_msg_dict))

    def configure_ttys_dcd(self, context, uuid, ttys_dcd):
        """
        (TODO) Deprecate when supported from upgrade releases for tty_dcd
        have all been migrated to puppet.

        Reason: moving serial console configuration from agent audit
        to puppet discards the necessity of polling the host tty_dcd
        attribute in sysinv database through conductor API. (LP-1978009)

        Synchronously, have a conductor configure the dcd.
        Does the following tasks:
        - sends a message to conductor
        - who sends a message to all inventory agents
        - who has the uuid updates dcd
        :param context: request context.
        :param uuid: the host uuid
        :param ttys_dcd: the flag to enable/disable dcd
        """
        LOG.debug("ConductorApi.configure_ttys_dcd: sending (%s %s) to "
                  "conductor" % (uuid, ttys_dcd))
        return self.call(context,
                         self.make_msg('configure_ttys_dcd',
                                       uuid=uuid, ttys_dcd=ttys_dcd))

    def get_host_ttys_dcd(self, context, ihost_id):
        """
        (TODO) Deprecate when supported from upgrade releases for tty_dcd
        have all been migrated to puppet.

        Reason: moving serial console configuration from agent audit
        to puppet discards the necessity of polling the host tty_dcd
        attribute in sysinv database through conductor API. (LP-1978009)

        Synchronously, have a agent collect carrier detect state for this
           ihost.
        :param context: request context.
        :param ihost_id: id of this host
        :returns: ttys_dcd.
        """
        return self.call(context,
                         self.make_msg('get_host_ttys_dcd',
                                       ihost_id=ihost_id))

    def update_ttys_dcd(self, context, ihost_uuid):
        """Synchronously, have a conductor configure the dcd.

        Does the following tasks:
        - sends a message to conductor
        - conductor triggers runtime manifest configuring tty

        :param context: request context.
        :param ihost_uuid: the host uuid.
        """
        return self.call(context,
                         self.make_msg('update_ttys_dcd',
                                       ihost_uuid=ihost_uuid))

    def update_apparmor(self, context, ihost_uuid):
        """Asynchronously, have a conductor update the apparmor GRUB CMDLINE.
        Does the following tasks:
        - Update puppet hiera configuration file and apply run time manifest
         via an asynchronous rpc call to sysinv-agent
        :param context: request context.
        :ihost_uuid: the host uuid
        """
        return self.call(context,
                         self.make_msg('update_apparmor_config',
                                       ihost_uuid=ihost_uuid))

    def load_update_by_host(self, context, ihost_id, version):
        """Update the host_upgrade table with the running SW_VERSION

        :param context: request context.
        :param ihost_id: the host id
        :param version: the SW_VERSION from the host
        :returns: none.
        """
        return self.call(context,
                         self.make_msg('load_update_by_host',
                                       ihost_id=ihost_id, sw_version=version))

    def update_service_config(self, context, service=None, section=None,
                              name=None, do_apply=False):
        """Synchronously, have the conductor update the service parameter.

        :param context: request context.
        :param do_apply: apply the newly created manifests.
        """
        return self.call(context, self.make_msg('update_service_config',
                                                service=service,
                                                section=section,
                                                name=name,
                                                do_apply=do_apply),
                                                timeout=RPC_TIMEOUT)

    def start_upgrade(self, context, upgrade):
        """Asynchronously, have the conductor start the upgrade

        :param context: request context.
        :param upgrade: the upgrade object.
        """
        return self.cast(context, self.make_msg('start_upgrade',
                                                upgrade=upgrade))

    def activate_upgrade(self, context, upgrade):
        """Asynchronously, have the conductor perform the upgrade activation.

        :param context: request context.
        :param upgrade: the upgrade object.
        """
        return self.cast(context, self.make_msg('activate_upgrade',
                                                upgrade=upgrade))

    def complete_upgrade(self, context, upgrade, state):
        """Asynchronously, have the conductor complete the upgrade.

        :param context: request context.
        :param upgrade: the upgrade object.
        :param state: the state of the upgrade before completing
        """
        return self.cast(context, self.make_msg('complete_upgrade',
                                                upgrade=upgrade, state=state))

    def abort_upgrade(self, context, upgrade):
        """Synchronously, have the conductor abort the upgrade.

        :param context: request context.
        :param upgrade: the upgrade object.
        """
        return self.call(context, self.make_msg('abort_upgrade',
                                                upgrade=upgrade))

    def get_system_health(self, context, force=False, upgrade=False,
                          kube_upgrade=False, kube_rootca_update=False,
                          alarm_ignore_list=None):
        """
        Performs a system health check.

        :param context: request context.
        :param force: set to true to ignore minor and warning alarms
        :param upgrade: set to true to perform an upgrade health check
        :param kube_upgrade: set to true to perform a kubernetes upgrade health
                             check
        :param alarm_ignore_list: list of alarm ids to ignore when performing
                                  a health check
        """
        return self.call(context,
                         self.make_msg('get_system_health',
                                       force=force, upgrade=upgrade,
                                       kube_upgrade=kube_upgrade,
                                       kube_rootca_update=kube_rootca_update,
                                       alarm_ignore_list=alarm_ignore_list))

    def reserve_ip_for_third_monitor_node(self, context, hostname):
        """
        Reserve an IP address for a host that will run the third
        Ceph monitor when Ceph is installed as a storage backend.

        :param context: request context.
        :param hostname: hostname to reserve ip.
        """
        self.call(context,
                  self.make_msg('reserve_ip_for_third_monitor_node', hostname=hostname))

    def reserve_ip_for_cinder(self, context):
        """
        Reserve ip address for Cinder's services

        :param context: request context.
        """
        self.call(context,
                  self.make_msg('reserve_ip_for_cinder'))

    def update_sdn_controller_config(self, context):
        """Synchronously, have the conductor update the SDN controller config.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_sdn_controller_config'))

    def update_sdn_enabled(self, context):
        """Synchronously, have the conductor update the SDN enabled flag

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_sdn_enabled'))

    def update_vswitch_type(self, context):
        """Synchronously, have the conductor update the system vswitch type

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_vswitch_type'))

    def create_barbican_secret(self, context, name, payload):
        """Calls Barbican API to create a secret

        :param context: request context.
        :param name: secret name
        :param payload: secret payload
        """
        return self.call(context,
                         self.make_msg('create_barbican_secret',
                                       name=name,
                                       payload=payload))

    def delete_barbican_secret(self, context, name):
        """Calls Barbican API to delete a secret

        :param context: request context.
        :param name: secret name
        """
        return self.call(context,
                         self.make_msg('delete_barbican_secret',
                                       name=name))

    def update_snmp_config(self, context):
        """Synchronously, have a conductor configure the SNMP configuration.

        Does the following tasks:
        - Update puppet hiera configuration file and apply run time manifest

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_snmp_config'))

    def get_controllerfs_lv_sizes(self, context):
        return self.call(context,
                         self.make_msg('get_controllerfs_lv_sizes'))

    def region_has_ceph_backend(self, context):
        """
        Send a request to primary region to see if ceph backend is configured
        """
        return self.call(context, self.make_msg('region_has_ceph_backend'))

    def cinder_prepare_db_for_volume_restore(self, context):
        """
        Send a request to cinder to remove all volume snapshots and set all
        volumes to error state in preparation for restoring all volumes.

        This is needed for cinder disk replacement.
        """
        return self.call(context,
                         self.make_msg('cinder_prepare_db_for_volume_restore'))

    def get_software_upgrade_status(self, context):
        """
        Software upgrade status is needed by ceph-manager to take ceph specific
        upgrade actions

        This rpcapi function is added to signal that conductor's
        get_software_upgrade_status function is used by an RPC client

        ceph-manager however doesn't call rpcapi.get_software_upgrade_status and
        instead it uses oslo_messaging to construct a call on conductor's topic
        for this function. The reason is that sysinv is using an old version of
        openstack common and messaging libraries incompatible with the one used
        by ceph-manager.
        """
        return self.call(context,
                         self.make_msg('get_software_upgrade_status'))

    def distribute_ceph_external_config(self, context, ceph_conf_filename):
        """Synchronously, have the conductor update the Ceph configuration
        file for external cluster.

        :param context: request context.
        :param ceph_conf_filename: Ceph conf file

        """
        return self.call(context,
                         self.make_msg('distribute_ceph_external_config',
                                       ceph_conf_filename=ceph_conf_filename))

    def store_ceph_external_config(self, context, contents, ceph_conf_filename):
        """Synchronously, have the conductor to write the ceph config file content
        to /opt/platform/config

        :param context: request context.
        :param contents: file content of the Ceph conf file
        :param ceph_conf_filename: Ceph conf file

        """
        return self.call(context,
                         self.make_msg('store_ceph_external_config',
                                       contents=contents,
                                       ceph_conf_filename=ceph_conf_filename))

    def update_partition_information(self, context, partition_data):
        """Synchronously, have the conductor update partition information.

        :param context: request context.
        :param host_uuid: host UUID
        :param partition_uuid: partition UUID
        :param info: dict containing partition information to update

        """
        return self.call(context,
                         self.make_msg('update_partition_information',
                                       partition_data=partition_data))

    def install_license_file(self, context, contents):
        """Sychronously, have the conductor install the license file.

        :param context: request context.
        :param contents: content of license file.
        """
        return self.call(context,
                         self.make_msg('install_license_file',
                                       contents=contents))

    def config_certificate(self, context, pem_contents, config_dict):
        """Synchronously, have the conductor configure the certificate.

        :param context: request context.
        :param pem_contents: contents of certificate in pem format.
        :param config_dict: dictionary of certificate config attributes.

        """
        return self.call(context,
                         self.make_msg('config_certificate',
                                       pem_contents=pem_contents,
                                       config_dict=config_dict,
                                       ))

    def delete_certificate(self, context, mode, signature):
        """Synchronously, have the conductor delete the certificate.

        :param context: request context.
        :param mode: the mode of the certificate
        :param signature: the signature of the certificate.

        """
        return self.call(context,
                         self.make_msg('delete_certificate',
                                       mode=mode,
                                       signature=signature,
                                       ))

    def update_admin_ep_certificate(self, context):
        """Synchronously, have the conductor update the admin endpoint
        certificate and dc root ca cert

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_admin_ep_certificate'))

    def update_intermediate_ca_certificate(self, context,
                                    root_ca_crt, sc_ca_cert, sc_ca_key):
        """Update intermediate CA certificate
        :param context: request context
        :param root_ca_crt:  root CA certificate
        :param sc_ca_cert:   intermediate CA certificate
        :param sc_ca_key:    private key
        """
        return self.call(context,
                         self.make_msg('update_intermediate_ca_certificate',
                                       root_ca_crt=root_ca_crt,
                                       sc_ca_cert=sc_ca_cert,
                                       sc_ca_key=sc_ca_key))

    def get_helm_chart_overrides(self, context, app_name, chart_name,
                                 cnamespace=None):
        """Get the overrides for a supported chart.

        :param context: request context.
        :param app_name: name of a supported application
        :param chart_name: name of a supported chart
        :param cnamespace: (optional) namespace
        :returns: dict of overrides.

        """
        return self.call(context,
                         self.make_msg('get_helm_chart_overrides',
                                       app_name=app_name,
                                       chart_name=chart_name,
                                       cnamespace=cnamespace))

    def app_has_system_plugins(self, context, app_name):

        """Determine if the application has system plugin support.

        :returns: True if the application has system plugins and can generate
                  system overrides.
        """
        return self.call(context,
                         self.make_msg('app_has_system_plugins',
                                       app_name=app_name))

    def get_active_plugins(self, context):
        return self.call(context, self.make_msg('get_active_plugins',))

    def get_helm_application_namespaces(self, context, app_name):
        """Get supported application namespaces.

        :param app_name: name of the bundle of charts required to support an
                         application
        :returns: dict of charts and supported namespaces that associated
                  overrides may be provided.
        """
        return self.call(context,
                         self.make_msg('get_helm_application_namespaces',
                                       app_name=app_name))

    def merge_overrides(self, context, file_overrides=None, set_overrides=None):
        """Merge the file and set overrides into a single chart overrides.

        :param context: request context.
        :param file_overrides: (optional) list of overrides from files
        :param set_overrides: (optional) list of parameter overrides
        :returns: merged overrides string

        """
        if file_overrides is None:
            file_overrides = []
        if set_overrides is None:
            set_overrides = []
        return self.call(context,
                         self.make_msg('merge_overrides',
                                       file_overrides=file_overrides,
                                       set_overrides=set_overrides))

    def update_kubernetes_label(self, context, host_uuid, label_dict):
        """Synchronously, have the conductor update kubernetes label.

        :param context: request context.
        :param host_uuid: uuid or id of the host
        :param label_dict: a dictionary of kubernetes labels
        """
        return self.call(context,
                         self.make_msg('update_kubernetes_label',
                                       host_uuid=host_uuid,
                                       label_dict=label_dict))

    def update_host_memory(self, context, host_uuid):
        """Asynchronously, have a conductor update the host memory

        :param context: request context.
        :param host_uuid: duuid or id of the host.
        """
        LOG.info("ConductorApi.update_host_memory: sending"
                 " host memory update request to conductor")
        return self.cast(context, self.make_msg('update_host_memory',
                                                host_uuid=host_uuid))

    def update_fernet_repo(self, context, keys=None):
        """Synchronously, have the conductor update fernet keys.

        :param context: request context.
        :param keys: a list of fernet keys
        """
        return self.call(context, self.make_msg('update_fernet_repo',
                                                keys=keys))

    def get_fernet_keys(self, context, key_id=None):
        """Synchronously, have the conductor to retrieve fernet keys.

        :param context: request context.
        :param key_id: (optional)
        :returns: a list of fernet keys.
        """
        return self.call(context, self.make_msg('get_fernet_keys',
                                                key_id=key_id))

    def kube_pre_application_update(self, context, k8s_version):
        """Asynchronously, update applications before Kubernetes is upgraded.

        :param context: Context of the request.
        """

        return self.cast(context, self.make_msg('kube_pre_application_update',
                                                k8s_version=k8s_version))

    def kube_post_application_update(self, context, k8s_version):
        """Asynchronously, update applications after Kubernetes is upgraded.

        :param context: Context of the request.
        :param k8s_version: Target Kubernetes version.
        """

        return self.cast(context, self.make_msg('kube_post_application_update',
                                                k8s_version=k8s_version))

    def evaluate_apps_reapply(self, context, trigger, app_name=None, flag=None):
        """Asynchronously, determine whether an application
        re-apply is needed, and if so, raise the re-apply flag.

        :param context: request context.
        :param trigger: dictionary containing at least the 'type' field
        :param app_name: optional application name to restrict reapply
        :param flag: optional flag indicating reapply mode
                     ('reapply' or 'reapply-all')

        """
        return self.cast(context, self.make_msg('evaluate_apps_reapply',
                                                trigger=trigger,
                                                app_name=app_name,
                                                flag=flag))

    def trigger_lvm_snapshot_restore_lifecycle(self, context, from_release=None,
                                               to_release=None):
        """Synchronously, trigger the LVM snapshot restore lifecycle hook
        for all currently applied applications.

        :param context: request context.
        :param from_release: software release the rollback is starting from.
        :param to_release: software release the rollback is going to.
        :returns: True if the hook succeeded for all applied apps,
                  False otherwise.
        """
        return self.call(
            context,
            self.make_msg('trigger_lvm_snapshot_restore_lifecycle',
                          from_release=from_release,
                          to_release=to_release),
            timeout=RPC_TIMEOUT
        )

    def mtc_action_apps_semantic_checks(self, context, action):
        """Synchronously, call apps semantic check for maintenance actions.

        :param context: request context.
        :param action: maintenance action
        """
        return self.call(context, self.make_msg('mtc_action_apps_semantic_checks',
                                                action=action))

    def app_lifecycle_actions(self, context, rpc_app, hook_info):
        """Synchronously, perform any lifecycle actions required
        for the operation

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param hook_info: LifecycleHookInfo object

        """
        return self.call(context, self.make_msg('app_lifecycle_actions',
                                                rpc_app=rpc_app,
                                                hook_info=hook_info))

    def backup_restore_lifecycle_actions(self, context, operation, success):
        """Synchronously, perform any lifecycle actions required
        for backup and restore operations
        :param context: request context.
        :param operation: what operation to notify about.
        :param success: True if the operation was successful, False if it fails.
                        used in post-*-action to indicate that an operation in progress failed.
        """
        return self.call(
            context,
            self.make_msg('backup_restore_lifecycle_actions', operation=operation, success=success),
            timeout=900,
        )

    def perform_app_upload(self, context, rpc_app, tarfile, lifecycle_hook_info, images=False):
        """Handle application upload request

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param tarfile: location of application tarfile to be extracted
        :param lifecycle_hook_info: LifecycleHookInfo object
        :param images: save application images in the registry as part of app upload

        """
        return self.cast(context,
                         self.make_msg('perform_app_upload',
                                       rpc_app=rpc_app,
                                       tarfile=tarfile,
                                       lifecycle_hook_info_app_upload=lifecycle_hook_info,
                                       images=images))

    def perform_app_apply(self, context, rpc_app, mode, lifecycle_hook_info,
                          is_reapply_process=False, client_side=False):
        """Handle application apply request

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param mode: mode to control how to apply application manifest
        :param lifecycle_hook_info: LifecycleHookInfo object
        :param is_reapply_process (boolean): Reports whether the previous
        operation was an apply

        """
        return self.cast(context,
                         self.make_msg(
                             'perform_app_apply',
                             rpc_app=rpc_app,
                             mode=mode,
                             lifecycle_hook_info_app_apply=lifecycle_hook_info,
                             is_reapply_process=is_reapply_process,
                             client_side=client_side))

    def perform_app_update(self, context, from_rpc_app, to_rpc_app, tarfile,
                           lifecycle_hook_info, reuse_user_overrides=None,
                           reuse_attributes=None):
        """Handle application update request

        :param context: request context.
        :param from_rpc_app: data object provided in the rpc request that
                             application update from
        :param to_rpc_app: data object provided in the rpc request that
                           application update to
        :param tarfile: location of application tarfile to be extracted
        :param lifecycle_hook_info: LifecycleHookInfo object

        :param reuse_user_overrides: (optional) True or False
        :param reuse_attributes: (optional) True or False
        """
        return self.cast(context,
                         self.make_msg('perform_app_update',
                                       from_rpc_app=from_rpc_app,
                                       to_rpc_app=to_rpc_app,
                                       tarfile=tarfile,
                                       lifecycle_hook_info_app_update=lifecycle_hook_info,
                                       reuse_user_overrides=reuse_user_overrides,
                                       reuse_attributes=reuse_attributes))

    def perform_app_remove(self, context, rpc_app, lifecycle_hook_info, force=False):
        """Handle application remove request

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param lifecycle_hook_info: LifecycleHookInfo object
        :param force: If set to True, will set the app state to 'uploaded'
            instead of 'remove-failed' in case of an error

        """
        return self.cast(context,
                         self.make_msg('perform_app_remove',
                                       rpc_app=rpc_app,
                                       lifecycle_hook_info_app_remove=lifecycle_hook_info,
                                       force=force))

    def perform_app_abort(self, context, rpc_app, lifecycle_hook_info):
        """Handle application abort request

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param lifecycle_hook_info: LifecycleHookInfo object

        """
        return self.call(context,
                         self.make_msg('perform_app_abort',
                                       rpc_app=rpc_app,
                                       lifecycle_hook_info_app_abort=lifecycle_hook_info))

    def perform_app_delete(self, context, rpc_app, lifecycle_hook_info):
        """Handle application delete request

        :param context: request context.
        :param rpc_app: data object provided in the rpc request
        :param lifecycle_hook_info: LifecycleHookInfo object

        """
        return self.call(context,
                         self.make_msg('perform_app_delete',
                                       rpc_app=rpc_app,
                                       lifecycle_hook_info_app_delete=lifecycle_hook_info),
                         timeout=RPC_TIMEOUT)

    def perform_update_in_all_apps(self, context):
        """
            Asynchronously triggers the update procedure for all applications.
            :param context: request context.
        """
        return self.cast(context, self.make_msg('perform_update_in_all_apps'))

    def get_apps_update_status(self, context):
        """
            Synchronously returns the update applications status.
            :param context: request context.
        """
        return self.call(context, self.make_msg('get_apps_update_status'))

    def run_local_registry_secrets_audit(self, context):
        """Execute audit to update the registry secrets in each namespace
        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('run_local_registry_secrets_audit'))

    def rollback_all_apps(self, context):
        return self.cast(context, self.make_msg('rollback_all_apps'))

    # TODO (rdossant): This method is to support upgrades from stx-11 to stx-12
    # to fix missing controller cluster-host IPs in apiserver certs.
    # Can be removed in later releases.
    def update_kube_apiserver_cert_sans(self, context):
        """Update kube-apiserver certificate SANs
        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_kube_apiserver_cert_sans'))

    def reconfigure_service_endpoints(self, context, host):
        """Synchronously, reconfigure service endpoints upon the creation of
        initial controller host and management/oam network change during
        bootstrap playbook play and replay.

        :param context: request context.
        :param host: an ihost object
        """
        return self.call(context,
                         self.make_msg('reconfigure_service_endpoints',
                                       host=host),
                         timeout=constants.INVENTORY_WAIT_TIMEOUT_IN_SECS +
                             constants.DEFAULT_RPCAPI_TIMEOUT_IN_SECS)

    def mgmt_mac_set_by_ihost(self, context, host, mgmt_mac):
        """Update the management mac address upon management interface
        during bootstrap.

        :param context: request context
        :param host: an ihost object
        :param mgmt_mac: mac address of management interface
        """
        return self.call(context,
                         self.make_msg('mgmt_mac_set_by_ihost',
                                       host=host,
                                       mgmt_mac=mgmt_mac))

    def configure_system_controller(self, context, host):
        """Synchronously, configure system controller database and file system
        upon the creation of initial controller host and distributed_cloud_role
        change from 'none' to 'systemcontroller' during bootstrap
        playbook play and replay.

        :param context: request context.
        :param host: an ihost object
        """
        return self.call(context,
                         self.make_msg('configure_system_controller',
                                       host=host))

    def store_default_config(self, context):
        """
        :param context: request context.
        :return:
        """
        return self.call(context, self.make_msg('store_default_config'))

    def report_download_images_result(self, context, result):
        """
        :param context: request context.
        :param result: True if operation was success False otherwise
        :return:
        """
        return self.cast(context, self.make_msg('report_download_images_result',
                                                result=result))

    def kube_download_images(self, context, kube_version):
        """Asynchronously, have the conductor download the kubernetes images
        for this new version.

        :param context: request context
        :param kube_version: kubernetes version to download
        """
        return self.cast(context, self.make_msg('kube_download_images',
                                                kube_version=kube_version))

    def kube_host_cordon(self, context, host_name):
        """Asynchronously, have the conductor cordon the pods to be evicted
        on this host.

        :param context: request context
        :param host_name: name of the host
        """
        return self.cast(context, self.make_msg('kube_host_cordon',
                                                host_name=host_name))

    def kube_host_uncordon(self, context, host_name):
        """Asynchronously, have the conductor uncordon evicted pods
        on this host.

        :param context: request context
        :param host_name: name of the host
        """
        return self.cast(context, self.make_msg('kube_host_uncordon',
                                                host_name=host_name))

    def report_kube_upgrade_etcd_result(self, context, host_uuid,
            target_etcd_version, is_first_master, success):
        """Asynchronously receive the result of etcd upgrade on a host.

        :param: context: request context
        :param: host_uuid: UUID of the host reporting status
        :param: target_etcd_version: etcd binary version being upgraded to
        :param: is_first_master: True if this was the first master being upgraded, False otherwise
        :param: success: True if etcd binary upgrade was successful, False otherwise

        """
        return self.cast(context, self.make_msg('report_kube_upgrade_etcd_result',
                                                host_uuid=host_uuid,
                                                target_etcd_version=target_etcd_version,
                                                is_first_master=is_first_master,
                                                success=success))

    def report_kube_upgrade_control_plane_result(self, context, host_uuid,
                                                 to_version, is_first_master, success):
        """Asynchronously receive the result of control plane upgrade on a host.

        :param: context: request context
        :param: host_uuid: UUID of the host reporting status
        :param: to_version: Kube version to which control plane was being upgraded to
        :param: is_first_master: True if this was the first master being upgraded, False otherwise
        :param: success: True if kubelet upgraded successfully else False
        """
        return self.cast(context, self.make_msg('report_kube_upgrade_control_plane_result',
                                                host_uuid=host_uuid,
                                                to_version=to_version,
                                                is_first_master=is_first_master,
                                                success=success))

    def clear_k8s_cluster_health_alarm(self, context):
        """Asynchronously, have the conductor clear a stale k8s cluster
        health alarm if the cluster is healthy.

        :param context: request context
        """
        return self.cast(context, self.make_msg(
            'clear_k8s_cluster_health_alarm'))

    def kube_upgrade_control_plane(self, context, host_uuid):
        """Asynchronously, have the conductor upgrade the kubernetes control
        plane on this host.

        :param context: request context
        :param host_uuid: uuid or id of the host
        """
        return self.cast(context, self.make_msg(
            'kube_upgrade_control_plane', host_uuid=host_uuid))

    def report_kube_upgrade_kubelet_result(self, context, host_uuid, to_version, success):
        """Asynchronously receive the result of kubelet upgrade on a host.

        :param: context: request context
        :param: host_uuid: UUID of the host reporting status
        :param: to_version: Kube version to which kubelet was being upgraded to
        :param: success: True if kubelet upgraded successfully else False
        """
        return self.cast(context, self.make_msg('report_kube_upgrade_kubelet_result',
                                                host_uuid=host_uuid,
                                                to_version=to_version,
                                                success=success))

    def kube_upgrade_kubelet(self, context, host_uuid):
        """Asynchronously, have the conductor upgrade the kubernetes kubelet
        plane on this host.

        :param context: request context
        :param host_uuid: uuid or id of the host
        """
        return self.cast(context, self.make_msg('kube_upgrade_kubelet',
                                                host_uuid=host_uuid))

    def kube_upgrade_networking(self, context, kube_version):
        """Asynchronously, have the conductor upgrade networking for this
        new version.

        :param context: request context
        :param kube_version: kubernetes version being upgraded to
        """
        return self.cast(context, self.make_msg('kube_upgrade_networking',
                                                kube_version=kube_version))

    def kube_upgrade_storage(self, context, kube_version):
        """Asynchronously, have the conductor upgrade storage for this
        new version.

        :param context: request context
        :param kube_version: kubernetes version being upgraded to
        """
        return self.cast(context, self.make_msg('kube_upgrade_storage',
                                                kube_version=kube_version))

    def report_kube_upgrade_abort_result(self, context, current_kube_version, back_to_kube_version,
                                         back_to_etcd_version, abort, recovery):
        """Asynchronously, report kube upgrade abort operation result

        :param: context: context object
        :param: host_uuid: uuid of this host
        :param: current_kube_version: current kubernetes version
        :param: back_to_kube_version: kubernetes version being aborted back to
        :param: back_to_etcd_version: etcd version being aborted back to
        :param: abort: True if abort was successful False otherwise. If this is True,
                       recovery is False.
        :param: recovery: True if abort recovery succeeds. If this is True, abort must be False.
                          False if abort recovery Fails or not required to run.
        """
        return self.cast(context, self.make_msg('report_kube_upgrade_abort_result',
                                                current_kube_version=current_kube_version,
                                                back_to_kube_version=back_to_kube_version,
                                                back_to_etcd_version=back_to_etcd_version,
                                                abort=abort, recovery=recovery))

    def kube_upgrade_abort(self, context, kube_state):
        """Asynchronously, have the conductor abort the kubernetes
        upgrade.

        :param context: request context
        :param kube_state: kubernetes state before abort
        """
        return self.cast(context, self.make_msg('kube_upgrade_abort',
                                                kube_state=kube_state))

    def kube_config_kubelet(self, context):
        """Sychronously, have the conductor configure kubelet.

        :param context: request context.
        """
        return self.call(context, self.make_msg('kube_config_kubelet'))

    def remove_kube_control_plane_backup(self, context):
        """Asynchronously, have the conductor remove k8s control backup
           after k8s upgrade is complete.

        :param context: request context.
        """
        return self.cast(context, self.make_msg('remove_kube_control_plane_backup'))

    def kube_delete_container_images(self, context, kube_version):
        """Asynchronously, have the conductor remove container images
        for the kubernetes versions below target version.

        :param context: request context
        :param kube_version: k8s target version to get the lower version than this
        """
        return self.cast(context, self.make_msg('kube_delete_container_images',
                                                target_version=kube_version))

    def report_unfinished_kube_upgrade_from_agent(self, context, host_uuid):
        """Asynchronously, report unfinished k8s upgrade by sysinv-agent

        This method is only used by sysinv-agent to report about unfinished kubernetes
        upgrade in sysinv-agent in case of unexpected sysinv-agent restart/failure etc.
        Sysinv-agent does an attempt to finish it but if that does not work, this method is
        called as a last resort.
        """
        return self.cast(context, self.make_msg('report_unfinished_kube_upgrade_from_agent',
                                                host_uuid=host_uuid))

    def pin_kubernetes_control_plane_images(self, context, versions):
        """Asynchronously, pin kubernetes static pod images of specified kubernetes versions

        Following images are pinned
        - kube-apiserver
        - kube-controller-manager
        - kube-scheduler
        - pause

        :param context: request context
        :param: versions: List of versions of images to be pinned
        """
        return self.cast(context, self.make_msg('pin_kubernetes_control_plane_images',
                                                versions=versions))

    def unpin_kubernetes_control_plane_images(self, context, versions):
        """Asynchronously, unpin kubernetes static pod images of specified kubernetes version

        Following images are unpinned
        - kube-apiserver
        - kube-controller-manager
        - kube-scheduler
        - pause

        :param context: request context
        :param: versions: List of versions of images to be unpinned
        """
        return self.cast(context, self.make_msg('unpin_kubernetes_control_plane_images',
                                                versions=versions))

    def store_bitstream_file(self, context, filename):
        """Asynchronously, have the conductor store the device image
        on this host.

        :param context: request context
        :param filename: name of the bitstream file
        """
        return self.cast(context, self.make_msg('store_bitstream_file',
                                                filename=filename))

    def delete_bitstream_file(self, context, filename):
        """Asynchronously, have the conductor remove the device image
        on this host.

        :param context: request context
        :param filename: name of the bitstream file
        """
        return self.cast(context, self.make_msg('delete_bitstream_file',
                                                filename=filename))

    def apply_device_image(self, context):
        """Asynchronously, have the conductor apply the device image

        :param context: request context
        """
        return self.cast(context, self.make_msg('apply_device_image'))

    def clear_device_image_alarm(self, context):
        """Asynchronously, have the conductor  clear device image alarm

        :param context: request context
        """
        return self.cast(context, self.make_msg('clear_device_image_alarm'))

    def host_device_image_update(self, context, host_uuid):
        """Asynchronously, have the conductor update the device image
        on this host.

        :param context: request context
        :param host_uuid: uuid or id of the host
        """
        return self.cast(context, self.make_msg('host_device_image_update',
                                                host_uuid=host_uuid))

    def host_device_image_update_abort(self, context, host_uuid):
        """Asynchronously, have the conductor abort the device image update
        on this host.

        :param context: request context
        :param host_uuid: uuid or id of the host
        """
        return self.cast(context, self.make_msg('host_device_image_update_abort',
                                                host_uuid=host_uuid))

    def fpga_device_update_by_host(self, context, host_uuid,
                                   fpga_device_dict_array):
        """
        Asynchronously, update information on FPGA device.

        This will check whether the current state of the device matches the
        expected state, and if it doesn't then an alarm will be raised.
        :param context:
        :param host_uuid:  The host_uuid for the caller.
        :param fpga_device_dict_array:  An array of device information.
        :return:
        """
        return self.cast(context,
                         self.make_msg('fpga_device_update_by_host',
                                       host_uuid=host_uuid,
                                       fpga_device_dict_array=fpga_device_dict_array))

    def device_update_image_status(self, context, host_uuid, transaction_id,
                                   status, progress=None, err=None):
        """
        Asynchronously, update status of firmware update operation

        This is used to report progress and final success/failure of an FPGA image write
        operation.  The transaction ID maps to a unique identifier in the sysinv DB so
        we don't need to report host_uuid or device PCI address.
        :param context:
        :param host_uuid:       The host_uuid for the host that is reporting the status.
        :param transaction_id:  The transaction ID representing this image-update operation.
        :param status:          The status of the image-update operation.
        :param progress:        Optional progress indicator.
        :param err:             Optional error message.
        :return:
        """
        return self.cast(context,
                         self.make_msg('device_update_image_status',
                                       host_uuid=host_uuid,
                                       transaction_id=transaction_id,
                                       status=status,
                                       progress=progress,
                                       err=err))

    def start_restore(self, context):
        """Synchronously, have the conductor start the restore

        :param context: request context.
        """
        return self.call(context, self.make_msg('start_restore'))

    def complete_restore(self, context):
        """Synchronously, have the conductor complete the restore

        :param context: request context.
        """
        return self.call(context, self.make_msg('complete_restore'), timeout=120)

    def get_restore_state(self, context):
        """Get the restore state

        :param context: request context.
        """
        return self.call(context, self.make_msg('get_restore_state'))

    def update_ldap_client_config(self, context):
        """Synchronously, have a conductor configure LDAP client configureation

        Does the following tasks:
        - Update puppet hiera configuration file and apply run time manifest.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_ldap_client_config'), timeout=RPC_TIMEOUT)

    def update_ldap_nat_config(self, context):
        """Synchronously, have a conductor configure LDAP NAT configureation

        Does the following tasks:
        - Update puppet hiera configuration file and apply run time manifest.

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('update_ldap_nat_config'), timeout=RPC_TIMEOUT)

    def save_kubernetes_rootca_cert(self, context, certificate_file):
        """Save the new uploaded k8s root CA certificate

        :param context: request context.
        :certificate_file: the new rootca PEM file
        """
        return self.call(context, self.make_msg('save_kubernetes_rootca_cert',
                                             ca_file=certificate_file))

    def generate_kubernetes_rootca_cert(self, context, subject, algorithm, key_size, duration=None):
        """Generate new kubernetes root CA certificate

        :param context: request context.
        """
        return self.call(context,
                         self.make_msg('generate_kubernetes_rootca_cert',
                                       subject=subject,
                                       duration=duration,
                                       algorithm=algorithm,
                                       key_size=key_size))

    def get_current_kube_rootca_cert_id(self, context):
        """Get current kubernetes root CA certificate ID

        :param context: request context.
        """
        return self.call(context,
            self.make_msg('get_current_kube_rootca_cert_id'))

    def kube_certificate_update_by_host(self, context, host, phase):
        """
        Asynchronously, have the conductor update the host's kube certificates.

        :param context: request context.
        :param host: the host to update the certificate on.
        :param phase: the phase of the update.
        """
        return self.cast(
            context, self.make_msg(
                'kube_certificate_update_by_host',
                host=host,
                phase=phase
            )
        )

    def kube_certificate_update_for_pods(self, context, phase):
        """
        Asynchronously, have the conductor update certificates for pods.

        :param context: request context.
        :param phase: the phase of the update.
        """
        return self.cast(
            context, self.make_msg(
                'kube_certificate_update_for_pods',
                phase=phase
            )
        )

    def clear_kubernetes_rootca_update_resources(self, context, certificate_list,
                                    issuers_list, secret_list):
        """Synchronously, clear resources created during kubernetes root ca update

        :param context: request context
        :param certificate_list: certificates names to be deleted
        :param issuers_list: issuers names to be deleted
        :param secret_list: secret names to be deleted
        """

        return self.call(context,
                         self.make_msg(
                                       'clear_kubernetes_rootca_update_resources',
                                       certificate_list=certificate_list,
                                       issuers_list=issuers_list,
                                       secret_list=secret_list))

    def update_host_max_cpu_mhz_configured(self, context, host):
        """Synchronously, execute runtime manifests to update host max_cpu_mhz_configured.

        :param context: request context.
        :param ihost: the host to update the max_cpu_mhz_configured.

        """
        return self.call(context,
                         self.make_msg('update_host_max_cpu_mhz_configured',
                                       host=host))

    def kernel_runtime_manifests(self, context, ihost_uuid):
        """Synchronously, execute runtime manifests to update kernel

        :param context: request context.
        :param ihost_uuid: uuid of host getting kernel config update

        """

        return self.call(context,
                         self.make_msg('kernel_runtime_manifests',
                                       ihost_uuid=ihost_uuid))

    def report_kernel_running(self, context, ihost_uuid, kernel_running: str):
        """Report the local running kernel to the Conductor

        :param context: request context
        :param ihost_uuid: uuid of the host sending the update
        :param kernel_running (str): the running kernel
        """
        return self.cast(context,
                         self.make_msg('report_kernel_running',
                                       ihost_uuid=ihost_uuid,
                                       kernel_running=kernel_running))

    def configure_power_manager(self, context):
        """Synchronously, execute application reapply to update host
        power profiles and c-states for Kubernetes Power Manager.

        :param context: request context.

        """
        return self.call(context,
                         self.make_msg('configure_power_manager'))

    def cstates_and_frequency_update_by_ihost(self, context,
                                              ihost_uuid, freq_dict):
        """Synchronously, execute update of min, and max frequency, and cstates
        available on host.

        :param context: request context.
        :param host_uuid: the uuid of the host
        :param freq_dict: dict with params to update

        """
        return self.call(context,
                         self.make_msg('cstates_and_frequency_update_by_ihost',
                                       ihost_uuid=ihost_uuid,
                                       freq_dict=freq_dict))

    def request_firewall_runtime_update(self, context, host_uuid):
        """ Sent from sysinv-agent, request the firewall update via runtime manifest

        :param context: request context.
        """
        return self.call(context, self.make_msg('request_firewall_runtime_update',
                                                host_uuid=host_uuid))

    def get_all_certs(self, context):
        """Synchronously, have the conductor retrieve the cert information.

        :param context: request context.
        """
        return self.call(context, self.make_msg('get_all_certs'))

    def get_all_k8s_certs(self, context):
        """Synchronously, have the conductor retrieve the k8s certs information.

        :param context: request context.
        """
        return self.call(context, self.make_msg('get_all_k8s_certs'))

    def configure_stalld(self, context, host_uuid):
        """Synchronously, have the conductor reconfigure stalld
           for the specified host.

        :param context: request context
        :param host_uuid: the uuid of the host
        """
        return self.call(context, self.make_msg('configure_stalld',
                                                host_uuid=host_uuid))

    def upgrade_flux_controllers(self, context):
        """Synchronously, upgrade Flux controllers.

        :param context: request context.
        """
        return self.call(context, self.make_msg('upgrade_flux_controllers'), timeout=RPC_TIMEOUT)

    def rollback_flux_controllers(self, context):
        """Synchronously, rollback Flux controllers.

        :param context: request context.
        """
        return self.call(context, self.make_msg('rollback_flux_controllers'), timeout=RPC_TIMEOUT)
