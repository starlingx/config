#
# Copyright (c) 2017-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import ipaddress
import json
import netaddr

from oslo_log import log

from sysinv.common import constants
from sysinv.common import dpll_mgr_config_template as dpll_tmpl
from sysinv.common import exception
from sysinv.common import utils

from sysinv.puppet import base
from sysinv.puppet import interface

LOG = log.getLogger(__name__)

IPv4 = constants.IP_FAMILIES[constants.IPV4_FAMILY].lower()
IPv6 = constants.IP_FAMILIES[constants.IPV6_FAMILY].lower()


class NetworkingPuppet(base.BasePuppet):
    """Class to encapsulate puppet operations for networking configuration"""

    def get_system_config(self):
        config = {}
        config.update(self._get_pxeboot_network_config())
        config.update(self._get_mgmt_network_config())
        config.update(self._get_oam_network_config())
        config.update(self._get_cluster_network_config())
        config.update(self._get_ironic_network_config())
        config.update(self._get_admin_network_config())
        config.update(self._get_storage_network_config())

        config.update(self._get_cluster_pod_config())
        config.update(self._get_cluster_service_config())
        config.update(self._get_blackhole_address())
        config.update(self._get_multicast_network_config())
        return config

    def get_host_config(self, host):
        config = {}
        config.update(self._get_pxeboot_interface_config())
        config.update(self._get_mgmt_interface_config())
        config.update(self._get_cluster_interface_config())
        config.update(self._get_ironic_interface_config())
        config.update(self._get_storage_interface_config())
        config.update(self._get_admin_interface_config())
        config.update(self._get_instance_ptp_config(host))
        # OAM is scoped to the Service Manager pair (controller-0 and
        # controller-1). Controllers beyond the SM pair (unit number >= 2 on a
        # multiplex system) do not participate in OAM, so do not emit an OAM
        # interface configuration for them.
        if utils.is_sm_managed_controller(host):
            config.update(self._get_oam_interface_config())
        return config

    def _get_pxeboot_network_config(self):
        return self._get_network_config(constants.NETWORK_TYPE_PXEBOOT)

    def _get_mgmt_network_config(self):
        networktype = constants.NETWORK_TYPE_MGMT

        config = self._get_network_config(networktype)

        config = self._get_network_gateway_config(networktype, config)

        # create flag for the mate controller to use FQDN or not
        if utils.is_fqdn_ready_to_use(True):
            fqdn_ready = True
        else:
            fqdn_ready = False

        config.update({
            'platform::network::%s::params::fqdn_ready' % networktype:
                fqdn_ready,
        })

        # TODO(fcorream): platform-nfs-iaddress is just necessary to allow
        # an upgrade from StarlingX releases 6 or 7 to new releases.
        # remove it when StarlingX rel. 6 or 7 are not being used anymore
        # During the upgrade If platform-nfs-ip is still available in the DB,
        # add it to the config to allow downgrade if something goes wrong
        try:
            platform_nfs_address = self._get_address_by_name(
                'controller-platform-nfs', networktype).address
        except exception.AddressNotFoundByName:
            platform_nfs_address = None

        if platform_nfs_address is not None:
            config.update({
                'platform::network::%s::params::platform_nfs_address' % networktype:
                    platform_nfs_address,
            })

        return config

    def _get_cluster_network_config(self):
        networktype = constants.NETWORK_TYPE_CLUSTER_HOST
        config = self._get_network_config(networktype)
        return config

    def _get_cluster_pod_config(self):
        networktype = constants.NETWORK_TYPE_CLUSTER_POD
        config = self._get_network_config(networktype)
        return config

    def _get_cluster_service_config(self):
        networktype = constants.NETWORK_TYPE_CLUSTER_SERVICE
        config = self._get_network_config(networktype)
        return config

    def _get_oam_network_config(self):
        networktype = constants.NETWORK_TYPE_OAM

        config = self._get_network_config(networktype)

        config = self._get_network_gateway_config(networktype, config)

        return config

    def _get_multicast_network_config(self):
        networktype = constants.NETWORK_TYPE_MULTICAST

        config = self._get_network_config(networktype)

        return config

    def _get_ironic_network_config(self):
        networktype = constants.NETWORK_TYPE_IRONIC
        config = self._get_network_config(networktype)
        return config

    def _get_storage_network_config(self):
        networktype = constants.NETWORK_TYPE_STORAGE
        config = self._get_network_config(networktype)
        return config

    def _get_admin_network_config(self):
        networktype = constants.NETWORK_TYPE_ADMIN
        config = self._get_network_config(networktype)
        return config

    def _get_network_config(self, networktype):
        try:
            network = self.dbapi.network_get_by_type(networktype)
        except exception.NetworkTypeNotFound:
            LOG.debug(f"Network type {networktype} not found")
            return {}

        net_pools = self.dbapi.network_addrpool_get_by_network_id(network.id)
        pool_uuid_list = list()
        if net_pools:
            for net_pool in net_pools:
                pool_uuid_list.append(net_pool.address_pool_uuid)
        else:
            # we are coming from an upgrade without data-migration implemented for the
            # dual stack feature
            LOG.warning(f"Network {network.name} does not have network to address pool objects")
            pool_uuid_list.append(network.pool_uuid)

        configdata = dict()
        config = dict()

        for pool_uuid in pool_uuid_list:

            address_pool = self.dbapi.address_pool_get(pool_uuid)

            family_name = IPv4 if address_pool.family == constants.IPV4_FAMILY else IPv6
            configdata.update({family_name: {}})

            subnet = netaddr.IPNetwork(
                str(address_pool.network) + '/' + str(address_pool.prefix))
            configdata[family_name].update({'subnet': subnet})

            configdata[family_name].update({'subnet_version': address_pool.family})
            configdata[family_name].update({'subnet_network': str(subnet.network)})
            configdata[family_name].update({'subnet_netmask': str(subnet.netmask)})
            configdata[family_name].update({'subnet_prefixlen': subnet.prefixlen})
            configdata[family_name].update({'subnet_start': str(address_pool.ranges[0][0])})
            configdata[family_name].update({'subnet_end': str(address_pool.ranges[0][-1])})

            try:
                controller_address = self._get_address_by_name_and_family(
                    constants.CONTROLLER_HOSTNAME, address_pool.family, networktype).address
            except exception.AddressNotFoundByNameAndFamily:
                controller_address = None
            configdata[family_name].update({'controller_address': controller_address})

            try:
                controller0_address = self._get_address_by_name_and_family(
                    constants.CONTROLLER_0_HOSTNAME, address_pool.family, networktype).address
            except exception.AddressNotFoundByNameAndFamily:
                controller0_address = None
            configdata[family_name].update({'controller0_address': controller0_address})

            if (
                utils.is_aio_simplex_system(self.dbapi)
                and networktype in (
                        constants.NETWORK_TYPE_ADMIN,
                        constants.NETWORK_TYPE_MGMT,
                        constants.NETWORK_TYPE_CLUSTER_HOST,
                        constants.NETWORK_TYPE_STORAGE,
                        constants.NETWORK_TYPE_PXEBOOT,
                )
            ):
                configdata[family_name].update({'controller0_address': controller_address})

            try:
                controller1_address = self._get_address_by_name_and_family(
                    constants.CONTROLLER_1_HOSTNAME, address_pool.family, networktype).address
            except exception.AddressNotFoundByNameAndFamily:
                controller1_address = None
            configdata[family_name].update({'controller1_address': controller1_address})

            # Unit address of every controller, keyed by unit number. The
            # address pool carries dedicated fields for the Service Manager
            # pair only, so this map is how a multiplex system reaches
            # controller-2 and up. Keys are strings: consumers index it with
            # the unit number parsed out of the hostname.
            controller_unit_addresses = {}
            for controller in self.dbapi.ihost_get_by_personality(
                    constants.CONTROLLER):
                unit = utils.get_controller_unit_number(controller)
                unit_hostname = controller.hostname
                if unit is None:
                    continue
                try:
                    controller_unit_addresses[str(unit)] = \
                        self._get_address_by_name_and_family(
                            unit_hostname, address_pool.family,
                            networktype).address
                except exception.AddressNotFoundByNameAndFamily:
                    continue
            configdata[family_name].update(
                {'controller_unit_addresses': controller_unit_addresses})

            if utils.is_debian_bullseye():
                configdata[family_name].update({'controller_address_url':
                                                self._format_url_address(controller_address)})
                configdata[family_name].update({'subnet_network_url':
                                                self._format_url_address(str(subnet.network))})
            else:
                if controller_address is not None:
                    configdata[family_name].update({'controller_address_url':
                                                self._format_url_address(controller_address)})
                else:
                    configdata[family_name].update({'controller_address_url': None})

                if subnet.network is not None:
                    configdata[family_name].update({'subnet_network_url':
                                                self._format_url_address(str(subnet.network))})
                else:
                    configdata[family_name].update({'subnet_network_url': None})

        # Convert the dash to underscore because puppet parameters cannot have
        # dashes
        networktype = networktype.replace('-', '_')

        for family in configdata:
            config[f'platform::network::{networktype}::{family}::params::subnet_version'] = \
                configdata[family]['subnet_version']
            config[f'platform::network::{networktype}::{family}::params::subnet_network'] = \
                configdata[family]['subnet_network']
            config[f'platform::network::{networktype}::{family}::params::subnet_network_url'] = \
                configdata[family]['subnet_network_url']
            config[f'platform::network::{networktype}::{family}::params::subnet_prefixlen'] = \
                configdata[family]['subnet_prefixlen']
            config[f'platform::network::{networktype}::{family}::params::subnet_netmask'] = \
                configdata[family]['subnet_netmask']
            config[f'platform::network::{networktype}::{family}::params::subnet_start'] = \
                configdata[family]['subnet_start']
            config[f'platform::network::{networktype}::{family}::params::subnet_end'] = \
                configdata[family]['subnet_end']
            config[f'platform::network::{networktype}::{family}::params::controller_address'] = \
                configdata[family]['controller_address']
            config[f'platform::network::{networktype}::{family}::params::controller_address_url'] = \
                configdata[family]['controller_address_url']
            config[f'platform::network::{networktype}::{family}::params::controller0_address'] = \
                configdata[family]['controller0_address']
            config[f'platform::network::{networktype}::{family}::params::controller1_address'] = \
                configdata[family]['controller1_address']
            config[f'platform::network::{networktype}::{family}::params::controller_unit_addresses'] = \
                configdata[family]['controller_unit_addresses']

        if network.primary_pool_family \
                and (network.primary_pool_family).lower() in configdata.keys():
            family = network.primary_pool_family.lower()
            config[f'platform::network::{networktype}::params::subnet_version'] = \
                configdata[family]['subnet_version']
            config[f'platform::network::{networktype}::params::subnet_network'] = \
                configdata[family]['subnet_network']
            config[f'platform::network::{networktype}::params::subnet_network_url'] = \
                configdata[family]['subnet_network_url']
            config[f'platform::network::{networktype}::params::subnet_prefixlen'] = \
                configdata[family]['subnet_prefixlen']
            config[f'platform::network::{networktype}::params::subnet_netmask'] = \
                configdata[family]['subnet_netmask']
            config[f'platform::network::{networktype}::params::subnet_start'] = \
                configdata[family]['subnet_start']
            config[f'platform::network::{networktype}::params::subnet_end'] = \
                configdata[family]['subnet_end']
            config[f'platform::network::{networktype}::params::controller_address'] = \
                configdata[family]['controller_address']
            config[f'platform::network::{networktype}::params::controller_address_url'] = \
                configdata[family]['controller_address_url']
            config[f'platform::network::{networktype}::params::controller0_address'] = \
                configdata[family]['controller0_address']
            config[f'platform::network::{networktype}::params::controller1_address'] = \
                configdata[family]['controller1_address']
            config[f'platform::network::{networktype}::params::controller_unit_addresses'] = \
                configdata[family]['controller_unit_addresses']
        else:
            LOG.error(f"Network {network.name}, type {network.type} does not have a valid"
                      f" primary pool address family: {network.primary_pool_family}.")

        return config

    def _get_pxeboot_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_PXEBOOT)

    def _get_mgmt_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_MGMT)

    def _get_oam_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_OAM)

    def _get_cluster_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_CLUSTER_HOST)

    def _get_ironic_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_IRONIC)

    def _get_storage_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_STORAGE)

    def _get_admin_interface_config(self):
        return self._get_interface_config(constants.NETWORK_TYPE_ADMIN)

    def _get_network_gateway_config(self, networktype, config):
        try:
            network = self.dbapi.network_get_by_type(networktype)
        except exception.NetworkTypeNotFound:
            LOG.debug(f"Network type {networktype} not found")
            return {}

        net_pools = self.dbapi.network_addrpool_get_by_network_id(network.id)
        pool_uuid_list = list()
        if net_pools:
            for net_pool in net_pools:
                pool_uuid_list.append(net_pool.address_pool_uuid)
        else:
            # we are coming from an upgrade without data-migration implemented for the
            # dual stack feature
            LOG.warning(f"Network {network.name} does not have network to address pool objects")
            pool_uuid_list.append(network.pool_uuid)

        configdata = dict()
        for pool_uuid in pool_uuid_list:
            address_pool = self.dbapi.address_pool_get(pool_uuid)

            family = IPv4 if address_pool.family == constants.IPV4_FAMILY else IPv6
            configdata.update({family: {}})

            try:
                gateway_address = self._get_address_by_name_and_family(
                    constants.CONTROLLER_GATEWAY, address_pool.family, networktype).address
            except exception.AddressNotFoundByNameAndFamily:
                gateway_address = None
            configdata[family].update({'gateway_address': gateway_address})

        for family in configdata:
            config.update({f'platform::network::{networktype}::{family}::params::gateway_address':
                                configdata[family]['gateway_address']})

        if network.primary_pool_family \
                and (network.primary_pool_family).lower() in configdata.keys():
            family = network.primary_pool_family.lower()
            config.update({f'platform::network::{networktype}::params::gateway_address':
                                configdata[family]['gateway_address']})
        else:
            LOG.error(f"Network {network.name}, type {network.type} does not have a valid"
                      f" primary pool address family: {network.primary_pool_family}.")

        return config

    def _get_blackhole_address(self):
        """ returm the address to be added as a blackhole route to be used when an address
            needs to be provided to the configuration but it is not used and traffic to be discarded
        """
        config = dict()

        # RFC6666
        config.update({'platform::network::blackhole::ipv6_subnet': "100::/64"})
        config.update({'platform::network::blackhole::ipv6_host': "100::1"})

        # there is no specification for IPv4, selecting a single host address, as more is not needed
        # creating a list of possible candidates:
        ipv4_blackhole_list = ["169.254.254.254/32",  # preferred option, non-routable address
                               "169.254.127.254/32",  # non-routable address
                               "169.254.64.254/32",   # non-routable address
                               "192.168.254.254/32",  # address in the private network range
                               "192.168.127.254/32",  # address in the private network range
                               "192.168.64.254/32",  # address in the private network range
                               "10.254.254.254/32",   # address in the private network range
                               "10.254.127.254/32",   # address in the private network range
                               "10.254.64.254/32",   # address in the private network range
                               "172.16.254.254/32",   # address in the private network range
                               "172.16.127.254/32",   # address in the private network range
                               "172.16.64.254/32"]   # address in the private network range
        addr_pool_list = self.dbapi.address_pools_get_all()
        for subnet in ipv4_blackhole_list:
            overlap = False
            for pool in addr_pool_list:
                try:
                    blackhole_net = ipaddress.ip_network(subnet, strict=False)
                    pool_net = ipaddress.ip_network(f"{pool.network}/{pool.prefix}", strict=False)
                    if blackhole_net.overlaps(pool_net):
                        overlap = True
                except ValueError as e:
                    LOG.info(f"Error: Invalid network address provided: {e}")
                    overlap = False
            if not overlap:
                config.update({'platform::network::blackhole::ipv4_subnet': subnet})
                config.update({'platform::network::blackhole::ipv4_host': subnet.split('/')[0]})
                break

        if 'platform::network::blackhole::ipv4_host' not in config.keys():
            LOG.error("cannot select an IPv4 address from the blackhole candidate list")

        return config

    def _set_ptp_instance_gnss_monitor_global_parameters(
        self, instance, ptp_parameters_instance
    ):
        default_global_parameters = {
            "satellite_count": constants.PTP_GNSS_MONITOR_SATELLITE_COUNT,
            "signal_quality_db": constants.PTP_GNSS_MONITOR_SIGNAL_QUALITY_DB_VALUE,
        }
        default_cmdline_opts = ""

        # Add default global parameters the instance
        instance["global_parameters"] = default_global_parameters
        instance["cmdline_opts"] = default_cmdline_opts

        for global_param in ptp_parameters_instance:
            # Add the supplied instance parameters to global_parameters
            if instance["uuid"] in global_param["owners"]:
                instance["global_parameters"][global_param["name"]] = global_param[
                    "value"
                ]
            if "cmdline_opts" in instance["global_parameters"]:
                cmdline = instance["global_parameters"].pop("cmdline_opts")
                quotes = {"'", "\\'", '"', '\\"'}
                for quote in quotes:
                    cmdline = cmdline.strip(quote)
                instance["cmdline_opts"] = cmdline

        allowed_instance_fields = ["global_parameters", "cmdline_opts"]
        monitoring_config = {r: instance[r] for r in allowed_instance_fields}

        return monitoring_config

    def _set_ptp_instance_global_parameters(self, ptp_instances, ptp_parameters_instance):
        default_global_parameters = {
            # Default ptp4l parameters were determined during the original integration of PTP.
            # These defaults maintain the same PTP behaviour as single instance implementation.
            'ptp4l': {
                'tx_timestamp_timeout': constants.PTP_TX_TIMESTAMP_TIMEOUT,
                'summary_interval': constants.PTP_SUMMARY_INTERVAL,
                'clock_servo': constants.PTP_CLOCK_SERVO_LINREG,
                'network_transport': constants.PTP_NETWORK_TRANSPORT_IEEE_802_3,
                'time_stamping': constants.PTP_TIME_STAMPING_HARDWARE,
                'delay_mechanism': constants.PTP_DELAY_MECHANISM_E2E
            },
            'phc2sys': {},
            # Default ts2phc paramters taken from the user documentation for
            # Intel E810-XXVDA4T NICs
            'ts2phc': {
                'ts2phc.pulsewidth': constants.PTP_TS2PHC_PULSEWIDTH_100000000,
                'leapfile': constants.PTP_LEAPFILE_PATH
            },
            'synce4l': {},
            'dpll-mgr': {}
        }

        default_cmdline_opts = {
            'ptp4l': '',
            'phc2sys': '-a -r -R 2 -u 600',
            'ts2phc': '-s nmea',
            'synce4l': '',
            'dpll-mgr': ''
        }

        default_pmc_parameters = {
            'clockClass': constants.PTP_PMC_CLOCK_CLASS,
            'clockAccuracy': constants.PTP_PMC_CLOCK_ACCURACY,
            'offsetScaledLogVariance': constants.PTP_PMC_OFFSET_SCALED_LOG_VARIANCE,
            'currentUtcOffset': constants.PTP_PMC_CURRENT_UTC_OFFSET,
            'leap61': constants.PTP_PMC_LEAP61,
            'leap59': constants.PTP_PMC_LEAP59,
            'currentUtcOffsetValid': constants.PTP_PMC_CURRENT_UTC_OFFSET_VALID,
            'ptpTimescale': constants.PTP_PMC_PTP_TIMESCALE,
            'timeTraceable': constants.PTP_PMC_TIME_TRACEABLE,
            'frequencyTraceable': constants.PTP_PMC_FREQUENCY_TRACEABLE,
            'timeSource': constants.PTP_PMC_TIME_SOURCE
        }

        default_device_parameters = {
            'extended_tlv': constants.PTP_SYNCE_EXTERNAL_TLV,
            'network_option': constants.PTP_SYNCE_NETWORK_OPTION,
            'recover_time': constants.PTP_SYNCE_RECOVER_TIME,
        }

        ptp_config = {}

        for instance in ptp_instances:
            # Add default global parameters the instance
            instance['global_parameters'] = {}

            # instance["section_parameters"] format:
            # {'sectionA': [
            #    {'paramA': valueA},
            #    {'paramA': valueA1}, <---repetitive paramA
            #    {'paramB': valueB}
            #   ],
            #  'sectionB':[..],
            #  ..
            # }
            instance["section_parameters"] = {}
            instance['cmdline_opts'] = ""
            instance['global_parameters'].update(default_global_parameters[instance['service']])
            instance['cmdline_opts'] = default_cmdline_opts[instance['service']]
            instance['interfaces'] = []
            instance['pmc_gm_settings'] = {}
            instance['device_parameters'] = {}
            instance['gnss_uart_disable'] = False
            instance['external_sources'] = []
            instance['monitoring_parameters'] = {}

            # Additional defaults for ptp4l instances
            if instance['service'] == constants.PTP_INSTANCE_TYPE_PTP4L:
                uds_address_path = '/var/run/' + instance['service'] + '-' + instance['name']
                instance['global_parameters'].update({
                    'message_tag': instance['name'],
                    'uds_address': uds_address_path,
                    'uds_ro_address': uds_address_path + 'ro'
                })
            elif instance['service'] == constants.PTP_INSTANCE_TYPE_PHC2SYS:
                instance['global_parameters'].update({
                    'message_tag': instance['name']
                })
            elif instance['service'] == constants.PTP_INSTANCE_TYPE_SYNCE4L:
                smc_socket_path = '/var/run/synce4l_socket_%s' % instance['name']
                instance['global_parameters'].update({
                    'message_tag': instance['name'],
                    'smc_socket_path': smc_socket_path,
                    'smc_ro_socket_path': smc_socket_path + 'ro',
                })
                instance['device_parameters'].update(default_device_parameters)
            elif instance['service'] == constants.PTP_INSTANCE_TYPE_TS2PHC:
                uds_address_path = '/var/run/' + instance['service'] + '-' + instance['name']
                instance['global_parameters'].update({
                    'message_tag': instance['name'],
                    'uds_address': uds_address_path,
                })

            for global_param in ptp_parameters_instance:
                is_instance_param = instance["uuid"] in global_param["owners"]
                # Add the supplied instance parameters to global_parameters
                if is_instance_param and global_param["section"] == "global":
                    if instance['service'] != constants.PTP_INSTANCE_TYPE_SYNCE4L:
                        instance['global_parameters'][global_param['name']] = global_param['value']
                    else:
                        # Separate the global and device parameters for synce4l
                        if global_param['name'] in ['logging_level', 'use_syslog',
                                                    'verbose', 'message_tag',
                                                    'smc_socket_path']:
                            instance['global_parameters'][global_param['name']] = global_param['value']
                            # smc_ro_socket_path is auto-derived from
                            # smc_socket_path (read-only socket = control socket
                            # path + 'ro'); it is not user-settable. When the
                            # user overrides smc_socket_path, re-derive it so the
                            # two stay consistent.
                            if global_param['name'] == 'smc_socket_path':
                                instance['global_parameters']['smc_ro_socket_path'] = \
                                    global_param['value'] + 'ro'
                        else:
                            instance['device_parameters'][global_param['name']] = global_param['value']
                # Add the supplied instance parameters other than global section to section_parameters
                elif is_instance_param:
                    # section parameters except global
                    # To avoid peer_address: ::1 or UDPv6: ::1 on yaml dump, forcing quote for value
                    key_value = {global_param["name"]: self.quoted_str(global_param["value"])}
                    if global_param["section"] not in instance["section_parameters"]:
                        instance["section_parameters"][global_param["section"]] = [key_value]
                    else:
                        instance["section_parameters"][global_param["section"]].append(key_value)

                if 'cmdline_opts' in instance['global_parameters']:
                    cmdline = instance['global_parameters'].pop('cmdline_opts')
                    quotes = {"'", "\\'", '"', '\\"'}
                    for quote in quotes:
                        cmdline = cmdline.strip(quote)
                    instance['cmdline_opts'] = cmdline

                # Move out special gnss_uart_disable from ts2phc's global_parameters
                if instance['service'] == constants.PTP_INSTANCE_TYPE_TS2PHC:
                    if 'gnss_uart_disable' in instance['global_parameters']:
                        tmp = instance['global_parameters'].pop('gnss_uart_disable')
                        instance['gnss_uart_disable'] = tmp.lower() == 'true'

            # For HA-enabled phc2sys, derive the read-only management socket
            # path from the control socket path (+ 'ro'), Derived value overrides any
            # user-supplied one; only the rendered instance config is changed.
            if (instance['service'] == constants.PTP_INSTANCE_TYPE_PHC2SYS and
                    instance['global_parameters'].get('ha_enabled') == '1'):
                ha_socket = instance['global_parameters'].get(
                    'ha_phc2sys_com_socket', constants.PTP_PHC2SYS_HA_SOCKET_PATH)
                instance['global_parameters']['ha_phc2sys_com_ro_socket'] = ha_socket + 'ro'

            if instance['service'] == constants.PTP_INSTANCE_TYPE_PTP4L:
                # Add pmc parameters so that they can be set by puppet
                instance['pmc_gm_settings'].update(default_pmc_parameters)
                for key in default_pmc_parameters:
                    if key in instance['global_parameters'].keys():
                        instance['pmc_gm_settings'][key] = instance['global_parameters'][key]
                # currentUtcOffsetValid is a special case, it is not a valid parameter to leave
                # in the global_parameters section of the ptp4l config
                if 'currentUtcOffsetValid' in instance['global_parameters']:
                    instance['global_parameters'].pop('currentUtcOffsetValid')
                # utc_offset is another special case. It has different naming from its pmc
                # parameter and needs to be renamed to 'currentUtcOffset'
                # It should still be left in the global section of the ptp4l config
                if 'utc_offset' in instance['global_parameters']:
                    instance['pmc_gm_settings']['currentUtcOffset'] = \
                        instance['global_parameters']['utc_offset']

                if (instance['global_parameters']['time_stamping'] ==
                        constants.PTP_TIME_STAMPING_HARDWARE):
                    instance['global_parameters'][constants.PTP_PARAMETER_BC_JBOD] = (
                        constants.PTP_BOUNDARY_CLOCK_JBOD_1)

        # Convert list to dict and return
        for instance in ptp_instances:
            ptp_config[instance['name']] = instance
        return ptp_config

    def _prune_ptp_config_fields(self, ptp_instances):
        allowed_instance_fields = ['global_parameters', 'interfaces', 'name', 'service',
                                   'cmdline_opts', 'id', 'pmc_gm_settings', 'device_parameters',
                                   'gnss_uart_disable', 'external_sources', 'monitoring_parameters',
                                   'section_parameters', 'config_json']
        for instance_name in ptp_instances:
            instance = ptp_instances[instance_name]
            pruned_instance = {r: instance[r] for r in allowed_instance_fields
                               if r in instance}
            pruned_instance['_name'] = pruned_instance.pop('name')
            ptp_instances[instance_name] = pruned_instance
        return ptp_instances

    def _set_ptp_instance_dpll_mgr_config(self, ptp_config):
        """Assemble dpll-mgr JSON config from section parameters.

        Two sources, in priority order, for each dpll-mgr instance:
        1. Raw 'config_json' row (fallback / escape hatch): decode the single
           row into the full nested config verbatim.
        2. Structured 'config' section (story 2011783): flat name=value tunables
           merged over the shipped template, with channels and PTP domain
           derived from the named per-host ptp4l/ts2phc instances.

        The two are mutually exclusive per instance (enforced at the API); if
        both are somehow present the raw blob wins and a warning is logged.

        The result is stored as 'config_json' in the instance dict. This path
        is TOTAL by construction: apply-time (Layer-2) validation guarantees a
        structured config's references resolve, so the structured branch never
        emits {} and never omits the instance. On an unexpected unresolved
        reference (e.g. a race with instance deletion) it logs an error and
        renders the shipped default template rather than stubbing (a {}
        crash-loops the daemon; omitting the instance makes puppet stop the
        running daemon).

        A build of the per-host sibling-instance lookup (name -> service) and
        a per-ptp4l-instance domainNumber map (name -> domain) is needed for
        structured derivation; the domain is taken from the backhaul ptp4l the
        instance names in channel_ptp_bh.
        """
        # Build the per-host sibling-instance lookup once (name -> service)
        # and build a map of ptp4l instance name -> domainNumber so each
        # dpll-mgr derives its PTP domain from the SPECIFIC backhaul ptp4l it
        # names in channel_ptp_bh. A host may run several ptp4l instances (e.g.
        # a PTS backhaul and an L2 fronthaul); keying off the named backhaul
        # avoids picking an arbitrary ptp4l's domain by iteration order. Render
        # is already per host (ptp_config holds only this host's instances).
        instance_lookup = {}
        ptp4l_domain_by_name = {}
        for other_name, other in ptp_config.items():
            svc = other.get('service')
            instance_lookup[other_name] = svc
            if svc == constants.PTP_INSTANCE_TYPE_PTP4L:
                dn = other.get('global_parameters', {}).get('domainNumber')
                if dn is not None:
                    try:
                        ptp4l_domain_by_name[other_name] = int(dn)
                    except (TypeError, ValueError):
                        pass

        for instance_name in ptp_config:
            instance = ptp_config[instance_name]
            if instance.get('service') != constants.PTP_INSTANCE_TYPE_DPLL_MGR:
                continue

            section_params = instance.get('section_parameters', {})
            has_raw = 'config_json' in section_params
            has_structured = 'config' in section_params

            if has_raw and has_structured:
                LOG.warning("dpll-mgr instance '%s' has both a raw config_json "
                            "and a structured 'config' section; using the raw "
                            "config_json (sections are mutually exclusive)."
                            % instance_name)

            if has_raw:
                dpll_config = {}
                for param_dict in section_params['config_json']:
                    raw_value = param_dict.get('config_json', '')
                    if isinstance(raw_value, str):
                        raw_value = raw_value.strip("'")
                    try:
                        dpll_config = json.loads(raw_value)
                    except (json.JSONDecodeError, TypeError):
                        LOG.error("Failed to decode dpll-mgr config_json "
                                  "for instance '%s'" % instance_name)
                section_params.pop('config_json')
                section_params.pop('config', None)
                instance['config_json'] = dpll_config
                continue

            if has_structured:
                # Flatten the 'config' section rows into a flat dict, stripping
                # the quoted_str wrapping (mirrors the config_json handling).
                structured = {}
                for param_dict in section_params['config']:
                    for key, value in param_dict.items():
                        if isinstance(value, str):
                            value = value.strip("'")
                        structured[key] = value
                section_params.pop('config')
                # Derive the PTP domain from the backhaul ptp4l THIS instance
                # names in channel_ptp_bh, not an arbitrary host-global ptp4l.
                # An explicit ptp_domain_number in the structured block still
                # wins (handled in build_overlay). A uds: override or an
                # unresolved/missing backhaul reference yields None here, so the
                # template default domain applies; a genuinely invalid instance
                # reference is still rejected downstream by derive_channels.
                backhaul_ref = structured.get('channel_ptp_bh')
                domain_from_backhaul = ptp4l_domain_by_name.get(backhaul_ref)
                try:
                    merged = dpll_tmpl.render_config(
                        structured, instance_lookup, domain_from_backhaul)
                    instance['config_json'] = merged
                except dpll_tmpl.DpllMgrConfigError as e:
                    # Defensive: Layer-2 should have caught this at apply. There
                    # is no rendered last-good blob to fall back on in this
                    # path, so render the shipped template -- the daemon gets a
                    # complete, valid (if generic) config rather than a
                    # crash-looping {} stub, and the instance is never omitted
                    # (which would make puppet stop the running daemon).
                    LOG.error("dpll-mgr instance '%s' structured config "
                              "unresolved at render (%s); rendering the "
                              "default template."
                              % (instance_name, str(e)))
                    instance['config_json'] = \
                        dpll_tmpl.get_default_template()
                continue

            # Neither source present: preserve existing behaviour (empty dict;
            # the instance has no config yet).
            instance['config_json'] = {}

    def _set_ptp_instance_interfaces(self, host, ptp_instances, ptp_interfaces):
        allowed_interface_fields = ['ifname',
                                    'port_names',
                                    'parameters',
                                    'uuid']

        for instance in ptp_instances:
            for iface in ptp_interfaces:
                # Find the interfaces that belong to this instance
                if iface['ptp_instance_id'] == ptp_instances[instance]['id']:
                    iface['parameters'] = {}
                    # Find the underlying port name for the interface because
                    # ptp can't use the custom interface name (exception: AE)
                    for hostinterface in iface['interface_names']:
                        temp_host = hostinterface.split('/')[0]
                        temp_interface = hostinterface.split('/')[1]
                        if host.hostname == temp_host:
                            iinterface = self.context['interfaces'].get(temp_interface)
                            if (iinterface is None or iinterface.ihost_uuid != host.uuid):
                                iinterface = self.dbapi.iinterface_get(
                                    temp_interface, host.uuid)
                            if iinterface['iftype'] == constants.INTERFACE_TYPE_AE:
                                if_devices = [temp_interface]
                            elif iinterface['iftype'] == constants.INTERFACE_TYPE_VLAN:
                                if_devices = [interface.get_interface_os_ifname(
                                    self.context, iinterface)]
                            else:
                                if_devices = interface.get_interface_devices(
                                    self.context, iinterface)
                            iface['port_names'] = if_devices
                            iface['ifname'] = temp_interface

                            # Prune fields and add the interface to the
                            # instance
                            pruned_iface = \
                                {r: iface[r] for r in allowed_interface_fields}
                            ptp_instances[instance]['interfaces'].append(
                                pruned_iface)

        return ptp_instances

    def _set_ptp_instance_interface_parameters(self, host, ptp_instances, ptp_parameters_interface):

        default_interface_parameters = {
            'ptp4l': {},
            'phc2sys': {},
            'ha_phc2sys': {
                'ha_priority': '0'
            },
            'ts2phc': {
                'ts2phc.extts_polarity': 'rising'
            },
            'clock': {},
            'synce4l': {
                'tx_heartbeat_msec': constants.PTP_SYNCE_TX_HEARTBEAT_MSEC,
                'rx_heartbeat_msec': constants.PTP_SYNCE_RX_HEARTBEAT_MSEC,
            },
            'dpll-mgr': {}
        }

        for instance in ptp_instances:
            current_instance = ptp_instances[instance]
            for iface in current_instance['interfaces']:
                # Add default interface values
                iface['parameters'].update(default_interface_parameters
                                          [current_instance['service']])
                # Handle HA phc2sys
                if current_instance['service'] == constants.PTP_INSTANCE_TYPE_PHC2SYS:
                    if 'ha_enabled' in current_instance['global_parameters'] and \
                            current_instance['global_parameters']['ha_enabled'] == '1':
                        iface['parameters'].update(default_interface_parameters
                                                   ['ha_phc2sys'])
                # Handle synce4l dynamic parameters
                if current_instance['service'] == constants.PTP_INSTANCE_TYPE_SYNCE4L:
                    base_port = None
                    port_name = iface['port_names'][0]
                    if port_name:
                        base_port = self._get_base_port(host, port_name)
                    # Handle synce4l external source parameters
                    _ext_src = self._set_external_source_parameters(
                        iface['uuid'],
                        ptp_parameters_interface,
                        base_port)
                    if _ext_src:
                        current_instance['external_sources'].append(_ext_src)
                # Add supplied params to the interface
                for param in ptp_parameters_interface:
                    if iface['uuid'] in param['owners']:
                        iface['parameters'][param['name']] = param['value']

        # Deduplicate port sections for synce4l instances.
        # Multiple ptp-interfaces may share the same port (e.g., one for GNSS
        # ext_src and one for SyncE ext_src). Merge their parameters into a
        # single interface entry to avoid duplicate [port] sections in config.
        for instance in ptp_instances:
            current_instance = ptp_instances[instance]
            if current_instance['service'] != constants.PTP_INSTANCE_TYPE_SYNCE4L:
                continue
            seen_ports = {}
            deduplicated = []
            for iface in current_instance['interfaces']:
                port_key = tuple(iface['port_names'])
                if port_key in seen_ports:
                    # Merge parameters into the first occurrence
                    seen_ports[port_key]['parameters'].update(
                        iface['parameters'])
                else:
                    seen_ports[port_key] = iface
                    deduplicated.append(iface)
            current_instance['interfaces'] = deduplicated

        return ptp_instances

    def _set_synce4l_dpll_parameters(self, host, ptp_instances):
        """Auto-populate clock_id and module_name for synce4l DPLL netlink mode.

        For synce4l instances using ice-based NICs, the DPLL netlink interface
        requires clock_id (from phys_switch_id) and module_name (from port driver).
        Without these, synce4l falls into legacy sysfs mode which requires the
        removed eec_get_state_cmd.

        Only sets these if not already user-specified.
        """
        for instance_name in ptp_instances:
            instance = ptp_instances[instance_name]
            if instance.get('service') != constants.PTP_INSTANCE_TYPE_SYNCE4L:
                continue

            # Skip if user already provided these parameters
            device_params = instance.get('device_parameters', {})
            if device_params.get('clock_id') and device_params.get('module_name'):
                continue

            # Get the first interface's base port to determine NIC driver and clock_id
            interfaces = instance.get('interfaces', [])
            if not interfaces:
                continue

            port_names = interfaces[0].get('port_names', [])
            if not port_names:
                continue

            port_name = port_names[0]
            base_port = self._get_base_port(host, port_name)
            if not base_port:
                base_port = port_name

            # Look up port driver from DB
            host_port_list = self.dbapi.ethernet_port_get_by_host(host.id)
            port_obj = self._find_port_by_name(host_port_list, base_port)
            if not port_obj:
                continue
            port_driver = port_obj.get('driver', '')

            if port_driver != 'ice':
                continue

            # Determine NIC type for DPLL netlink configuration.
            # All ice-driver NICs use DPLL netlink mode with clock_id +
            # module_name. The difference is the DPLL module identity:
            #   E825 (GNR-D): module_name=zl3073x, clock_id from sysfs
            #     /sys/module/zl3073x/parameters/clock_id (firmware ID)
            #   E810/E830: module_name=ice, clock_id derived from base
            #     port MAC as EUI-64 (same value as phys_switch_id)
            is_gnrd = self._is_gnrd(host_port_list, base_port)

            # Set module_name based on NIC type
            if not device_params.get('module_name'):
                if is_gnrd:
                    instance['device_parameters']['module_name'] = 'zl3073x'
                else:
                    instance['device_parameters']['module_name'] = 'ice'

            # Derive clock_id based on NIC type.
            if not device_params.get('clock_id'):
                if is_gnrd:
                    # E825/zl3073x: clock_id is a random value assigned
                    # at kernel module probe time and changes on every
                    # reboot. Skip setting it here; puppet will read
                    # the current value from local sysfs on the target
                    # host before starting synce4l.
                    pass
                else:
                    # E810/E830: EUI-64 derived from base port MAC.
                    # Uses DB value to avoid sysfs reads on remote
                    # DX controllers during hiera generation.
                    base_mac = getattr(port_obj, 'mac', '')
                    if base_mac:
                        mac_hex = base_mac.replace(':', '').lower()
                        if len(mac_hex) == 12:
                            eui64 = mac_hex[:6] + 'ffff' + mac_hex[6:]
                            clock_id = str(int(eui64, 16))
                            instance['device_parameters'][
                                'clock_id'] = clock_id
                        else:
                            LOG.warning(
                                "Invalid MAC '%s' for base port %s"
                                % (base_mac, base_port))
                    else:
                        LOG.warning(
                            "Cannot find MAC for base port %s on "
                            "host %s for synce4l clock_id"
                            % (base_port, host.hostname))

        return ptp_instances

    def _set_ptp_instance_monitoring_parameters(self, ptp_instances, ptp_parameters_monitoring):
        """Set PTP monitoring parameters for each PTP instance.

        The monitoring parameters are added to the puppet hieradata and written to a
        instance-monitoring.conf file. This file can be consumed by collectd and ptp-notification
        to set instance specific monitoring thresholds.
        """

        # Default parameter values
        default_monitoring_parameters = {
            'ptp4l': {
                'holdover_seconds': constants.PTP_MONITORING_HOLDOVER_SECONDS,
                'offset_threshold_minor_nsec': constants.PTP_MONITORING_OFFSET_THRESHOLD_MINOR_NSEC,
                'offset_threshold_major_nsec': constants.PTP_MONITORING_OFFSET_THRESHOLD_MAJOR_NSEC
            },
            'phc2sys': {
                'holdover_seconds': constants.PTP_MONITORING_HOLDOVER_SECONDS,
                'offset_threshold_minor_nsec': constants.PTP_MONITORING_OFFSET_THRESHOLD_MINOR_NSEC,
                'offset_threshold_major_nsec': constants.PTP_MONITORING_OFFSET_THRESHOLD_MAJOR_NSEC
            },
            'ts2phc': {
                'holdover_seconds': constants.PTP_MONITORING_HOLDOVER_SECONDS,
                'locked_to_holdover_threshold_seconds': constants.PTP_MONITORING_LOCKED_TO_HOLDOVER_THRESHOLD_SECONDS
            },
            'clock': {
                'holdover_seconds': constants.PTP_MONITORING_HOLDOVER_SECONDS,
                'locked_to_holdover_threshold_seconds': constants.PTP_MONITORING_LOCKED_TO_HOLDOVER_THRESHOLD_SECONDS
            },
            'synce4l': {
                'holdover_ql': constants.PTP_SYNCE_HOLDOVER_QL,
                'freerun_ql': constants.PTP_SYNCE_FREERUN_QL,
                'holdover_seconds': constants.PTP_SYNCE_HOLDOVER_SECONDS,
                'source': constants.PTP_SYNCE_SOURCE_PRIORITY,
            },
            'dpll-mgr': {}
        }
        for instance_name in ptp_instances:
            instance = ptp_instances[instance_name]
            if 'monitoring_parameters' not in instance:
                instance['monitoring_parameters'] = {}

            # Add default monitoring parameters to the instance
            instance['monitoring_parameters'].update(
                default_monitoring_parameters[instance['service']]
            )

            # Add supplied monitoring parameters to the instance and remove them
            # from section_parameters if present
            # Will override default values if the same parameter is supplied
            for param in ptp_parameters_monitoring:
                if param['section'] == 'monitoring' and instance['uuid'] in param['owners']:
                    instance['monitoring_parameters'][param['name']] = param['value']
            if (
                'section_parameters' in instance and
                instance['section_parameters'].get('monitoring')
            ):
                instance['section_parameters'].pop('monitoring')

            # For synce4l instances, auto-populate the interface field from
            # the assigned ptp-interface if not explicitly set by the user.
            # The collectd synce plugin requires this field to function.
            # Also set smc_socket_path based on instance name.
            if instance['service'] == constants.PTP_INSTANCE_TYPE_SYNCE4L:
                if 'smc_socket_path' not in instance['monitoring_parameters']:
                    instance['monitoring_parameters']['smc_socket_path'] = (
                        '/var/run/synce4l_socket_%s' % instance_name)
                if 'interface' not in instance['monitoring_parameters']:
                    interfaces = instance.get('interfaces', [])
                    if interfaces:
                        port_names = interfaces[0].get('port_names', [])
                        if port_names:
                            instance['monitoring_parameters']['interface'] = \
                                port_names[0]

        return ptp_instances

    def _set_ptp_gnss_state(self, nic_clock_config):
        GNSS_ENABLED_KEY = 'gnss_enabled'
        GNSS_ENABLED = '1'
        GNSS_DISABLED = '0'

        # Though GNR-D only has one GNSS, but keep the data structure with port
        # For future expansion for different port/NIC e.g. Westport
        gnss_pin_config = []
        for port, iface in nic_clock_config.items():
            if iface.get('parameters', {}):
                for param, value in iface['parameters'].items():
                    if param == GNSS_ENABLED_KEY:
                        if value in [GNSS_ENABLED, GNSS_DISABLED]:
                            gnss_pin_config.append(
                                {'port_names': port,
                                 'base_port': iface['base_port'],
                                 GNSS_ENABLED_KEY: value}
                            )
                        else:
                            raise Exception(f'Invalid gnss_enabled: {value}')

        # GNR-D disables gnss on motherboard level but not port/NIC level
        # So ignore port but use pin_package_label instead
        gnrd_pin_values = {
            GNSS_DISABLED: {'pin_package_label': 'REF4P',
                            'state': 'disconnected'},
            GNSS_ENABLED: {'pin_package_label': 'REF4P',
                           'state': 'selectable'},
        }
        # Set is_gnss_enabled default GNSS_ENABLED to handle situations
        # e.g. user deletes the parameter, removes interface/host from ptp
        is_gnss_enabled = GNSS_ENABLED
        # If user configures gnss_enabled on multiple interfaces
        # Take GNSS_DISABLED 0 as preference
        for item in gnss_pin_config:
            if item[GNSS_ENABLED_KEY] == GNSS_DISABLED:
                is_gnss_enabled = GNSS_DISABLED

        return gnrd_pin_values[is_gnss_enabled]

    def _set_ptp_dpll_pin_config(self, nic_clocks, ptp_parameters_instance):
        """Generate DPLL pin priority/state config from section=dpll parameters.

        Reads pin_priority_* and pin_state_* parameters from clock instances
        and produces a list of pin config entries for puppet/script consumption.
        """
        PIN_MAP = {
            'gnss': {'group': 'gnss'},
            'synce': {'group': 'synce'},
            'ptp': {'group': 'ptp'},
            'ext': {'group': 'ext'},
        }

        configs = []
        clock_uuids = {nic_clocks[name]['uuid'] for name in nic_clocks}

        for param in ptp_parameters_instance:
            if param['section'] != 'dpll':
                continue
            # Check if this param belongs to a clock instance
            if not any(uuid in clock_uuids for uuid in param['owners']):
                continue

            name = param['name']
            value = param['value']

            if name.startswith('pin_priority_'):
                suffix = name[len('pin_priority_'):]
                if suffix not in PIN_MAP:
                    LOG.warning(f"Unknown dpll pin name: {suffix}")
                    continue
                try:
                    priority = int(value)
                except (ValueError, TypeError):
                    LOG.warning(f"Invalid dpll priority value: {value}")
                    continue
                entry = dict(PIN_MAP[suffix])
                entry['priority'] = priority
                configs.append(entry)

            elif name.startswith('pin_state_'):
                suffix = name[len('pin_state_'):]
                if suffix not in PIN_MAP:
                    LOG.warning(f"Unknown dpll pin name: {suffix}")
                    continue
                entry = dict(PIN_MAP[suffix])
                entry['state'] = value
                configs.append(entry)

        return configs

    def _generate_clock_port_dict(self, host, nic_clock_config, host_port_list):
        port_dict = {}
        for instance in nic_clock_config:
            for iface in nic_clock_config[instance]['interfaces']:
                # Rebuild list by port_names rather than interface names
                for port in iface['port_names']:
                    port_dict[port] = iface
                    port_dict[port]['base_port'] = ""
                    base_port = self._get_base_port(host, port)
                    if base_port:
                        port_dict[port]['base_port'] = base_port
        return port_dict

    def _find_port_by_name(self, host_port_list, port_name):
        """Find a port object by name from a list of port objects."""
        for p in host_port_list:
            if p.name == port_name:
                return p
        return None

    def _is_gnrd(self, host_port_list, port_name):
        """Detect if a port is on GNR-D (E825/zl3073x) hardware."""
        port_obj = self._find_port_by_name(host_port_list, port_name)
        if not port_obj:
            return False
        pdevice = getattr(port_obj, 'pdevice', '') or ''
        return 'E825' in pdevice

    def _get_base_port(self, host, port_name):
        base_port = ""
        host_port_list = self.dbapi.ethernet_port_get_by_host(host.id)
        # Get port 0 for the configured NIC
        for p in host_port_list:
            if port_name == p['name']:
                # Take the PCI address of the supplied port and replace the end
                # value with 0 to identify the base port on that nic
                port_pci_base = p['pciaddr'].split('.')[0] + ".0"
                # Find the port that has the matching pci address and take this
                # as the base port
                for q in host_port_list:
                    if q['pciaddr'] == port_pci_base:
                        base_port = q['name']
                        break
        return base_port

    def _get_ptp_dev_info(self, meta_params_dict):
        """Return external source pin info for synce4l config generation.

        All ice-driver NICs (E810, E825, E830) use DPLL netlink mode with
        board_label matching. The board_label value must match the kernel
        DPLL pin's board_label attribute exactly as reported by netlink.

        Pin label examples:
          E825 (GNR-D): GNSS_1PPS_IN, GNSS_10M_IN, 1EPPS_IN
          E810/E830:    GNSS-1PPS, SMA1, SMA2, U.FL1, U.FL2
        """
        pin = meta_params_dict['external_source']
        valid_directions = ['input', 'output']
        default_pin_map = {'SMA1': 'input',
                           'SMA2': 'output',
                           'U.FL1': 'input',
                           'U.FL2': 'output',
                           'GNSS-1PPS': 'input',
                           'GNSS_1PPS_IN': 'input',
                           'GNSS_10M_IN': 'input',
                           '1EPPS_IN': 'input',
                           }

        if pin not in default_pin_map:
            LOG.warning("Pin '%s' not in default_pin_map, "
                        "defaulting direction to 'input'" % pin)
        direction = meta_params_dict.get(
            'external_source_direction',
            default_pin_map.get(pin, 'input'))
        if direction not in valid_directions:
            LOG.error("Bad PTP pin direction: '%s'" % direction)
            return None
        return {'board_label': pin}

    def _ptp_parameters_interface_del(self, ptp_parameters_interface, param, iface_uuid):
        if len(param['owners']) > 1:
            param['owners'].remove(iface_uuid)
        else:
            ptp_parameters_interface.remove(param)

    def _set_external_source_parameters(self, iface_uuid, ptp_parameters_interface, base_port):
        if not base_port:
            LOG.warning('Cannot set synce4l external source, no base port')
            return

        default_params = {
            'input_QL': constants.PTP_SYNCE_EXTERNAL_INPUT_QL,
            'input_ext_QL': constants.PTP_SYNCE_EXTERNAL_INPUT_EXT_QL,
            'internal_prio': constants.PTP_SYNCE_INTERNAL_PRIO,
        }

        meta_params = ('external_source', 'external_source_direction')
        synce4l_params = ('input_QL', 'input_ext_QL', 'internal_prio',
                          'external_enable_cmd', 'external_disable_cmd',
                          'board_label', 'source_ports')

        # Handle meta parameters first (not forwarded to the sync4l config)
        meta_params_dict = {}
        for param in ptp_parameters_interface[:]:
            if iface_uuid not in param['owners']:
                continue
            if param['name'] in meta_params:
                meta_params_dict[param['name']] = param['value']
                self._ptp_parameters_interface_del(ptp_parameters_interface, param, iface_uuid)

        # Create the external source section
        external_source = {}
        if 'external_source' in meta_params_dict:
            info = self._get_ptp_dev_info(meta_params_dict)
            if info:
                external_source['name'] = meta_params_dict['external_source']
                external_source['params'] = default_params.copy()
                # All ice NICs use DPLL netlink mode: synce4l matches
                # pins by board_label. No sysfs enable/disable commands.
                external_source['params']['board_label'] = \
                    info['board_label']

        # Finish handling the real parameters (user overrides)
        if 'name' in external_source:
            for param in ptp_parameters_interface[:]:
                if iface_uuid not in param['owners']:
                    continue
                if param['name'] in synce4l_params:
                    external_source['params'].update({param['name']: param['value']})
                    self._ptp_parameters_interface_del(ptp_parameters_interface, param, iface_uuid)
        return external_source

    def _get_instance_ptp_config(self, host):

        if (host.clock_synchronization != constants.PTP):
            ptpinstance_enabled = False
            return {'platform::ptpinstance::enabled': ptpinstance_enabled}
        else:
            ptpinstance_enabled = True

        # Get the database entries for instances, interfaces, parameters, ports
        ptp_instances = self.dbapi.ptp_instances_get_list(host=host.id)
        ptp_interfaces = self.dbapi.ptp_interfaces_get_list(host=host.uuid)
        ptp_parameters_instance = self.dbapi.ptp_parameters_get_list_by_type(
                                  constants.PTP_PARAMETER_OWNER_INSTANCE)
        ptp_parameters_interface = self.dbapi.ptp_parameters_get_list_by_type(
                                   constants.PTP_PARAMETER_OWNER_INTERFACE)

        nic_clocks = {}
        nic_clock_config = {}
        nic_clock_config_extended = {}

        nic_clock_enabled = False
        ptp_instance_configs = []
        monitoring_instance_configs = []

        for index, instance in enumerate(ptp_instances):
            instance_dict = instance.as_dict()
            if instance_dict['service'] == constants.PTP_INSTANCE_TYPE_CLOCK:
                nic_clocks[instance_dict['name']] = instance_dict
                nic_clocks[instance_dict['name']]['interfaces'] = []
            elif instance_dict["service"] == constants.PTP_INSTANCE_TYPE_GNSS_MONITOR:
                instance_dict["interfaces"] = []
                monitoring_instance_configs.append(instance_dict)
            else:
                instance_dict['interfaces'] = []
                ptp_instance_configs.append(instance_dict)
        for index, iface in enumerate(ptp_interfaces):
            ptp_interfaces[index] = iface.as_dict()
        for index, param in enumerate(ptp_parameters_instance):
            ptp_parameters_instance[index] = param.as_dict()
        for index, param in enumerate(ptp_parameters_interface):
            ptp_parameters_interface[index] = param.as_dict()

        # Generate the nic clock config
        if len(nic_clocks) > 0:
            nic_clock_enabled = True
            host_port_list = self.dbapi.ethernet_port_get_by_host(host.id)
            nic_clock_config = self._set_ptp_instance_interfaces(host, nic_clocks, ptp_interfaces)
            nic_clock_config = self._set_ptp_instance_interface_parameters(host, nic_clock_config,
                                                                           ptp_parameters_interface)
            nic_clock_config = self._generate_clock_port_dict(host, nic_clock_config,
                                                              host_port_list)

            # 'clock' is used instead of clock_name, as single clock instance of 'clock' name
            # is assumed in collectd ptp extension
            nic_clock_config_extended = {
                'clock': {
                    'uuid': nic_clocks[clock_name]['uuid'],
                    'service': 'clock',
                } for clock_name in nic_clocks
            }
            nic_clock_config_extended = self._set_ptp_instance_monitoring_parameters(
                nic_clock_config_extended, ptp_parameters_instance
            )

        # Generate the gnss_pin_config for gnss enable/disable
        gnss_pin_config = self._set_ptp_gnss_state(nic_clock_config)
        LOG.info(f"PTP GNSS Config for host id {host.id}: {gnss_pin_config}")

        # Generate DPLL pin priority config from section=dpll params
        dpll_pin_config = self._set_ptp_dpll_pin_config(
            nic_clocks, ptp_parameters_instance)
        LOG.info(f"PTP DPLL Pin Config for host id {host.id}: {dpll_pin_config}")

        # Generate the ptp instance config if ptp is enabled
        if ptpinstance_enabled:
            ptp_config = self._set_ptp_instance_global_parameters(ptp_instance_configs,
                                                                  ptp_parameters_instance)
            ptp_config = self._set_ptp_instance_interfaces(host, ptp_config,
                                                           ptp_interfaces)
            ptp_config = self._set_ptp_instance_interface_parameters(host, ptp_config,
                                                                     ptp_parameters_interface)
            ptp_config = self._set_synce4l_dpll_parameters(host, ptp_config)
            ptp_config = self._set_ptp_instance_monitoring_parameters(ptp_config,
                                                                      ptp_parameters_instance)
            self._set_ptp_instance_dpll_mgr_config(ptp_config)
            ptp_config = self._prune_ptp_config_fields(ptp_config)
        else:
            ptp_config = {}
        LOG.info(f"PTP Config for host id {host.id}: {ptp_config}")
        # Generate the gnss-monitor config
        monitoring_enabled = False
        monitoring_config = {}
        len_monitoring_instance_configs = len(monitoring_instance_configs)

        if ptpinstance_enabled and len_monitoring_instance_configs > 0:
            # Only single gnss-monitor instance per host is allowed.
            if len_monitoring_instance_configs == 1:
                monitoring_enabled = True
                monitoring_config = self._set_ptp_instance_gnss_monitor_global_parameters(
                    monitoring_instance_configs[0], ptp_parameters_instance
                )
            else:
                LOG.warning(
                    f"PTP gnss-monitor instances are {len_monitoring_instance_configs > 1} on host id {host.id}."
                )

        return {
            'platform::ptpinstance::config': ptp_config,
            'platform::ptpinstance::enabled': ptpinstance_enabled,
            'platform::ptpinstance::gnss_monitor::monitoring_config': monitoring_config,
            'platform::ptpinstance::gnss_monitor::monitoring_enabled': monitoring_enabled,
            'platform::ptpinstance::nic_clock::nic_clock_config': nic_clock_config,
            'platform::ptpinstance::nic_clock::nic_clock_config_extended': nic_clock_config_extended,
            'platform::ptpinstance::nic_clock::nic_clock_enabled': nic_clock_enabled,
            'platform::ptpinstance::gnss_state::gnss_pin_config': gnss_pin_config,
            'platform::ptpinstance::dpll_pin_config::configs': dpll_pin_config,
        }

    def _get_interface_config(self, networktype):
        config = {}
        network_interface = interface.find_interface_by_type(
            self.context, networktype)

        if network_interface:
            interface_name = interface.get_interface_os_ifname(
                self.context, network_interface)
            interface_devices = interface.get_interface_devices(
                self.context, network_interface)
            # Convert the dash to underscore because puppet parameters cannot
            # have dashes
            network = self.context['networks'].get(networktype, None)
            networktype = networktype.replace('-', '_')
            config.update({
                'platform::network::%s::params::interface_name' % networktype:
                    interface_name,
                'platform::network::%s::params::interface_devices' % networktype:
                    interface_devices,
                'platform::network::%s::params::mtu' % networktype:
                    network_interface.imtu
            })

            # Use interface_networks to get only addresses belonging to
            # THIS network, not all addresses on the interface.
            # This is critical when multiple networks share the same
            # interface (e.g., mgmt and cluster-host on AIO-DX).
            if network:
                network_id = network.id
                iface_networks = self.context['interface_networks'].get(
                    network_interface['ifname'], {})
                network_entry = iface_networks.get(network_id, {})
                addresses = network_entry.get('addresses', [])
            else:
                addresses = self.context['addresses'].get(
                    network_interface['ifname'], [])

            for address in addresses:
                family = "ipv4" if address.family == constants.IPV4_FAMILY else "ipv6"
                config.update({
                    f'platform::network::{networktype}::{family}::params::interface_address':
                        address.address
                })

            if network:
                prim_family = network.primary_pool_family.lower()
                for address in addresses:
                    family = "ipv4" if address.family == constants.IPV4_FAMILY else "ipv6"
                    if prim_family == family:
                        config.update({
                            f'platform::network::{networktype}::params::interface_address':
                                address.address
                        })
                        break
        return config
