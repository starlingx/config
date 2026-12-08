# Copyright (c) 2017-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import keyring
import os
import re
import numpy as np

from contextlib import suppress
from oslo_log import log as logging
from oslo_serialization import base64
from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import utils
from sysinv.common.utils import get_debian_codename
from sysinv.common import etcd
from sysinv.common import kubernetes

from tsconfig import tsconfig

from sysinv.puppet import base

HOSTNAME_CLUSTER_HOST_SUFFIX = '-cluster-host'
LOG = logging.getLogger(__name__)

codename = get_debian_codename()

# Import ruamel.yaml based on Debian version
if codename == constants.OS_DEBIAN_BULLSEYE:
    import ruamel.yaml as yaml
    from ruamel.yaml.compat import StringIO
else:
    from ruamel.yaml import YAML
    from io import StringIO
# Maximum CPU bitmask for DRBD cpu-mask configuration.
# The drbd-utils hex string buffer is 256 bytes (commit e404ad9),
# which holds 227 hex digits after accounting for separators and
# null terminator. Each hex digit represents 4 CPUs, giving a
# maximum of 227 * 4 = 908 CPUs.
CPU_MASK_MAX = 2 ** 908 - 1


class PlatformPuppet(base.BasePuppet):
    """Class to encapsulate puppet operations for platform configuration"""

    def get_static_config(self):
        config = {}
        config.update(self._get_static_software_config())
        config.update(self._get_static_etcd_version_config())
        return config

    def get_secure_static_config(self):
        config = {}
        config.update(self._get_secure_amqp_config())
        return config

    def get_system_config(self):
        config = {}
        config.update(self._get_system_config())
        config.update(self._get_amqp_config())
        config.update(self._get_haproxy_config())
        config.update(self._get_sdn_config())
        config.update(self._get_region_config())
        config.update(self._get_distributed_cloud_role())
        config.update(self._get_sm_config())
        config.update(self._get_drbd_sync_config())
        config.update(self._get_remotelogging_config())
        config.update(self._get_certificate_config())
        config.update(self._get_systemcontroller_config())
        return config

    def get_secure_system_config(self):
        config = {}
        config.update(self._get_user_config())
        config.update(self._get_dc_root_ca_config())
        config.update(self._get_drbd_secure_config())
        return config

    def get_host_config(self, host):
        config = {}
        config.update(self._get_hosts_config(host))
        config.update(self._get_nfs_config(host))
        config.update(self._get_resolv_config(host))
        config.update(self._get_host_platform_config(host, self.config_uuid))
        config.update(self._get_host_ntp_config(host))
        config.update(self._get_host_sysctl_config(host))
        config.update(self._get_host_drbd_config(host))
        config.update(self._get_host_tpm_config(host))
        config.update(self._get_host_cpu_config(host))
        config.update(self._get_host_memory_config(host))
        config.update(self._get_host_lldp_config(host))
        config.update(self._get_ttys_dcd_config(host))
        config.update(self._get_host_tuned_devices(host))
        config.update(self._get_stalld_config(host))
        return config

    def _get_static_etcd_version_config(self):
        """Get the etcd_version configuration"""
        config = {}

        # Prevent obtaining etcd_version during bootstrap config
        if not utils.is_initial_config_complete():
            return config

        etcd_version = None

        # Get the symlinked etcd version
        try:
            etcd_version = etcd.get_etcd_version_from_symlink()
        except Exception:
            LOG.warning("Unable to retrieve etcd version from symlink")

        # Determines the etcd version by querying the current kubernetes
        # version and its associated etcd image version, then selecting
        # the highest installed etcd version matching that major.minor.
        if etcd_version is None:
            try:
                etcd_version = etcd.get_supported_etcd_version()
            except Exception:
                LOG.warning("Unable to retrieve supported etcd version")
                return config

        if etcd_version is not None:
            config.update({
                'platform::etcd::params::etcd_version': etcd_version,
            })

        return config

    def _get_static_software_config(self):
        return {
            'platform::params::software_version': self.quoted_str(tsconfig.SW_VERSION),
        }

    def _get_secure_amqp_config(self):
        password = self._generate_random_password()
        keyring.set_password('amqp', 'rabbit', password)
        return {
            'platform::amqp::params::auth_password': password,
        }

    def _get_drbd_secure_config(self):

        conf = utils.get_drbd_secure_config(self.dbapi)

        secure = False
        if conf['secure'] == 'True':
            secure = True

        return {
            'platform::drbd::params::hmac': conf['hmac'],
            'platform::drbd::params::secret': conf['secret'],
            'platform::drbd::params::secure': secure,
        }

    def _get_system_config(self):
        system = self._get_system()
        application_applied = utils.is_openstack_applied(self.dbapi)
        ejbca_applied = utils.is_app_applied(self.dbapi, constants.HELM_APP_EJBCA)

        return {
            'platform::params::controller_upgrade': False,
            'platform::params::config_path': tsconfig.CONFIG_PATH,
            'platform::params::security_profile': system.security_profile,
            'platform::params::security_feature': system.security_feature,
            'platform::config::params::timezone': system.timezone,
            'platform::params::vswitch_type': self._vswitch_type(),
            'platform::params::stx_openstack_applied': application_applied,
            'platform::ejbca::params::enabled': ejbca_applied,
        }

    def _get_hosts_config(self, host):
        # list of host tuples (host name, address name, newtork type) that need
        # to be populated in the /etc/hosts file
        hostnames = [
            # management network hosts
            (constants.CONTROLLER_HOSTNAME,
             constants.CONTROLLER_HOSTNAME,
             constants.NETWORK_TYPE_MGMT),

            (constants.CONTROLLER_0_HOSTNAME,
             constants.CONTROLLER_0_HOSTNAME,
             constants.NETWORK_TYPE_MGMT),

            (constants.CONTROLLER_1_HOSTNAME,
             constants.CONTROLLER_1_HOSTNAME,
             constants.NETWORK_TYPE_MGMT),

            # pxeboot network hosts
            (constants.PXECONTROLLER_HOSTNAME,
             constants.CONTROLLER_HOSTNAME,
             constants.NETWORK_TYPE_PXEBOOT),

            # oam network hosts
            (constants.OAMCONTROLLER_HOSTNAME,
             constants.CONTROLLER_HOSTNAME,
             constants.NETWORK_TYPE_OAM),

            # cinder storage hosts
            (constants.CONTROLLER_CINDER,
             constants.CONTROLLER_CINDER,
             constants.NETWORK_TYPE_MGMT),

            # ceph storage hosts
            (constants.STORAGE_0_HOSTNAME,
             constants.STORAGE_0_HOSTNAME,
             constants.NETWORK_TYPE_MGMT),

            (constants.STORAGE_1_HOSTNAME,
             constants.STORAGE_1_HOSTNAME,
             constants.NETWORK_TYPE_MGMT),

            # cluster network hosts
            (constants.CONTROLLER_HOSTNAME + HOSTNAME_CLUSTER_HOST_SUFFIX,
             constants.CONTROLLER_HOSTNAME,
             constants.NETWORK_TYPE_CLUSTER_HOST),

            (constants.CONTROLLER_0_HOSTNAME + HOSTNAME_CLUSTER_HOST_SUFFIX,
             constants.CONTROLLER_0_HOSTNAME,
             constants.NETWORK_TYPE_CLUSTER_HOST),

            (constants.CONTROLLER_1_HOSTNAME + HOSTNAME_CLUSTER_HOST_SUFFIX,
             constants.CONTROLLER_1_HOSTNAME,
             constants.NETWORK_TYPE_CLUSTER_HOST),

            (constants.STORAGE_0_HOSTNAME + HOSTNAME_CLUSTER_HOST_SUFFIX,
             constants.STORAGE_0_HOSTNAME,
             constants.NETWORK_TYPE_CLUSTER_HOST),

            (constants.STORAGE_1_HOSTNAME + HOSTNAME_CLUSTER_HOST_SUFFIX,
             constants.STORAGE_1_HOSTNAME,
             constants.NETWORK_TYPE_CLUSTER_HOST),

            (host.hostname + HOSTNAME_CLUSTER_HOST_SUFFIX,
             host.hostname,
             constants.NETWORK_TYPE_CLUSTER_HOST),
        ]

        # Every controller past the Service Manager pair, on both the
        # management and cluster-host networks. The list above names only
        # controller-0 and controller-1, so on a multiplex system a peer's
        # /etc/hosts had no entry for controller-2 and beyond -- in
        # particular no controller-N-cluster-host, which is the name
        # etcd_duplex_migration.py scans for when collecting the addresses
        # that must appear in the etcd certificate SANs. A reissue run from
        # controller-0 therefore could not discover controller-2 and left
        # its unit address out of the certificate.
        #
        # Entries for the pair are already present above; dict.update() below
        # makes a repeat harmless, and a controller with no address yet is
        # skipped by the AddressNotFoundByName handler.
        for controller in self.dbapi.ihost_get_by_personality(
                constants.CONTROLLER):
            mgmt_entry = (controller.hostname,
                          controller.hostname,
                          constants.NETWORK_TYPE_MGMT)
            cluster_entry = (controller.hostname + HOSTNAME_CLUSTER_HOST_SUFFIX,
                             controller.hostname,
                             constants.NETWORK_TYPE_CLUSTER_HOST)
            # controller-0 and controller-1 are already added above; only
            # append entries that are not already present.
            if mgmt_entry not in hostnames:
                hostnames.append(mgmt_entry)
            if cluster_entry not in hostnames:
                hostnames.append(cluster_entry)

        hosts = {}
        for hostname, name, networktype in hostnames:
            try:
                address = self._get_address_by_name(name, networktype)
                hosts.update({hostname: {'ip': address.address}})
            except exception.AddressNotFoundByName:
                pass
        return {
            'platform::config::params::hosts': hosts,
            'platform::config::iscsi::params::initiator_name': self._get_iscsi_initiator_name(host),
            'platform::config::nvme::params::host_id': self._get_nvme_host_id(host),
            'platform::config::nvme::params::host_nqn': self._get_nvme_host_nqn(host.hostname)
        }

    def _get_iscsi_initiator_name(self, host):
        iscsi_initiator_name = None
        if not host.iscsi_initiator_name:
            try:
                stdout, __ = utils.execute('/usr/sbin/iscsi-iname', '-p', 'iqn.2018-05.io.starlingx',
                                           run_as_root=True)
                if stdout:
                    iscsi_initiator_name = stdout.strip()
                    LOG.info("iscsi initiator name = %s" % iscsi_initiator_name)
            except Exception:
                LOG.error("Failed generate a new iscsi initiator name")
        else:
            iscsi_initiator_name = host.iscsi_initiator_name
            LOG.info("Getting iscsi initiator name from database")

        return iscsi_initiator_name

    def _get_nvme_host_id(self, host):
        nvme_host_id = None
        if not host.nvme_host_id:
            try:
                stdout, __ = utils.execute('/usr/bin/uuidgen',
                                           run_as_root=True)
                if stdout:
                    nvme_host_id = stdout.strip()
                    LOG.info("nvme host id = %s" % nvme_host_id)
            except Exception:
                LOG.error("Failed generate a new nvme host id")
        else:
            nvme_host_id = host.nvme_host_id
            LOG.info("Getting nvme host id from database")

        return nvme_host_id

    def _get_nvme_host_nqn(self, hostname):
        host = self.dbapi.ihost_get_by_hostname(hostname)
        nvme_host_nqn = None
        if not host.nvme_host_nqn:
            try:
                stdout, __ = utils.execute('/usr/sbin/nvme', 'gen-hostnqn',
                                           run_as_root=True)
                if stdout:
                    nvme_host_nqn = stdout.strip()
                    LOG.info("nvme host nqn = %s" % nvme_host_nqn)
            except Exception:
                LOG.error("Failed generate a new nvme host nqn")
        else:
            nvme_host_nqn = host.nvme_host_nqn
            LOG.info("Getting nvme host nqn from database")

        return nvme_host_nqn

    def _get_amqp_config(self):
        if utils.is_fqdn_ready_to_use():
            amqp_config_dict = {
                'platform::amqp::params::host': constants.CONTROLLER_FQDN,
                'platform::amqp::params::host_url': constants.CONTROLLER_FQDN,
            }
        else:
            amqp_config_dict = {
                'platform::amqp::params::host':
                    self._get_management_address(),
                'platform::amqp::params::host_url':
                    self._format_url_address(self._get_management_address()),
            }

        return amqp_config_dict

    def _get_resolv_config(self, host):
        # Servers IP with prefix :: leads error during puppet lookup, lets set
        # quote for YAML dump
        servers = [self.quoted_str(self._get_management_address())]

        if host.personality == constants.CONTROLLER:
            dns = self.dbapi.idns_get_one()
            if dns.nameservers:
                servers += [self.quoted_str(nameserver) for nameserver in
                            dns.nameservers.split(',')]

        return {
            'platform::dns::resolv::servers': servers
        }

    def _get_user_config(self):
        user = self.dbapi.iuser_get_one()
        return {
            'platform::users::params::sysadmin_password':
                user.passwd_hash,
            'platform::users::params::sysadmin_password_max_age':
                user.passwd_expiry_days,
            'platform::users::params::sysadmin_password_last_changed':
                user.passwd_last_change,
        }

    # IANA to OpenSSL cipher name mapping for HAProxy
    IANA_TO_OPENSSL_CIPHER_MAP = {
        'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384':
            'ECDHE-RSA-AES256-GCM-SHA384',
        'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256':
            'ECDHE-RSA-AES128-GCM-SHA256',
        'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384':
            'ECDHE-ECDSA-AES256-GCM-SHA384',
        'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256':
            'ECDHE-ECDSA-AES128-GCM-SHA256',
        'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256':
            'ECDHE-RSA-CHACHA20-POLY1305',
        'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256':
            'ECDHE-ECDSA-CHACHA20-POLY1305',
    }

    # TLS 1.3 ciphers use the same name in OpenSSL
    TLS13_CIPHERS = [
        'TLS_AES_256_GCM_SHA384',
        'TLS_AES_128_GCM_SHA256',
        'TLS_CHACHA20_POLY1305_SHA256',
    ]

    @staticmethod
    def _iana_to_openssl_cipher(iana_name):
        """Convert IANA cipher name to OpenSSL format for HAProxy.

        TLS 1.3 cipher names are the same in both formats.
        TLS 1.2 ciphers require mapping to OpenSSL naming.
        """
        if iana_name in PlatformPuppet.TLS13_CIPHERS:
            return iana_name
        openssl_name = PlatformPuppet.IANA_TO_OPENSSL_CIPHER_MAP.get(
            iana_name)
        if not openssl_name:
            LOG.warning("Unknown IANA cipher: %s, skipping" % iana_name)
        return openssl_name

    def _get_haproxy_tls_config(self):
        """Get HAProxy TLS configuration from service parameters.

        Reads platform config TLS service parameters and converts
        them to HAProxy ssl-default-bind-options, ssl-default-bind-ciphers,
        and ssl-default-bind-ciphersuites hieradata values.
        """
        tls_min_version = constants.SERVICE_PARAM_PLATFORM_TLS_MIN_VERSION_DEFAULT
        tls_cipher_suite = constants.SERVICE_PARAM_PLATFORM_TLS_CIPHER_SUITE_DEFAULT

        try:
            parms = self.dbapi.service_parameter_get_all(
                service=constants.SERVICE_TYPE_PLATFORM,
                section=constants.SERVICE_PARAM_SECTION_PLATFORM_CONFIG)
            for p in parms:
                if p.name == constants.SERVICE_PARAM_NAME_PLATFORM_TLS_MIN_VERSION:
                    tls_min_version = p.value
                elif p.name == constants.SERVICE_PARAM_NAME_PLATFORM_TLS_CIPHER_SUITE:
                    tls_cipher_suite = p.value
        except Exception:
            LOG.warning("Failed to read TLS service parameters, "
                        "using defaults")

        # Build ssl-default-bind-options from min version
        if tls_min_version == constants.SERVICE_PARAM_PLATFORM_TLS_VERSION_TLS13:
            ssl_bind_options = 'no-sslv3 no-tlsv10 no-tlsv11 no-tlsv12'
        else:
            ssl_bind_options = 'no-sslv3 no-tlsv10 no-tlsv11'

        # Split ciphers into TLS 1.2 (ssl-default-bind-ciphers)
        # and TLS 1.3 (ssl-default-bind-ciphersuites)
        tls12_ciphers = []
        tls13_ciphers = []
        for iana_name in tls_cipher_suite.split(','):
            iana_name = iana_name.strip()
            if not iana_name:
                continue
            if iana_name in self.TLS13_CIPHERS:
                tls13_ciphers.append(iana_name)
            else:
                openssl_name = self._iana_to_openssl_cipher(iana_name)
                if openssl_name:
                    tls12_ciphers.append(openssl_name)

        config = {
            'platform::haproxy::params::ssl_bind_options':
                ssl_bind_options,
        }

        if tls12_ciphers:
            config['platform::haproxy::params::ssl_ciphers'] = \
                ':'.join(tls12_ciphers)
        if tls13_ciphers:
            config['platform::haproxy::params::ssl_ciphersuites'] = \
                ':'.join(tls13_ciphers)

        # ssl-default-bind-curves is only supported on HAProxy 2.4+
        # (Trixie ships 2.8+, Bullseye ships 2.2.9)
        if utils.get_debian_release_codename() != 'bullseye':
            config['platform::haproxy::params::ssl_bind_curves'] = \
                'secp256r1:secp384r1:secp521r1'

        return config

    def _get_haproxy_config(self):
        public_address = self._get_address_by_name(
            constants.CONTROLLER, constants.NETWORK_TYPE_OAM)
        private_address = self._get_address_by_name(
            constants.CONTROLLER, constants.NETWORK_TYPE_MGMT)
        try:
            private_dc_address = self._get_address_by_name(
                constants.CONTROLLER, constants.NETWORK_TYPE_ADMIN)
        except exception.AddressNotFoundByName:
            private_dc_address = self._get_address_by_name(
                constants.CONTROLLER, constants.NETWORK_TYPE_MGMT)
            pass

        public_address_url = self._format_url_address(public_address.address)
        https_enabled = self._https_enabled()

        if utils.is_fqdn_ready_to_use():
            priv_addr = constants.CONTROLLER_FQDN
        else:
            priv_addr = private_address.address

        config = {
            'platform::haproxy::params::public_ip_address':
                public_address.address,
            'platform::haproxy::params::public_address_url':
                public_address_url,
            'platform::haproxy::params::private_ip_address':
                priv_addr,
            'platform::haproxy::params::private_dc_ip_address':
                private_dc_address.address,
            'platform::haproxy::params::enable_https':
                https_enabled,
        }

        # Add TLS configuration from service parameters
        config.update(self._get_haproxy_tls_config())

        try:
            tpmconfig = self.dbapi.tpmconfig_get_one()
            if tpmconfig.tpm_path:
                config.update({
                    'platform::haproxy::params::tpm_object': tpmconfig.tpm_path
                })
        except exception.NotFound:
            pass

        # add the secondary public address if exists
        try:
            sec_public_address = self._get_secondary_address_by_name(
                constants.CONTROLLER, constants.NETWORK_TYPE_OAM)
            if sec_public_address:
                config.update({'platform::haproxy::params::public_secondary_ip_address':
                              sec_public_address.address})
        except exception.AddressNotFoundByName:
            pass

        return config

    def _get_sdn_config(self):
        return {
            'platform::params::sdn_enabled': self._sdn_enabled()
        }

    def _get_region_config(self):
        if not self._region_config():
            return {}

        region_1_name = self._operator.keystone.get_region_name()
        region_2_name = self._region_name()
        return {
            'platform::params::region_config': self._region_config(),
            'platform::params::region_1_name': region_1_name,
            'platform::params::region_2_name': region_2_name,
        }

    def _get_distributed_cloud_role(self):
        if self._distributed_cloud_role() is None:
            return {}

        return {
            'platform::params::distributed_cloud_role': self._distributed_cloud_role(),
        }

    def _get_sm_config(self):
        multicast_address = self._get_address_by_name(
            constants.SM_MULTICAST_MGMT_IP_NAME,
            constants.NETWORK_TYPE_MULTICAST)
        system = self._get_system()
        return {
            'platform::sm::params::mgmt_ip_multicast':
                multicast_address.address,
            'platform::sm::params::cluster_host_ip_multicast':
                multicast_address.address,
            'platform::sm::params::etcd_floating_retirement_pending':
                bool(system.capabilities.get(
                    constants.ETCD_FLOATING_RETIREMENT_PENDING)),
        }

    def _get_host_platform_config(self, host, config_uuid):
        if not config_uuid:
            config_uuid = host.config_target

        # required parameters
        config = {
            'platform::params::hostname': host.hostname,
            'platform::params::software_version': self.quoted_str(host.sw_version),
            'platform::params::apparmor': host.apparmor,
        }

        # optional parameters
        if config_uuid:
            config.update({
                'platform::config::params::config_uuid': config_uuid
            })

        if host.personality == constants.CONTROLLER:

            # Only the Service Manager pair is mated, and the mate is the
            # other member of that pair. A controller outside the pair has
            # none, so the value is left unset.
            if host.hostname == constants.CONTROLLER_0_HOSTNAME:
                mate_hostname = constants.CONTROLLER_1_HOSTNAME
            elif host.hostname == constants.CONTROLLER_1_HOSTNAME:
                mate_hostname = constants.CONTROLLER_0_HOSTNAME
            else:
                mate_hostname = None

            config.update({
                'platform::params::controller_fqdn':
                    constants.CONTROLLER_FQDN,
                'platform::params::controller_0_fqdn':
                    constants.CONTROLLER_0_FQDN,
                'platform::params::controller_1_fqdn':
                    constants.CONTROLLER_1_FQDN,
                'platform::params::controller_0_hostname':
                    constants.CONTROLLER_0_HOSTNAME,
                'platform::params::controller_1_hostname':
                    constants.CONTROLLER_1_HOSTNAME,
                'platform::params::mate_hostname': mate_hostname,
            })

        system = self._get_system()
        config.update({
            'platform::params::system_name':
                system.name,
            'platform::params::system_mode':
                system.system_mode,
            'platform::params::system_type':
                system.system_type,
        })

        virtual_system = utils.is_virtual_system_config(self.dbapi)
        config.update({
            'platform::params::virtual_system':
                virtual_system
        })

        cpu_count = self._get_platform_cpu_count(host)
        config.update({
            'platform::params::platform_cpu_count':
                cpu_count,
        })

        hyperthreading_enabled = self._get_hyperthreading_enabled(host)
        config.update({
            'platform::params::hyperthreading_enabled':
                hyperthreading_enabled,
        })

        return config

    def _get_host_ntp_config(self, host):
        ntp = self.dbapi.intp_get_one()
        # Only the Service Manager pair uses the external servers. A
        # controller past the pair has no OAM address and so no route to
        # them; like a worker, it takes time from the pair over mgmt.
        if (host.personality == constants.CONTROLLER and
                utils.is_sm_managed_controller(host)):
            servers = ntp.ntpservers.split(',') if ntp.ntpservers else []
        else:
            controller0_address = self._get_address_by_name(
                constants.CONTROLLER_0_HOSTNAME, constants.NETWORK_TYPE_MGMT)

            controller1_address = self._get_address_by_name(
                constants.CONTROLLER_1_HOSTNAME, constants.NETWORK_TYPE_MGMT)

            # All other hosts use the controller management IP addresses
            servers = [controller0_address.address,
                       controller1_address.address]

        # Logic behind setting the ntpdate_timeout:
        # If no servers are datafilled, the only one in
        # the list is the other controller.  When the first
        # controller is brought up, the other one doesn't
        # exist to respond, so we will always wait and timeout.
        # When the second controller is brought up, it will
        # always go to the active controller which should be
        # there and respond quickly.  So the compromise between
        # these two controller situations is a 30 second timeout.
        #
        # The 180 second timeout is used to cover for a 3 server +
        # peer controller situation where 2 DNS servers are
        # provided and neither DNS server responds to queries. The
        # longer timeout here will allow access to all 3 servers to
        # timeout and yet still have enough time to talk to and get
        # a useable response out of the peer controller.
        #
        # Also keep in mind that ntpdate's role is to bring
        # errant system clocks that are more than 1000 seconds from
        # reality back into line.  If the system clock is under 1000
        # seconds out, the ntpd will bring it back in line anyway,
        # and 11 minute mode will keep it accurate.  It also helps
        # minimize system clock stepping by ntpd, the likes of which
        # may occur 15-20 minutes after reboot when ntpd finally
        # decides what to do after analyzing all servers available
        # to it.  This clock stepping can be disruptive to the
        # system and thus we have ntpdate in place to minimize that.
        if servers:
            ntpdate_timeout = "180"
        else:
            ntpdate_timeout = "30"

        if host.clock_synchronization == constants.NTP:
            ntp_enabled = True
        else:
            ntp_enabled = False

        return {
            'platform::ntp::enabled': ntp_enabled,
            'platform::ntp::servers': servers,
            'platform::ntp::ntpdate_timeout': ntpdate_timeout,
        }

    def _get_host_sysctl_config(self, host):
        config = {}

        if constants.LOWLATENCY in host.subfunctions:
            config.update({
                'platform::sysctl::params::low_latency': True
            })

        return config

    def _get_host_tuned_devices(self, host):
        disks = self.dbapi.idisk_get_by_ihost(host.id)

        tuned_devices = ''
        for d in disks:
            device_name = os.path.basename(d.device_path)
            if device_name:
                tuned_devices += '(ID_PATH=%s)|' % device_name

        config = {
            'platform::sysctl::params::tuned_devices': tuned_devices[:-1]
        }

        return config

    def _get_drbd_sync_config(self):
        drbdconfig = self.dbapi.drbdconfig_get_one()
        return {
            'platform::drbd::params::link_util': str(drbdconfig.link_util),
            'platform::drbd::params::num_parallel': str(drbdconfig.num_parallel),
            'platform::drbd::params::rtt_ms': str(drbdconfig.rtt_ms),
        }

    def _get_host_drbd_config(self, host):
        config = {}
        system = self._get_system()
        if system.system_type == constants.TIS_AIO_BUILD:

            # build a hex bitmap of the platform cores
            platform_cpumask = 0

            if self._is_all_platform_cpu(host):
                # It is all platform cores. Set 0 to use all cpus
                LOG.info("All cpus for platform function. Set drbd cpu mask=0")
            else:
                # restrict DRBD syncing to platform cores/threads
                platform_cpus = self._get_host_cpu_list(
                    host, function=constants.PLATFORM_FUNCTION, threads=True)

                for cpu in platform_cpus:
                    platform_cpumask |= 1 << cpu.cpu

                # Truncate drbd cpu mask to fit drbdsetup's buffer limit.
                # The cpu-mask format uses comma-separated groups of 8 hex
                # chars (e.g. "FFFFFFFF,FFFFFFFF,..."). The max buffer is
                # 256 bytes (255 usable + null terminator), which fits
                # 227 hex chars + 28 commas = 255 chars = 908 CPUs.
                # See upstream drbd-utils commit e404ad9.
                if len('%x' % platform_cpumask) > 227:
                    LOG.warn("Truncate drbd cpu mask string to 908 CPUs")
                    platform_cpumask = platform_cpumask & CPU_MASK_MAX

            drbd_cpumask = '%x' % platform_cpumask

            config.update({
                'platform::drbd::params::cpumask': drbd_cpumask
            })
        return config

    def _get_host_tpm_config(self, host):
        config = {}
        if host.personality == constants.CONTROLLER:
            try:
                tpmdevice = self.dbapi.tpmdevice_get_by_host(host.id)
                if tpmdevice and len(tpmdevice) == 1:
                    tpm_data = tpmdevice[0].tpm_data
                    # some of the TPM certs may be base64 encoded
                    # for transmission over RPC and storage in DB,
                    # convert these back to their native encoding
                    encoded_files = tpm_data.pop("base64_encoded_files", [])
                    for binary in encoded_files:
                        tpm_data[binary] = base64.decode_as_text(tpm_data[binary])
                    config.update({
                        'platform::tpm::tpm_data': tpm_data
                    })
            except exception.NotFound:
                # No TPM device found
                pass
        return config

    def _get_host_cpu_config(self, host):
        config = {}
        if constants.WORKER in utils.get_personalities(host):
            host_cpus = self._get_host_cpu_list(host, threads=True)
            if not host_cpus:
                return config

            vswitch_cpus_no_threads = self._get_vswitch_cpu_list(host)

            vswitch_numa_cpus = utils.get_numa_index_list(vswitch_cpus_no_threads)

            # build a list of vswitch reserved cpu counts per numa node
            vswitch_cores = []
            for node, cpus in vswitch_numa_cpus.items():
                cpu_count = len(cpus)
                vswitch_node = "\"node%d:%d\"" % (node, cpu_count)
                vswitch_cores.append(vswitch_node)

            reserved_vswitch_cores = "(%s)" % ' '.join(vswitch_cores)

            # all logical cpus
            host_cpus = self._get_host_cpu_list(host, threads=True)
            host_cpuset = set([c.cpu for c in host_cpus])
            host_ranges = utils.format_range_set(host_cpuset)
            n_cpus = len(host_cpuset)

            # platform logical cpus
            platform_cpus = self._get_host_cpu_list(
                host, function=constants.PLATFORM_FUNCTION, threads=True)
            platform_cpuset = set([c.cpu for c in platform_cpus])
            platform_ranges = utils.format_range_set(platform_cpuset)

            # vswitch logical cpus
            vswitch_cpus = self._get_host_cpu_list(
                host, constants.VSWITCH_FUNCTION, threads=True)
            vswitch_cpuset = set([c.cpu for c in vswitch_cpus])

            # non-platform logical cpus
            rcu_nocbs_cpuset = host_cpuset - platform_cpuset
            rcu_nocbs_ranges = utils.format_range_set(rcu_nocbs_cpuset)

            # isolated logical cpus
            app_isolated_cpus = self._get_host_cpu_list(
                host, constants.ISOLATED_FUNCTION, threads=True)
            app_isolated_cpuset = set([c.cpu for c in app_isolated_cpus])

            isolcpus_ranges = utils.format_range_set(vswitch_cpuset.union(app_isolated_cpuset))

            # application cpus
            app_cpus = self._get_host_cpu_list(
                host, constants.APPLICATION_FUNCTION, threads=True)
            app_cpuset = set([c.cpu for c in app_cpus])
            app_ranges = utils.format_range_set(app_cpuset)

            cpu_options = ""
            cpu_ranges = {}
            ignore_recovery = False

            host_labels = self.dbapi.label_get_by_host(host.uuid)
            # if worker is lowlatency we need to keep the nohz_full. Also, if
            # the worker is a standard and we need to keep it without nohz to
            # preserve the previous behavior we must set the nohz_full_disabled
            # label.
            if utils.is_virtual():
                # Disable nohz_full in a virtual environment.
                # The SM process which runs on the platform cores
                # will leave its services in 'initial' state after reboot
                # or unlock because its thread timers are delayed.
                # Disabling nohz_full for a virtual environment
                # fixes the issue.
                cpu_ranges.update({'nohz_full': 'disabled'})
                ignore_recovery = True
            elif (constants.LOWLATENCY in host.subfunctions or
                    not utils.has_disable_nohz_full_enabled(host_labels)):
                # Linux kernel 4.15 is the first release with the following
                # commit which appears to tie together nohz_full and isolcpus.
                #
                # commit edb9382175c3ebdced8ffdb3e0f20052ad9fdbe9
                # sched/isolation: Move isolcpus= handling to the housekeeping code
                kver_major_minor = tuple(int(ver) for ver in os.uname()[2].split('.')[0:2])
                if isolcpus_ranges and kver_major_minor >= (4, 15):
                    cpu_ranges.update({"nohz_full": isolcpus_ranges})
                else:
                    cpu_ranges.update({"nohz_full": rcu_nocbs_ranges})
            else:
                cpu_ranges.update({'nohz_full': 'disabled'})
                ignore_recovery = True

            if isolcpus_ranges:
                # prevent kernel managed IRQs from landing on isolated cores
                isolcpus_prefix = ['domain', 'managed_irq_strict']
                if cpu_ranges.get('nohz_full') != 'disabled':
                    isolcpus_prefix.insert(0, 'nohz')
                isolcpus_prefix.append(isolcpus_ranges)
                cpu_ranges.update({"isolcpus": ','.join(isolcpus_prefix)})

            cpu_ranges.update({
                "rcu_nocbs": rcu_nocbs_ranges,
                "kthread_cpus": platform_ranges
            })

            # Put IRQs on application cores if they are configured.
            # Note that PCI IRQs for platform interfaces are reaffined to
            # platform cores at runtime.
            if app_cpuset:
                cpu_ranges.update({"irqaffinity": app_ranges})
            else:
                cpu_ranges.update({"irqaffinity": platform_ranges})

            for key, value in cpu_ranges.items():
                if str(value).strip() != "":
                    cpu_options += "%s=%s " % (key, value)

            config.update({
                'platform::compute::params::worker_cpu_list':
                    "\"%s\"" % host_ranges,
                'platform::compute::params::platform_cpu_list':
                    "\"%s\"" % platform_ranges,
                'platform::compute::params::reserved_vswitch_cores':
                    reserved_vswitch_cores,
                'platform::compute::params::max_cpu_mhz_configured':
                    host.max_cpu_mhz_configured,
                'platform::compute::grub::params::n_cpus': n_cpus,
                'platform::compute::grub::params::cpu_options': cpu_options,
                'platform::compute::grub::params::ignore_recovery': ignore_recovery,
            })
        return config

    def _get_kubelet_eviction_hard_config_MiB(self, host):
        if utils.is_debian_bullseye():
            newyaml = yaml.YAML()
        else:
            newyaml = YAML()

        configmap_name = 'kubelet-config'
        eviction_threshold_memory_Mi = 100

        try:
            kube_operator = kubernetes.KubeOperator()
            node_status = kube_operator.kube_get_node_status(host.hostname)

            configmap = kube_operator.kube_read_config_map(
                    configmap_name, 'kube-system')

            # Parse the configmap to get the eviction hard memory value
            stream = StringIO(configmap.data['kubelet'])
            kubelet_config = newyaml.load(stream)
            eviction_hard = kubelet_config['evictionHard']['memory.available']
            pattern = r'^\d+(?:[.,]\d+)?\s*(Gi|%|Mi)$'

            if re.match(pattern, str(eviction_hard)):
                eviction_hard_values = re.findall(r'\d+', eviction_hard)
                if eviction_hard.endswith('Gi'):
                    eviction_threshold_memory_Mi = int(eviction_hard_values[0]) * 1024
                elif re.search(r'%$', eviction_hard):
                    capacity_memory = node_status.status.capacity.get("memory", "0")
                    capacity_bytes = int(capacity_memory[:-2]) * 1024
                    # Below code matches kubernetes code where percentage with type
                    # float32 is passed to function where it is type casted to float64
                    # giving long precision value
                    memory_for_percentage = int(float(np.float32(eval(
                                            eviction_hard_values[0]) / 100)) * capacity_bytes)
                    eviction_threshold_memory_Mi = memory_for_percentage / (1024 * 1024)
                else:
                    eviction_threshold_memory_Mi = int(eviction_hard_values[0])
            else:
                raise Exception("Eviction threshold value is expected to be in Mi,Gi,{}"
                                      "units. It's value now is {}".format("%",
                                                            eviction_hard))
        except Exception as ex:
            LOG.error("Unable to retrieve kubelet hard eviction memory. Error:%s" % ex)
        return eviction_threshold_memory_Mi

    def _get_host_memory_config(self, host):
        config = {}
        if constants.WORKER in utils.get_personalities(host):

            host_memory = self.dbapi.imemory_get_by_ihost(host.id)
            memory_numa_list = utils.get_numa_index_list(host_memory)
            num_of_numa_nodes = len(memory_numa_list)
            eviction_threshold_memory = self._get_kubelet_eviction_hard_config_MiB(host)

            platform_cpus_no_threads = self._get_platform_cpu_list(host)
            platform_core_count = len(platform_cpus_no_threads)

            platform_nodes = []
            vswitch_nodes = []
            k8s_reserved_nodes = []

            hugepages_2Ms = []
            hugepages_1Gs = []
            vswitch_2M_pages = []
            vswitch_1G_pages = []
            vm_4K_pages = []
            vm_2M_pages = []
            vm_1G_pages = []

            for node, memory_list in memory_numa_list.items():

                memory = memory_list[0]
                vswitch_2M_page = 0
                vswitch_1G_page = 0

                vm_pending_as_percentage = memory.vm_pending_as_percentage

                platform_size = memory.platform_reserved_mib \
                    if memory.platform_reserved_mib is not None else 0
                platform_node = "\"node%d:%dMB:%d\"" % (
                    node, platform_size, platform_core_count)
                platform_nodes.append(platform_node)

                # Converting all memory in MiB into bytes because for the case where
                # eviction threshold memory is in percentage it updates reserved memory
                # in Bytes. Hence, converting all data as it also updates
                # memory_manager_state file in bytes.
                reserved_memory = int(platform_size * (1024 * 1024))
                reserved_memory += \
                    int(eviction_threshold_memory * (1024 * 1024)) // num_of_numa_nodes
                if node == 0:
                    # For k8s reserved memory allocation, the distribution of eviction hard
                    # memory for multi numa is not explained in document. So, the decided
                    # calculation is below.
                    # When eviction hard memory value (x) is even but number of numa nodes(N)
                    # are odd, eviction hard memory is distributed as h(i=0) = int(x/N) + x % N
                    # and h(i>0) = int(x/N) where h(i) = hard-eviction amount
                    # for numa node i.
                    reserved_memory += \
                        int(eviction_threshold_memory * (1024 * 1024)) % num_of_numa_nodes
                platform_reserved_memory = '{}:memory={}'.format(node, reserved_memory)
                k8s_reserved_nodes.append(platform_reserved_memory)

                vswitch_size = memory.vswitch_hugepages_size_mib \
                    if memory.vswitch_hugepages_size_mib is not None else 0
                vswitch_pages = memory.vswitch_hugepages_reqd \
                    if memory.vswitch_hugepages_reqd is not None \
                    else memory.vswitch_hugepages_nr

                if not vswitch_pages:
                    vswitch_pages = memory.vswitch_hugepages_nr or 0

                vswitch_node = "\"node%d:%dkB:%d\"" % (
                        node, vswitch_size * 1024, vswitch_pages)
                vswitch_nodes.append(vswitch_node)

                vm_hugepages_nr_2M = memory.vm_hugepages_nr_2M_pending \
                    if memory.vm_hugepages_nr_2M_pending is not None \
                    else memory.vm_hugepages_nr_2M
                vm_hugepages_nr_1G = memory.vm_hugepages_nr_1G_pending \
                    if memory.vm_hugepages_nr_1G_pending is not None \
                    else memory.vm_hugepages_nr_1G
                vm_hugepages_nr_4K = memory.vm_hugepages_nr_4K \
                    if memory.vm_hugepages_nr_4K is not None else 0

                if vm_hugepages_nr_2M is None:
                    vm_hugepages_nr_2M = 0
                if vm_hugepages_nr_1G is None:
                    vm_hugepages_nr_1G = 0

                total_hugepages_2M = vm_hugepages_nr_2M
                total_hugepages_1G = vm_hugepages_nr_1G

                if vm_pending_as_percentage is True:
                    vm_hugepages_nr_2M = memory.vm_hugepages_nr_2M_pending if \
                        memory.vm_hugepages_nr_2M_pending is not None else \
                        memory.vm_hugepages_2M_percentage if memory.vm_hugepages_2M_percentage \
                        is not None else 0
                    vm_hugepages_nr_1G = memory.vm_hugepages_nr_1G_pending if \
                        memory.vm_hugepages_nr_1G_pending is not None else \
                        memory.vm_hugepages_1G_percentage if memory.vm_hugepages_1G_percentage \
                        is not None else 0

                    total_hugepages_2M = int(int(memory.node_memtotal_mib - platform_size
                        - vswitch_pages * memory.vswitch_hugepages_size_mib)
                        * vm_hugepages_nr_2M // 100 // constants.MIB_2M)
                    total_hugepages_1G = int(int(memory.node_memtotal_mib - platform_size
                        - vswitch_pages * memory.vswitch_hugepages_size_mib)
                        * vm_hugepages_nr_1G // 100 // constants.MIB_1G)

                if memory.vswitch_hugepages_size_mib == constants.MIB_2M:
                    total_hugepages_2M += vswitch_pages
                    vswitch_2M_page += vswitch_pages
                elif memory.vswitch_hugepages_size_mib == constants.MIB_1G:
                    total_hugepages_1G += vswitch_pages
                    vswitch_1G_page += vswitch_pages

                vswitch_2M_pages.append(vswitch_2M_page)
                vswitch_1G_pages.append(vswitch_1G_page)

                hugepages_2M = "\"node%d:%dkB:%d\"" % (
                    node, constants.MIB_2M * 1024, total_hugepages_2M)
                hugepages_1G = "\"node%d:%dkB:%d\"" % (
                    node, constants.MIB_1G * 1024, total_hugepages_1G)
                hugepages_2Ms.append(hugepages_2M)
                hugepages_1Gs.append(hugepages_1G)

                vm_4K_pages.append(vm_hugepages_nr_4K)
                vm_2M_pages.append(vm_hugepages_nr_2M)
                vm_1G_pages.append(vm_hugepages_nr_1G)

            platform_reserved_memory = "(%s)" % ' '.join(platform_nodes)
            vswitch_reserved_memory = "(%s)" % ' '.join(vswitch_nodes)
            k8s_reserved_memory = "\"%s\"" % ';'.join(k8s_reserved_nodes)

            nr_hugepages_2Ms = "(%s)" % ' '.join(hugepages_2Ms)
            nr_hugepages_1Gs = "(%s)" % ' '.join(hugepages_1Gs)

            vswitch_2M = "\"%s\"" % ','.join([str(i) for i in vswitch_2M_pages])
            vswitch_1G = "\"%s\"" % ','.join([str(i) for i in vswitch_1G_pages])
            vm_4K = "\"%s\"" % ','.join([str(i) for i in vm_4K_pages])
            vm_2M = "\"%s\"" % ','.join([str(i) for i in vm_2M_pages])
            vm_1G = "\"%s\"" % ','.join([str(i) for i in vm_1G_pages])

            config.update({
                'platform::compute::params::worker_base_reserved':
                    platform_reserved_memory,
                'platform::kubernetes::params::k8s_reserved_memory':
                    k8s_reserved_memory,
                'platform::compute::params::compute_vswitch_reserved':
                    vswitch_reserved_memory,
                'platform::compute::hugepage::params::nr_hugepages_2M':
                    nr_hugepages_2Ms,
                'platform::compute::hugepage::params::nr_hugepages_1G':
                    nr_hugepages_1Gs,
                'platform::compute::hugepage::params::vswitch_2M_pages':
                    vswitch_2M,
                'platform::compute::hugepage::params::vswitch_1G_pages':
                    vswitch_1G,
                'platform::compute::hugepage::params::vm_4K_pages':
                    vm_4K,
                'platform::compute::hugepage::params::vm_2M_pages':
                    vm_2M,
                'platform::compute::hugepage::params::vm_1G_pages':
                    vm_1G,
            })

            default_pgsz = 'default_hugepagesz=2M'
            if sum(vswitch_1G_pages) != 0 or sum(vm_1G_pages) != 0:
                default_pgsz = 'default_hugepagesz=1G'
                numa_node_ids = list(memory_numa_list.keys())
                per_node_1G = ','.join(
                    "%d:%d" % (numa_node_ids[i], vswitch_1G_pages[i] + vm_1G_pages[i])
                    for i in range(len(vm_1G_pages)))
                grub_hugepages_1G = "hugepagesz=1G hugepages=%s" % per_node_1G
                config.update({
                    'platform::compute::grub::params::g_hugepages':
                        grub_hugepages_1G,
                })

            config.update({
                'platform::compute::grub::params::default_pgsz':
                    default_pgsz,
            })

            if sum(vswitch_2M_pages) > 0:
                config.update({
                    'platform::vswitch::params::hugepage_dir':
                        '/mnt/huge-2048kB'
                })

        return config

    def _get_nfs_config(self, host):

        # Calculate the optimal NFS r/w size based on the network mtu based
        # on the configured network(s)
        mtu = constants.DEFAULT_MTU
        interfaces = self.dbapi.iinterface_get_by_ihost(host.uuid)
        for interface in interfaces:
            if interface['ifclass'] == constants.INTERFACE_CLASS_PLATFORM:
                if constants.NETWORK_TYPE_MGMT in interface['networktypelist']:
                    mtu = interface.imtu
                    break

        nfs_proto = 'udp' if utils.is_debian_bullseye() else 'tcp'
        if self._get_address_by_name(
                constants.CONTROLLER_HOSTNAME,
                constants.NETWORK_TYPE_MGMT).family == constants.IPV6_FAMILY:
            nfs_proto += '6'

        # round to the nearest 1k of the MTU
        nfs_rw_size = (mtu // 1024) * 1024

        return {
            'platform::params::nfs_rw_size': nfs_rw_size,
            'platform::params::nfs_proto': nfs_proto,
        }

    def _get_remotelogging_config(self):
        remotelogging = self.dbapi.remotelogging_get_one()

        return {
            'platform::remotelogging::params::enabled':
                remotelogging.enabled,
            'platform::remotelogging::params::ip_address':
                remotelogging.ip_address,
            'platform::remotelogging::params::port':
                remotelogging.port,
            'platform::remotelogging::params::transport':
                remotelogging.transport,
        }

    def _get_certificate_config(self):
        config = {}

        if os.path.exists(constants.SSL_CERT_CA_FILE_SHARED):
            config.update({
                'platform::config::certs::params::ssl_ca_cert':
                    utils.get_file_content(constants.SSL_CERT_CA_FILE_SHARED),
            })

        return config

    def _get_dc_root_ca_config(self):
        config = {}
        system = self._get_system()
        # TODO(fcorream): Remove OLD_ANSIBLE_BOOTSTRAP_COMPLETED_FLAG
        # just needed for upgrade to R9
        is_upgrading = self.is_upgrade_in_progress_cached()[0]

        bootstrap_completed = \
            os.path.isfile(constants.ANSIBLE_BOOTSTRAP_COMPLETED_FLAG) or \
            (is_upgrading and
             os.path.isfile(constants.OLD_ANSIBLE_BOOTSTRAP_COMPLETED_FLAG))

        if bootstrap_completed:
            try:
                cert_data = utils.get_admin_ep_cert(
                    system.distributed_cloud_role)
            except Exception as e:
                LOG.error("Error retrieving adminep certificate data:\n%s" % e)
                # Puppet doesn't update the CA files if the content is empty
                dc_root_ca_crt = ''
                admin_ep_crt = ''
            else:
                if cert_data is None:
                    return config
                dc_root_ca_crt = cert_data['dc_root_ca_crt']
                admin_ep_crt = cert_data['admin_ep_crt']

            config.update({
                'platform::config::dccert::params::dc_root_ca_crt':
                    dc_root_ca_crt,
                'platform::config::dccert::params::dc_adminep_crt':
                    admin_ep_crt,
            })

        return config

    def _get_platform_cpu_count(self, host):
        cpus = self._get_host_cpu_list(host, constants.PLATFORM_FUNCTION, True)
        return len(cpus)

    def _get_host_lldp_config(self, host):
        driver_list = []

        # Default is lldpd
        driver_list.append('lldpd')

        self.context['_lldp_drivers'] = driver_list

        return {
            'sysinv::agent::lldp_drivers': driver_list
        }

    def _get_systemcontroller_config(self):
        config = {}
        if self._distributed_cloud_role() == \
                constants.DISTRIBUTED_CLOUD_ROLE_SUBCLOUD:
            # For regular DC, central-cloud's local registry is exposed on the OAM
            # interface (to provide the ability to push images externally to central
            # registry), so "registry.central" domain in dnsmasq.conf is set to system
            # controller's OAM IP on subcloud to allow subcloud to pull images from
            # central registry via the OAM interface.
            sc_network = self.dbapi.network_get_by_type(
                constants.NETWORK_TYPE_SYSTEM_CONTROLLER_OAM)
            sc_network_addr_pool = self.dbapi.address_pool_get(
                sc_network.pool_uuid)
            sc_addr = sc_network_addr_pool.floating_address
            config.update({'platform::params::system_controller_addr':
                          sc_addr})

            # For virtual subcloud (StarlingX running in Openstack Nova VM - QEMU/KVM),
            # there is no physical OAM interface (no external network access) to connect
            # to central-cloud's local registry, so central registry is exposed on the
            # MGMT interface and "registry.central" domain needs to be set to system
            # controller's MGMT IP to allow subcloud to pull images from central registry
            # via the MGMT interface.
            if utils.is_virtual_system_config(self.dbapi):
                sc_mgmt_network = self.dbapi.network_get_by_type(
                    constants.NETWORK_TYPE_SYSTEM_CONTROLLER)
                sc_mgmt_network_addr_pool = self.dbapi.address_pool_get(
                    sc_mgmt_network.pool_uuid)
                sc_mgmt_addr = sc_mgmt_network_addr_pool.floating_address
                config.update({'platform::params::system_controller_mgmt_addr':
                              sc_mgmt_addr})
        return config

    def _get_ttys_dcd_config(self, host):
        return {
            "platform::tty::params::enabled":
                host.ttys_dcd is True,
            "platform::tty::params::active_device":
                host.console.split(',')[0]
        }

    def _get_stalld_config(self, host):
        LOG.debug(f"{host.hostname} _get_stalld_config()")

        def _get_label_value(_label_key,
                             _supported_values,
                             _default_value):
            label_value = _default_value
            with suppress(exception.HostLabelNotFoundByKey):
                label = self.dbapi.label_query(host.id, _label_key)
                label_value = label.label_value.lower()
                # unsupported value in database
                if label_value not in _supported_values:
                    LOG.error(f"Unexpected {_label_key}='{label.label_value}' "
                              "using default values of "
                              f"'{_default_value}' instead")
                    label_value = _default_value
            return label_value

        stalld_enabled = _get_label_value(
            constants.LABEL_STALLD,
            constants.VALID_STALLD_VALUES,
            constants.LABEL_VALUE_STALLD_DISABLED)

        stalld_cpu_functions = _get_label_value(
            constants.LABEL_STALLD_CPU_FUNCTIONS,
            constants.VALID_STALLD_CPU_FUNCTION_VALUES,
            constants.LABEL_VALUE_CPU_DEFAULT)

        cpus = []
        if stalld_cpu_functions == constants.LABEL_VALUE_CPU_ALL:
            cpus = self._get_host_cpu_list(host,
                                           threads=True)
        elif stalld_cpu_functions == constants.LABEL_VALUE_CPU_APPLICATION_ISOLATED:
            cpus = self._get_host_cpu_list(host,
                                           constants.ISOLATED_FUNCTION,
                                           threads=True)
        else:
            # constants.LABEL_VALUE_CPU_APPLICATION = 'application'
            cpus_app = self._get_host_cpu_list(
                host,
                constants.APPLICATION_FUNCTION,
                threads=True)
            cpus_iso = self._get_host_cpu_list(
                host,
                constants.ISOLATED_FUNCTION,
                threads=True)
            cpus = cpus_app + cpus_iso

        if not cpus:
            LOG.error(f"{host.hostname} - {stalld_cpu_functions} "
                        "stalld cpu_list is empty")
            LOG.error("stalld auto-disabled update cpu core assignment")
            stalld_enabled = constants.LABEL_VALUE_STALLD_DISABLED

        # generate cpu_list
        cpus = sorted(cpus, key=lambda c: c.cpu)
        cpu_set = set([c.cpu for c in cpus])
        stalld_cpu_list = utils.format_range_set(cpu_set)

        config = {
            "platform::stalld::params::enable":
                stalld_enabled == constants.LABEL_VALUE_STALLD_ENABLED,
            "platform::stalld::params::cpu_list":
                f"'{stalld_cpu_list}'"
        }

        # custom stalld labels
        config.update(self._get_custom_stalld_config(host))

        LOG.debug(f"{host.hostname} updating stalld config\n{config}")
        return config

    def _get_custom_stalld_config(self, host):
        config = {}

        stalld_label_list = self.dbapi.label_get_all_like(
            pattern=f"{constants.CUSTOM_STALLD_LABEL_STRING}%",
            hostid=host.id
        )

        for label in stalld_label_list:
            label_key = label.label_key
            label_value = label.label_value

            # skip supported stalld label keys which are also case insensitive
            if label_key.lower() in constants.SUPPORTED_STALLD_LABELS:
                continue

            custom_parameter = label_key.replace(
                constants.CUSTOM_STALLD_LABEL_STRING,
                ''
            )
            config.update({
                f"platform::stalld::params::{custom_parameter}":
                    f"'{label_value}'"
            })

        return config
