#
# Copyright (c) 2018-2023, 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from cryptography.fernet import Fernet
import keyring
from oslo_log import log as logging

from sysinv.common import constants
from sysinv.puppet import openstack
from sysinv.common import utils

LOG = logging.getLogger(__name__)


class BarbicanPuppet(openstack.OpenstackBasePuppet):
    """Class to encapsulate puppet operations for barbican configuration"""

    SERVICE_NAME = 'barbican'
    SERVICE_PORT = 9311

    # Keyring entry holding the SimpleCrypto key-encryption key. barbican
    # wraps every project KEK with this value, so it must stay stable for
    # the life of the system: a new value makes every stored secret
    # undecryptable. It is therefore persisted, not regenerated.
    KEK_KEYRING_USER = 'simple_crypto_kek'

    def get_static_config(self):
        dbuser = self._get_database_username(self.SERVICE_NAME)

        return {
            'barbican::db::postgresql::user': dbuser,
            'barbican::keystone::authtoken::region_name':
                self._keystone_region_name(),
        }

    def get_secure_static_config(self):
        dbpass = self._get_database_password(self.SERVICE_NAME)
        kspass = self._get_service_password(self.SERVICE_NAME)

        # initial bootstrap is bound to localhost
        dburl = self._format_database_connection(self.SERVICE_NAME,
                                                 constants.LOCALHOST_HOSTNAME)

        return {
            'barbican::db::database_connection': dburl,
            'barbican::db::postgresql::password': dbpass,

            'barbican::keystone::auth::password': kspass,
            'barbican::keystone::authtoken::password': kspass,

            # Read by openstack::barbican on every controller, and by the
            # bootstrap barbican.conf template on the first controller.
            'openstack::barbican::params::simple_crypto_kek':
                self._get_simple_crypto_kek(),
        }

    def _get_simple_crypto_kek(self):
        """Return this system's SimpleCrypto KEK, generating it once.

        Without a configured KEK, barbican falls back to the placeholder
        published in its own source, which is the same on every
        deployment. Generate a per-system Fernet key instead and keep it
        in the keyring, which is carried forward across upgrades, so that
        regenerating hieradata never invalidates stored secrets.
        """
        kek = keyring.get_password(self.SERVICE_NAME, self.KEK_KEYRING_USER)
        if kek:
            return kek
        return self._generate_simple_crypto_kek()

    @utils.synchronized('barbican-simple-crypto-kek')
    def _generate_simple_crypto_kek(self):
        # The conductor regenerates hieradata from several threads, and
        # sysinv-puppet can run beside it. Read the keyring again under
        # the lock so that only the first caller generates the key and
        # every other caller returns the stored one.
        kek = keyring.get_password(self.SERVICE_NAME, self.KEK_KEYRING_USER)
        if not kek:
            kek = Fernet.generate_key().decode()
            keyring.set_password(self.SERVICE_NAME, self.KEK_KEYRING_USER, kek)
            LOG.info("Generated the barbican SimpleCrypto KEK")
        return kek

    def get_system_config(self):
        ksuser = self._get_service_user_name(self.SERVICE_NAME)

        host = (constants.CONTROLLER_FQDN
                if utils.is_fqdn_ready_to_use()
                else None)

        config = {
            'barbican::keystone::auth::public_url': self.get_public_url(),
            'barbican::keystone::auth::internal_url': self.get_internal_url(),
            'barbican::keystone::auth::admin_url': self.get_admin_url(),
            'barbican::keystone::auth::auth_name': ksuser,
            'barbican::keystone::auth::region': self._region_name(),
            'barbican::keystone::auth::tenant': self._get_service_tenant_name(),
            'barbican::keystone::auth::configure_user_role': False,

            'barbican::keystone::authtoken::auth_url':
                self._keystone_identity_uri(host),
            'barbican::keystone::authtoken::auth_uri':
                self._keystone_auth_uri(host),

            'barbican::keystone::authtoken::user_domain_name':
                self._get_service_user_domain_name(),
            'barbican::keystone::authtoken::project_domain_name':
                self._get_service_project_domain_name(),
            'barbican::keystone::authtoken::project_name':
                self._get_service_project_name(),
            'barbican::keystone::authtoken::region_name':
                self._keystone_region_name(),
            'barbican::keystone::authtoken::username': ksuser,

            'openstack::barbican::params::region_name':
                self._get_service_region_name(self.SERVICE_NAME),
            'openstack::barbican::params::service_create':
                self._to_create_services(),
        }

        return config

    def get_secure_system_config(self):
        config = {
            'barbican::db::database_connection':
                self._format_database_connection(self.SERVICE_NAME),

            # Also emitted here, not only in secure_static.yaml: an upgrade
            # copies secure_static.yaml forward from the old release and
            # never regenerates it, while secure_system.yaml is rebuilt for
            # the new release by "sysinv-puppet create-system-config" at
            # deploy start. Both read the same keyring value.
            'openstack::barbican::params::simple_crypto_kek':
                self._get_simple_crypto_kek(),
        }

        return config

    def get_public_url(self):
        return self._format_public_endpoint(self.SERVICE_PORT)

    def get_internal_url(self):
        return self._format_private_endpoint(self.SERVICE_PORT)

    def get_admin_url(self):
        if (self._distributed_cloud_role() ==
                constants.DISTRIBUTED_CLOUD_ROLE_SUBCLOUD):
            return self._format_admin_endpoint(
                self.SERVICE_PORT,
                address=self._get_subcloud_endpoint_address())
        else:
            return self._format_admin_endpoint(self.SERVICE_PORT)

    def get_region_name(self):
        return self._get_service_region_name(self.SERVICE_NAME)
