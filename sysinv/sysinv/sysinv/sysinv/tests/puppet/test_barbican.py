#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

import threading
from unittest import mock

import keyring
import testtools

from cryptography.fernet import Fernet
from cryptography.fernet import InvalidToken
from cryptography.fernet import MultiFernet

from sysinv.puppet.barbican import BarbicanPuppet
from sysinv.tests import keyring_fixture

_KEK_KEY = 'openstack::barbican::params::simple_crypto_kek'

# barbican's published placeholder KEK, the default before 23.0.0.
_PLACEHOLDER = b'dGhpcnR5X3R3b19ieXRlX2tleWJsYWhibGFoYmxhaGg='


class TestBarbicanSimpleCryptoKek(testtools.TestCase):

    def setUp(self):
        super(TestBarbicanSimpleCryptoKek, self).setUp()
        self.useFixture(keyring_fixture.KeyringBackend())
        self.puppet = BarbicanPuppet(mock.MagicMock())
        for name in ('_get_database_username', '_get_database_password',
                     '_get_service_password',
                     '_format_database_connection'):
            patcher = mock.patch.object(BarbicanPuppet, name,
                                        return_value='x')
            patcher.start()
            self.addCleanup(patcher.stop)

    def _kek(self):
        return self.puppet.get_secure_static_config()[_KEK_KEY]

    def _system_kek(self):
        return self.puppet.get_secure_system_config()[_KEK_KEY]

    def test_kek_is_a_fernet_key(self):
        kek = self._kek()
        self.assertEqual(44, len(kek))
        Fernet(kek)

    def test_kek_is_stored_in_the_keyring(self):
        kek = self._kek()
        self.assertEqual(
            kek, keyring.get_password('barbican', 'simple_crypto_kek'))

    def test_kek_is_stable_across_regeneration(self):
        self.assertEqual(self._kek(), self._kek())

    def test_existing_keyring_value_is_used(self):
        stored = Fernet.generate_key().decode()
        keyring.set_password('barbican', 'simple_crypto_kek', stored)
        self.assertEqual(stored, self._kek())

    def test_kek_differs_per_system(self):
        first = self._kek()
        keyring.delete_password('barbican', 'simple_crypto_kek')
        self.assertNotEqual(first, self._kek())

    def test_key_order_keeps_old_secrets_readable(self):
        # puppet writes [generated, placeholder]; barbican encrypts new
        # project KEKs with the first and decrypts with all of them.
        generated = self._kek().encode()
        old = Fernet(_PLACEHOLDER).encrypt(b'project-kek')
        keys = MultiFernet([Fernet(generated), Fernet(_PLACEHOLDER)])
        self.assertEqual(b'project-kek', keys.decrypt(old))
        new = Fernet(generated).encrypt(b'new-project-kek')
        self.assertEqual(b'new-project-kek', keys.decrypt(new))
        self.assertRaises(InvalidToken, Fernet(_PLACEHOLDER).decrypt, new)

    def test_secure_system_emits_the_same_kek(self):
        # Unlock and bootstrap read secure_static.yaml, runtime applies
        # and upgraded systems read secure_system.yaml: same value.
        self.assertEqual(self._kek(), self._system_kek())

    def test_secure_system_generates_kek_after_upgrade(self):
        # An upgrade copies secure_static.yaml forward without a KEK, so
        # the first secure_system.yaml built for the new release
        # generates it, and later static regeneration keeps it.
        self.assertIsNone(
            keyring.get_password('barbican', 'simple_crypto_kek'))
        kek = self._system_kek()
        Fernet(kek)
        self.assertEqual(
            kek, keyring.get_password('barbican', 'simple_crypto_kek'))
        self.assertEqual(kek, self._kek())

    def test_concurrent_generation_stores_one_kek(self):
        # Both callers miss the key on the unlocked read, then race to
        # generate it. The lock and the second read leave one key.
        callers = 4
        barrier = threading.Barrier(callers, timeout=10)
        real_get = keyring.get_password
        first_read = threading.local()

        def get_password(service, user):
            value = real_get(service, user)
            if not getattr(first_read, 'done', False):
                first_read.done = True
                barrier.wait()
            return value

        results = []
        with mock.patch.object(keyring, 'get_password',
                               side_effect=get_password):
            threads = [threading.Thread(
                target=lambda: results.append(self._system_kek()))
                for _ in range(callers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
        self.assertEqual(callers, len(results))
        self.assertEqual(1, len(set(results)))
        self.assertEqual(
            results[0], keyring.get_password('barbican', 'simple_crypto_kek'))
