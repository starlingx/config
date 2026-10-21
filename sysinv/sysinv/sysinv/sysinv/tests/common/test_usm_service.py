#
# Copyright (c) 2024, 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

from six.moves.urllib.error import URLError
from unittest import TestCase
from unittest import mock
from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import usm_service as usm_service_module
from sysinv.common.usm_service import get_platform_upgrade
from sysinv.common.usm_service import get_usm_endpoint
from sysinv.common.usm_service import is_deploy_in_progress
from sysinv.common.usm_service import USM_LOCAL_ENDPOINT
from sysinv.common.usm_service import UsmUpgrade
from sysinv.common.usm_service import get_host_deploy


class TestUSMService(TestCase):
    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_software_upgrade')
    def test_get_platform_upgrade_with_usm_service(self, mock_get_software_upgrade):
        usm_deploy = {
            "from_release": "1.0",
            "to_release": "2.0",
            "state": "in_progress"
        }
        expected_response = UsmUpgrade(
                "in_progress",
                "1.0",
                "2.0")
        mock_get_software_upgrade.return_value = usm_deploy
        mock_dbapi = mock.Mock()

        result = get_platform_upgrade(mock_dbapi)

        self.assertEqual(result, expected_response)

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_region_name', lambda dbapi: 'RegionOne')
    @mock.patch('sysinv.common.usm_service.get_software_upgrade')
    def test_unreadable_state_raises_notfound_during_migration(
            self, mock_get_software_upgrade):
        # USM is unreachable (raises) and there is no cache, while the SX-to-DX
        # migration capability is set: treat it as "no upgrade" (NotFound) so
        # the conversion unlock is not blocked.
        usm_service_module.usm_upgrade = {"upgrade": None, "retrieved_at": None}
        mock_get_software_upgrade.side_effect = URLError("USM unreachable")
        dbapi = mock.Mock()
        dbapi.isystem_get_one.return_value.capabilities = {
            'simplex_to_duplex_migration': True}

        self.assertRaises(exception.NotFound,
                          get_platform_upgrade, dbapi, timeout=1)

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_region_name', lambda dbapi: 'RegionOne')
    @mock.patch('sysinv.common.usm_service.get_software_upgrade')
    def test_unreadable_state_raises_hard_error_without_migration(
            self, mock_get_software_upgrade):
        # USM is unreachable (raises) and there is no cache, with no migration
        # capability set (incl. a plain AIO-SX upgrade): keep the hard error so
        # a caller such as host-unlock does not proceed assuming there is no
        # upgrade when the state is unknown.
        usm_service_module.usm_upgrade = {"upgrade": None, "retrieved_at": None}
        mock_get_software_upgrade.side_effect = URLError("USM unreachable")
        dbapi = mock.Mock()
        dbapi.isystem_get_one.return_value.capabilities = {}

        self.assertRaises(exception.CannotQueryPlatformUpgrade,
                          get_platform_upgrade, dbapi, timeout=1)

    @mock.patch('sysinv.common.usm_service.get_usm_endpoint')
    @mock.patch('sysinv.common.usm_service._get_token')
    @mock.patch('sysinv.common.usm_service.get_region_name')
    @mock.patch('sysinv.common.usm_service.rest_api_request')
    def test_get_host_deploy(self,
                             mock_rest_api_request,
                             mock_get_region_name,
                             mock_get_token,
                             mock_get_usm_endpoint):

        mock_get_region_name.return_value = "RegionOne"
        mock_get_token.return_value = None
        mock_get_usm_endpoint.return_value = "localhost:3000"

        host_deploy_controller_0 = {
            "hostname": "controller-0",
            "software_release": "24.09.0",
            "target_release": "24.09.1",
            "reboot_required": "true",
            "host_state": "pending"
        }

        host_deploy_controller_1 = {
            "hostname": "controller-1",
            "software_release": "24.09.0",
            "target_release": "24.09.1",
            "reboot_required": "true",
            "host_state": "pending"
        }

        valid_host_deploy_list = [
            host_deploy_controller_0,
            host_deploy_controller_1
        ]

        class FakeObject(object):
            a = 0
            b = 'c'
            d = None

        error_string = "HTTP Error e.code=401 e=HTTP Error 401: Unauthorized"

        mock_dbapi = mock.Mock()
        hostname = 'controller-0'

        # Handle variety of responses from rest api
        mock_rest_api_request.side_effect = [
            None,
            {},
            FakeObject(),
            error_string,
            valid_host_deploy_list,
        ]

        # None
        result = get_host_deploy(mock_dbapi, hostname)
        self.assertEqual(result, None)

        # {} - empty dict
        result = get_host_deploy(mock_dbapi, hostname)
        self.assertEqual(result, None)

        # FakeObject
        result = get_host_deploy(mock_dbapi, hostname)
        self.assertEqual(result, None)

        # error string
        result = get_host_deploy(mock_dbapi, hostname)
        self.assertEqual(result, None)

        # valid_host_deploy_list
        result = get_host_deploy(mock_dbapi, hostname)
        self.assertDictEqual(result, host_deploy_controller_0)


class TestGetUsmEndpoint(TestCase):
    """Which endpoint a query is sent to depends on what is serving.

    The catalogue entry is served through haproxy, brought up by the
    controller manifests at first unlock. The catalogue advertises it before
    then, so preferring it unconditionally sent queries to an address where
    nothing was listening yet.
    """

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    def test_catalogue_is_used_once_the_authapi_serves(self):
        token = mock.Mock()
        token.get_service_internal_url.return_value = "http://10.0.0.1:5497"

        self.assertEqual(get_usm_endpoint(token), "http://10.0.0.1:5497")
        token.get_service_internal_url.assert_called_once_with("usm", "usm")

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                lambda: False)
    def test_local_endpoint_is_used_before_the_authapi_serves(self):
        """A token exists during bootstrap, but nothing answers at haproxy."""
        token = mock.Mock()

        self.assertEqual(get_usm_endpoint(token), USM_LOCAL_ENDPOINT)
        token.get_service_internal_url.assert_not_called()

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    def test_local_endpoint_is_used_without_a_token(self):
        """Unchanged: no token means no catalogue to read."""
        self.assertEqual(get_usm_endpoint(None), USM_LOCAL_ENDPOINT)


class TestIsDeployInProgress(TestCase):
    """The query is answered during bootstrap, not skipped.

    USM serves its own port throughout, so the deploy state is knowable even
    before the authenticated API is up. Assuming no deploy there would be a
    guess, and would let an application operation run during a real one.
    """

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                lambda: False)
    @mock.patch('sysinv.common.usm_service.get_release_list')
    def test_deploy_is_reported_during_bootstrap(self, mock_get_release_list):
        """A deploy under way is caught even before the authapi serves."""
        mock_get_release_list.return_value = [{"state": constants.DEPLOYING}]

        self.assertTrue(is_deploy_in_progress("RegionOne"))
        mock_get_release_list.assert_called_once()

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                lambda: False)
    @mock.patch('sysinv.common.usm_service.get_release_list')
    def test_no_deploy_during_bootstrap_does_not_block(
            self, mock_get_release_list):
        """The ordinary bootstrap: USM answers, and nothing is deploying."""
        mock_get_release_list.return_value = [{"state": constants.DEPLOYED}]

        self.assertFalse(is_deploy_in_progress("RegionOne"))
        mock_get_release_list.assert_called_once()

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_release_list')
    def test_deploying_release_reports_a_deploy(self, mock_get_release_list):
        """A ready authapi is queried, and a real deploy is reported."""
        mock_get_release_list.return_value = [{"state": constants.DEPLOYING}]

        self.assertTrue(is_deploy_in_progress("RegionOne"))
        mock_get_release_list.assert_called_once()

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready', lambda: True)
    @mock.patch('sysinv.common.usm_service.get_release_list')
    def test_query_errors_are_not_swallowed(self, mock_get_release_list):
        """A failed query stays a failure.

        The caller turns it into UsmServiceUnavailable and blocks; returning
        False here would claim no deploy is in progress without having asked.
        """
        mock_get_release_list.side_effect = URLError("[Errno 111] ECONNREFUSED")

        self.assertRaises(URLError, is_deploy_in_progress, "RegionOne")
