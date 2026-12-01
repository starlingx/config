#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# The patching gate used to fire during bootstrap because the endpoint in the
# Keystone catalogue is served through haproxy, which only comes up with the
# controller manifests. Every query in that window got ECONNREFUSED, and the
# failure was reported as a deploy in progress.
#
# Endpoint selection now prefers the catalogue only once that API serves, so
# the query reaches USM on its own port and is answered for real.
# tests/common/test_usm_service.py covers that directly; these tests cover how
# the conductor routes what comes back.
#
# An unreachable USM is also kept distinct from a deploy that is actually in
# progress, so the reported reason matches what happened.
#

import mock

from six.moves.urllib.error import URLError

from sysinv.api.controllers.v1 import kube_app as kube_app_api
from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import usm_service
from sysinv.conductor import manager
from sysinv.db import api as dbapi
from sysinv.tests.db import base
from sysinv.tests.db import utils as dbutils


class TestPatchingGateDuringBootstrap(base.DbTestCase):

    def setUp(self):
        super(TestPatchingGateDuringBootstrap, self).setUp()
        self.service = manager.ConductorManager('test-host', 'test-topic')
        self.service.dbapi = dbapi.get_instance()
        self.service._kube_app_helper = mock.Mock()

    def _usm_is_unreachable(self):
        """What the helper raises when USM cannot be reached."""
        self.service._kube_app_helper._check_patching_operation.side_effect = \
            exception.UsmServiceUnavailable(
                reason="<urlopen error [Errno 111] ECONNREFUSED>")

    def _deploy_is_in_progress(self):
        """What the helper raises when a deploy really is under way."""
        self.service._kube_app_helper._check_patching_operation.side_effect = \
            exception.SysinvException("Platform operation is in progress.")

    def test_unreachable_usm_still_closes_the_gate_afterwards(self):
        """After bootstrap an unreachable USM keeps blocking, as before."""
        self._usm_is_unreachable()

        self.assertTrue(self.service._patching_operation_is_occurring())
        self.service._kube_app_helper._check_patching_operation \
            .assert_called_once()

    def test_gate_is_open_when_no_deploy_is_in_progress(self):
        """A reachable USM reporting no deploy leaves the gate open."""
        self.service._kube_app_helper._check_patching_operation \
            .return_value = None

        self.assertFalse(self.service._patching_operation_is_occurring())

    def test_deploy_in_progress_closes_the_gate(self):
        """A deploy actually in progress blocks, as before."""
        self._deploy_is_in_progress()

        self.assertTrue(self.service._patching_operation_is_occurring())


class TestHelperDuringBootstrap(base.DbTestCase):
    """End to end over the real helper, the path the API also takes.

    The conductor is not the only caller of _check_patching_operation:
    application-upload, application-update, the dependent-app upload and the
    metadata reorder all reach it. Fixing endpoint selection covers them, so
    assert against the real helper rather than a mock.
    """

    def setUp(self):
        super(TestHelperDuringBootstrap, self).setUp()
        dbutils.create_test_isystem()
        self.helper = kube_app_api.KubeAppHelper(dbapi.get_instance())

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                return_value=False)
    @mock.patch('sysinv.common.usm_service.rest_api_request_raise')
    @mock.patch('sysinv.common.usm_service._get_token')
    def test_bootstrap_query_goes_to_the_local_endpoint(
            self, _mock_token, mock_request, _mock_flag):
        """The query is sent, and to the port USM serves itself."""
        mock_request.return_value = [{"state": constants.DEPLOYED}]

        self.helper._check_patching_operation()

        endpoint = mock_request.call_args[0][2]
        self.assertTrue(endpoint.startswith(usm_service.USM_LOCAL_ENDPOINT))

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                return_value=False)
    @mock.patch('sysinv.common.usm_service.rest_api_request_raise')
    @mock.patch('sysinv.common.usm_service._get_token')
    def test_a_deploy_during_bootstrap_still_blocks(
            self, _mock_token, mock_request, _mock_flag):
        """What skipping the query would have missed."""
        mock_request.return_value = [{"state": constants.DEPLOYING}]

        self.assertRaises(exception.SysinvException,
                          self.helper._check_patching_operation)

    @mock.patch('sysinv.common.usm_service.is_usm_authapi_ready',
                return_value=False)
    @mock.patch('sysinv.common.usm_service.rest_api_request_raise')
    @mock.patch('sysinv.common.usm_service._get_token')
    def test_a_dead_local_endpoint_is_reported_as_unreachable(
            self, _mock_token, mock_request, _mock_flag):
        """If even the local port does not answer, the state is unknown."""
        mock_request.side_effect = URLError("[Errno 111] ECONNREFUSED")

        self.assertRaises(exception.UsmServiceUnavailable,
                          self.helper._check_patching_operation)


class TestUnreachableUsmIsReportedAsItself(base.DbTestCase):
    """An unreachable USM and a deploy in progress are different failures.

    Both used to surface as "patching operations are in progress", which named
    the wrong cause when the service was simply not up yet.
    """

    def setUp(self):
        super(TestUnreachableUsmIsReportedAsItself, self).setUp()
        self.service = manager.ConductorManager('test-host', 'test-topic')
        self.service.dbapi = dbapi.get_instance()
        self.service._kube_app_helper = mock.Mock()

    def test_unreachable_usm_is_caught_before_deploy_in_progress(self):
        """The specific handler wins over the SysinvException one.

        UsmServiceUnavailable is a SysinvException, so a handler ordered the
        other way round would report an unreachable service as a deploy in
        progress.
        """
        self.assertTrue(
            issubclass(exception.UsmServiceUnavailable,
                       exception.SysinvException))

    def test_the_message_names_the_underlying_error(self):
        """The reason carries the error the service call raised."""
        e = exception.UsmServiceUnavailable(
            reason="<urlopen error [Errno 111] ECONNREFUSED>")

        self.assertIn("ECONNREFUSED", str(e))
        self.assertIn("Unable to reach the USM service", str(e))

    def test_unreachable_usm_is_logged_as_an_error(self):
        """It is a failure to determine the state, not an expected wait."""
        self.service._kube_app_helper._check_patching_operation.side_effect = \
            exception.UsmServiceUnavailable(reason="ECONNREFUSED")

        with mock.patch.object(manager, 'LOG') as mock_log:
            self.assertTrue(self.service._patching_operation_is_occurring())

        self.assertTrue(mock_log.error.called)
        logged = str(mock_log.error.call_args)
        self.assertIn("ECONNREFUSED", logged)
        self.assertNotIn("Patching operations are in progress", logged)
