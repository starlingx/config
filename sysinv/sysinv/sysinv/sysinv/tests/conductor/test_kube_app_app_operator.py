#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2020 Intel Corporation
# Copyright (c) 2026 Wind River Systems, Inc.
#
# All Rights Reserved.
#

"""Test class for Sysinv kube_app AppOperator."""

import fixtures
import os
import re
import yaml

from unittest import mock

from oslo_context import context

from sysinv.common import constants
from sysinv.common import exception
from sysinv.conductor import kube_app
from sysinv.conductor import manager
from sysinv.db import api as dbapi
from sysinv.db.sqlalchemy import models
from sysinv.helm import helm
from sysinv.helm.lifecycle_constants import LifecycleConstants
from sysinv.helm.lifecycle_hook import LifecycleHookInfo
from sysinv.objects import kube_app as obj_app

from sysinv.tests.db import base
from sysinv.tests.db import utils as dbutils


class AppOperatorTestCase(base.DbTestCase):

    def setUp(self):
        super(AppOperatorTestCase, self).setUp()

        # Manager holds apps_metadata dict
        self.service = manager.ConductorManager('test-host', 'test-topic')

        # Set up objects for testing
        self.helm_operator = helm.HelmOperator(dbapi.get_instance())
        self.app_operator = kube_app.AppOperator(dbapi.get_instance(),
                                                 self.helm_operator,
                                                 self.service.apps_metadata)
        self.context = context.get_admin_context()
        self.dbapi = dbapi.get_instance()
        self.temp_dir = self.useFixture(fixtures.TempDir())

    def test_activate(self):
        # Create kubernetes apps
        dbutils.create_test_app(name='test-app-1',
                                active=True)
        test_app_1 = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertEqual(test_app_1.active, True)
        res = self.app_operator.activate(test_app_1)
        # check was_active
        self.assertEqual(res, True)
        # check current active
        self.assertEqual(test_app_1.active, True)

        dbutils.create_test_app(name='test-app-2',
                                active=False)
        test_app_2 = obj_app.get_by_name(self.context, 'test-app-2')
        self.assertEqual(test_app_2.active, False)
        res = self.app_operator.activate(test_app_2)
        # check was_active
        self.assertEqual(res, False)
        # check current active
        self.assertEqual(test_app_2.active, True)

    def test_deactivate(self):
        # Create kubernetes apps
        dbutils.create_test_app(name='test-app-1',
                                active=True)
        test_app_1 = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertEqual(test_app_1.active, True)
        res = self.app_operator.deactivate(test_app_1)
        # check was_active
        self.assertEqual(res, True)
        # check current active
        self.assertEqual(test_app_1.active, False)

        dbutils.create_test_app(name='test-app-2',
                                active=False)
        test_app_2 = obj_app.get_by_name(self.context, 'test-app-2')
        self.assertEqual(test_app_2.active, False)
        res = self.app_operator.deactivate(test_app_2)
        # check was_active
        self.assertEqual(res, False)
        # check current active
        self.assertEqual(test_app_2.active, False)

    def test_get_appname(self):
        test_app_name = 'test-app-1'
        dbutils.create_test_app(name=test_app_name,
                                status=constants.APP_APPLY_SUCCESS)
        test_app_1 = obj_app.get_by_name(self.context, 'test-app-1')
        app_name = self.app_operator.get_appname(test_app_1)
        self.assertEqual(test_app_name, app_name)

    def test_is_app_active(self):
        dbutils.create_test_app(name='test-app-1',
                                active=True)
        test_app_1 = obj_app.get_by_name(self.context, 'test-app-1')
        self.app_operator.activate(test_app_1)
        is_active = self.app_operator.is_app_active(test_app_1)
        self.assertEqual(is_active, True)
        self.app_operator.deactivate(test_app_1)
        is_active = self.app_operator.is_app_active(test_app_1)
        self.assertEqual(is_active, False)

    def test_reapply(self):
        dbutils.create_test_app(name='test-app-1',
                                active=True)
        constants.APP_PENDING_REAPPLY_FLAG = self.temp_dir.path + "/.app_reapply"
        self.app_operator.set_reapply('test-app-1')
        result = self.app_operator.needs_reapply('test-app-1')
        self.assertEqual(result, True)
        self.app_operator.clear_reapply('test-app-1')
        result = self.app_operator.needs_reapply('test-app-1')
        self.assertEqual(result, False)

    def test_is_app_aborted(self):
        self.app_operator.abort_requested["test_app"] = True
        res = self.app_operator.is_app_aborted("test_app")
        self.assertEqual(res, True)
        res = self.app_operator.is_app_aborted("test_app_123")
        self.assertEqual(res, False)

    def test_load_application_metadata_from_database_with_metadata(self):
        metadata = {"desired_state": "applied", "maintain_user_overrides": True}
        dbutils.create_test_app(name="test-app-1", app_metadata=metadata)
        test_app = obj_app.get_by_name(self.context, "test-app-1")

        self.app_operator.load_application_metadata_from_database(test_app)

        self.assertIn("test-app-1", self.service.apps_metadata["apps"])
        self.assertEqual(self.service.apps_metadata["apps"]["test-app-1"], metadata)

    def test_load_application_metadata_from_database_without_metadata(self):
        dbutils.create_test_app(name="test-app-2", app_metadata=None)
        test_app = obj_app.get_by_name(self.context, "test-app-2")

        with fixtures.MockPatchObject(
            self.app_operator, "load_application_metadata_from_file"
        ) as mock_load:
            self.app_operator.load_application_metadata_from_database(test_app)
            self.assertEqual(mock_load.mock.call_count, 1)

    def test_clear_stuck_applications_recovers_update_starting(self):
        """An app interrupted (e.g. by a controller swact) while in the
        'update-starting' status must be recovered by
        _clear_stuck_applications() on the next conductor start, the same
        way 'updating' (APP_UPDATE_IN_PROGRESS) already is.

        Before the fix, APP_UPDATE_STARTING was missing from the status
        list checked by _clear_stuck_applications(), so the app was left
        stuck forever and the "Application Update In Progress" alarm was
        never cleared.

        See https://bugs.launchpad.net/starlingx/+bug/2164738
        """
        dbutils.create_test_app(name='test-app-1',
                                status=constants.APP_UPDATE_STARTING)

        self.app_operator._clear_stuck_applications()

        updated_app = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertNotEqual(updated_app.status,
                            constants.APP_UPDATE_STARTING)
        self.assertEqual(updated_app.status, constants.APP_APPLY_FAILURE)

    def test_clear_stuck_applications_recovers_update_starting_platform_managed(self):
        """For platform-managed apps stuck in 'update-starting', recovery
        should set the status back to 'uploaded' (not 'apply-failed') so
        that the periodic app audit can safely reapply it, matching the
        existing behavior for APP_UPDATE_IN_PROGRESS.
        """
        dbutils.create_test_app(name='platform-integ-apps',
                                status=constants.APP_UPDATE_STARTING)
        self.service.apps_metadata[
            constants.APP_METADATA_PLATFORM_MANAGED_APPS][
                'platform-integ-apps'] = {}

        self.app_operator._clear_stuck_applications()

        updated_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        self.assertEqual(updated_app.status, constants.APP_UPLOAD_SUCCESS)

    def test_abort_operation_handles_update_starting(self):
        """_abort_operation() must have explicit handling for
        APP_UPDATE_STARTING instead of falling through to the
        'No abort handling code for app status' error path.
        """
        dbutils.create_test_app(name='test-app-1',
                                status=constants.APP_UPDATE_STARTING)
        test_app = obj_app.get_by_name(self.context, 'test-app-1')
        app = kube_app.AppOperator.Application(test_app)

        with fixtures.MockPatchObject(
            self.app_operator, "app_lifecycle_actions"
        ):
            self.app_operator._abort_operation(
                app, app.status, reset_status=True)

        updated_app = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertEqual(updated_app.status, constants.APP_APPLY_FAILURE)

    def test_reset_recovery_attempts_clears_counter(self):
        """A successful apply must clear the auto-recovery attempt counter.

        A transient failure that is later recovered must not leave
        recovery_attempts elevated, or a future failure inherits a
        reduced retry budget.
        """
        dbutils.create_test_app(name='test-app-1',
                                status=constants.APP_APPLY_SUCCESS,
                                recovery_attempts=3)
        test_app = obj_app.get_by_name(self.context, 'test-app-1')
        app = kube_app.AppOperator.Application(test_app)
        self.assertEqual(app.recovery_attempts, 3)

        app.reset_recovery_attempts()

        updated_app = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertEqual(updated_app.recovery_attempts, 0)

    def test_reset_recovery_attempts_noop_when_already_zero(self):
        """Resetting an already-zero counter should not raise or persist."""
        dbutils.create_test_app(name='test-app-1',
                                status=constants.APP_APPLY_SUCCESS,
                                recovery_attempts=0)
        test_app = obj_app.get_by_name(self.context, 'test-app-1')
        app = kube_app.AppOperator.Application(test_app)

        app.reset_recovery_attempts()

        updated_app = obj_app.get_by_name(self.context, 'test-app-1')
        self.assertEqual(updated_app.recovery_attempts, 0)

    def test_clear_stuck_applications_reports_missing_dependent_apps(self):
        """When a platform-managed app is reset back to 'uploaded', the
        progress message must keep reporting its missing dependent apps,
        matching what perform_app_upload does. Otherwise the reason the
        app cannot be applied is lost from the progress column.
        """
        dbutils.create_test_app(name='platform-integ-apps',
                                status=constants.APP_UPDATE_STARTING)
        self.service.apps_metadata[
            constants.APP_METADATA_PLATFORM_MANAGED_APPS][
                'platform-integ-apps'] = {}

        metadata = {
            constants.APP_METADATA_DEPENDENT_APPS: [
                {'name': 'dependency-app', 'version': '1.0-1'}
            ]
        }
        with fixtures.MockPatchObject(
            self.app_operator, "retrieve_application_metadata_from_file",
            return_value=metadata
        ):
            self.app_operator._clear_stuck_applications()

        updated_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        self.assertEqual(updated_app.status, constants.APP_UPLOAD_SUCCESS)
        self.assertIn('dependency-app', updated_app.progress)
        self.assertIn('missing apps', updated_app.progress)

    def test_clear_stuck_applications_no_missing_dependent_apps(self):
        """With no missing dependent apps, the progress message must be
        left untouched by the dependency evaluation.
        """
        dbutils.create_test_app(name='platform-integ-apps',
                                status=constants.APP_UPDATE_STARTING)
        self.service.apps_metadata[
            constants.APP_METADATA_PLATFORM_MANAGED_APPS][
                'platform-integ-apps'] = {}

        with fixtures.MockPatchObject(
            self.app_operator, "retrieve_application_metadata_from_file",
            return_value={}
        ):
            self.app_operator._clear_stuck_applications()

        updated_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        self.assertEqual(updated_app.status, constants.APP_UPLOAD_SUCCESS)
        self.assertNotIn('missing apps', updated_app.progress)

    def test_clear_stuck_applications_progress_fits_db_column(self):
        """The progress message must fit the 'progress' column.

        The message is assembled from an unbounded list of missing
        dependent apps, so with enough dependencies it can exceed the
        column width. Persisting it then raises DBError from inside
        AppOperator.__init__, which propagates out of
        ConductorManager._start() and prevents the conductor from ever
        starting its RPC server, leaving every subsequent RPC to time
        out.

        This cannot be caught by a DB round-trip: the test backend does
        not enforce VARCHAR lengths, so the length is asserted directly.
        """
        progress_max_length = models.KubeApp.progress.type.length

        dbutils.create_test_app(name='platform-integ-apps',
                                status=constants.APP_UPDATE_STARTING)
        self.service.apps_metadata[
            constants.APP_METADATA_PLATFORM_MANAGED_APPS][
                'platform-integ-apps'] = {}

        # Enough dependencies to overflow the column on their own
        metadata = {
            constants.APP_METADATA_DEPENDENT_APPS: [
                {'name': 'dependency-app-%d' % i, 'version': r'\d+\.\d+-\d+'}
                for i in range(10)
            ]
        }
        with fixtures.MockPatchObject(
            self.app_operator, "retrieve_application_metadata_from_file",
            return_value=metadata
        ):
            self.app_operator._clear_stuck_applications()

        updated_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        self.assertEqual(updated_app.status, constants.APP_UPLOAD_SUCCESS)
        self.assertLessEqual(len(updated_app.progress), progress_max_length)
        # The reason must still be reported, not truncated away entirely
        self.assertIn('missing apps', updated_app.progress)

    def test_abort_operation_progress_fits_db_column(self):
        """_abort_operation must bound the progress message it persists.

        Guards the reset_status=True branch, which writes to the DB
        directly instead of going through _update_app_status().
        """
        progress_max_length = models.KubeApp.progress.type.length

        dbutils.create_test_app(name='platform-integ-apps',
                                status=constants.APP_APPLY_IN_PROGRESS)
        self.service.apps_metadata[
            constants.APP_METADATA_PLATFORM_MANAGED_APPS][
                'platform-integ-apps'] = {}
        test_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        app = kube_app.AppOperator.Application(test_app)

        oversized_msg = 'x' * (progress_max_length * 2)
        with fixtures.MockPatchObject(
            self.app_operator, "_append_missing_dependent_apps_msg",
            return_value=oversized_msg
        ):
            self.app_operator._abort_operation(app, app.status,
                                               reset_status=True)

        updated_app = obj_app.get_by_name(self.context, 'platform-integ-apps')
        self.assertEqual(updated_app.status, constants.APP_UPLOAD_SUCCESS)
        self.assertLessEqual(len(updated_app.progress), progress_max_length)


class _FakeCondition(object):
    def __init__(self, cond_type, status, reason=None):
        self.type = cond_type
        self.status = status
        self.reason = reason


class _FakePodStatus(object):
    def __init__(self, phase=None, conditions=None, reason=None, message=None):
        self.phase = phase
        self.conditions = conditions
        self.reason = reason
        self.message = message


class _FakeMeta(object):
    def __init__(self, name):
        self.name = name


class _FakePod(object):
    def __init__(self, name, *, phase=None, ready=None, ready_reason=None,
                 reason=None, has_status=True):
        self.metadata = _FakeMeta(name)
        if not has_status:
            self.status = None
            return
        conditions = None
        if ready is not None:
            status = 'True' if ready else 'False'
            conditions = [_FakeCondition('Ready', status, ready_reason)]
        self.status = _FakePodStatus(phase=phase, conditions=conditions,
                                     reason=reason)


class VerifyPodsStatusForReleaseTestCase(base.DbTestCase):
    """Tests for FluxCDHelper.verify_pods_status_for_release().

    An orphaned 'Failed' pod (left by a node reboot) must not block the
    release, as long as the live replacement pod is ready. A genuinely
    not-ready pod must still block it.
    """

    def setUp(self):
        super(VerifyPodsStatusForReleaseTestCase, self).setUp()
        self.dbapi = dbapi.get_instance()
        self.kube = mock.MagicMock()
        self.fluxcd = kube_app.FluxCDHelper(self.dbapi, self.kube)
        self.chart_obj = {"chart_label": "dex", "namespace": "kube-system"}

        # Force the AIO-SX code path (the check is a no-op otherwise).
        p = mock.patch(
            'sysinv.common.utils.is_aio_simplex_system', return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def _set_pods(self, pods):
        self.kube.kube_get_pods_by_selector.return_value = pods

    def test_orphaned_failed_pod_with_ready_replacement_is_ready(self):
        # Orphaned Failed pod next to a ready replacement -> release ready.
        self._set_pods([
            _FakePod('oidc-dex-old-orphan', phase='Failed', ready=False,
                     reason='Terminated'),
            _FakePod('oidc-dex-new', phase='Running', ready=True),
        ])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_genuinely_not_ready_pod_blocks(self):
        # A live pod that is simply not ready yet must still gate readiness.
        self._set_pods([
            _FakePod('oidc-dex-new', phase='Running', ready=False),
        ])
        self.assertFalse(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_all_pods_ready(self):
        self._set_pods([
            _FakePod('oidc-dex-a', phase='Running', ready=True),
            _FakePod('oidc-dex-b', phase='Running', ready=True),
        ])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_completed_job_pod_is_ready(self):
        # A completed Job pod (Succeeded/PodCompleted) is treated as ready
        # via check_pod_completed(), not skipped as a failure.
        self._set_pods([
            _FakePod('some-job', phase='Succeeded', ready=False,
                     ready_reason='PodCompleted'),
        ])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_failed_pod_alone_still_reports_ready(self):
        # Only a Failed orphan and no live pod -> release is ready.
        self._set_pods([
            _FakePod('oidc-dex-old-orphan', phase='Failed', ready=False,
                     reason='Terminated'),
        ])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_pod_with_no_status_is_skipped(self):
        # A pod with no status yet is skipped (not an error); a ready pod
        # still keeps the result True.
        self._set_pods([
            _FakePod('pending-pod', has_status=False),
            _FakePod('oidc-dex-new', phase='Running', ready=True),
        ])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))

    def test_no_pods_is_ready(self):
        self._set_pods([])
        self.assertTrue(
            self.fluxcd.verify_pods_status_for_release(self.chart_obj))


class RunKubectlKustomizeTestCase(base.DbTestCase):
    """Apply is retried once server-side if the annotation is too long."""

    MANIFEST_DIR = '/opt/platform/fluxcd/test/manifest'
    TOO_LONG_ERR = ('The Secret "dex-system-overrides" is invalid: '
                    'metadata.annotations: Too long: may not be more '
                    'than 262144 bytes')

    def setUp(self):
        super(RunKubectlKustomizeTestCase, self).setUp()
        self.fluxcd = kube_app.FluxCDHelper(mock.MagicMock(),
                                            mock.MagicMock())
        p = mock.patch('sysinv.conductor.kube_app.subprocess.Popen')
        self.popen = p.start()
        self.addCleanup(p.stop)

    def _set_results(self, results):
        """Each Popen call returns the next (returncode, stderr)."""
        processes = []
        for returncode, stderr in results:
            proc = mock.MagicMock()
            proc.returncode = returncode
            proc.communicate.return_value = ('', stderr)
            processes.append(proc)
        self.popen.side_effect = processes

    def _cmd(self, call_index):
        return self.popen.call_args_list[call_index][0][0]

    def test_apply_success_is_client_side_only(self):
        self._set_results([(0, '')])

        self.assertTrue(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_APPLY, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 1)
        self.assertNotIn('--server-side', self._cmd(0))
        self.assertNotIn('--force-conflicts', self._cmd(0))

    def test_apply_annotation_too_long_retries_server_side(self):
        self._set_results([(1, self.TOO_LONG_ERR), (0, '')])

        self.assertTrue(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_APPLY, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 2)
        self.assertNotIn('--server-side', self._cmd(0))
        self.assertIn('--server-side', self._cmd(1))
        self.assertIn('--force-conflicts', self._cmd(1))
        self.assertIn(self.MANIFEST_DIR, self._cmd(1))

    def test_apply_annotation_too_long_retries_only_once(self):
        self._set_results([(1, self.TOO_LONG_ERR),
                           (1, self.TOO_LONG_ERR)])

        self.assertFalse(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_APPLY, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 2)

    def test_apply_other_error_is_not_retried(self):
        self._set_results([(1, 'connection refused')])

        self.assertFalse(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_APPLY, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 1)

    def test_apply_server_side_failure_is_returned(self):
        self._set_results([
            (1, self.TOO_LONG_ERR),
            (1, 'The Secret "dex-system-overrides" is invalid: data: '
                'Too long: may not be more than 1048576 bytes')])

        self.assertFalse(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_APPLY, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 2)

    def test_validate_never_uses_server_side(self):
        self._set_results([(1, self.TOO_LONG_ERR)])

        self.assertFalse(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_VALIDATE, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 1)
        self.assertIn('--dry-run=server', self._cmd(0))
        self.assertNotIn('--server-side', self._cmd(0))

    def test_delete_never_uses_server_side(self):
        self._set_results([(1, self.TOO_LONG_ERR)])

        self.assertFalse(self.fluxcd.run_kubectl_kustomize(
            constants.KUBECTL_KUSTOMIZE_DELETE, self.MANIFEST_DIR))

        self.assertEqual(self.popen.call_count, 1)
        self.assertNotIn('--server-side', self._cmd(0))


class AppOperatorLifecycleHookTestCase(base.DbTestCase):
    """Tests for the lifecycle hook dispatch observability.

    The lifecycle operator is mocked here, since what is under test is the
    dispatch performed by AppOperator.app_lifecycle_actions() and not the
    behaviour of any particular application plugin.
    """

    EXECUTION_ID_RE = re.compile(
        r"Execution id: "
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")

    def setUp(self):
        super(AppOperatorLifecycleHookTestCase, self).setUp()

        # Manager holds apps_metadata dict
        self.service = manager.ConductorManager('test-host', 'test-topic')

        self.helm_operator = mock.MagicMock()
        self.app_operator = kube_app.AppOperator(dbapi.get_instance(),
                                                 self.helm_operator,
                                                 self.service.apps_metadata)
        self.context = context.get_admin_context()

    def _dispatch_lifecycle_hook(self, app_name='test-hook-app',
                                 hook_side_effect=None,
                                 activate_side_effect=None):
        """Dispatch a lifecycle hook with a mocked lifecycle operator."""
        dbutils.create_test_app(name=app_name)
        rpc_app = obj_app.get_by_name(self.context, app_name)

        hook_info = LifecycleHookInfo()
        hook_info.init(LifecycleConstants.APP_LIFECYCLE_MODE_MANUAL,
                       LifecycleConstants.APP_LIFECYCLE_TYPE_OPERATION,
                       LifecycleConstants.APP_LIFECYCLE_TIMING_PRE,
                       constants.APP_APPLY_OP)

        lifecycle_op = mock.MagicMock()
        lifecycle_op.app_lifecycle_actions.side_effect = hook_side_effect

        self.helm_operator.get_app_lifecycle_operator.return_value = lifecycle_op
        self.helm_operator.plugins.activate_plugins.side_effect = \
            activate_side_effect

        self.app_operator.app_lifecycle_actions(
            None, None, rpc_app, hook_info)

    def test_logs_start_and_finish(self):
        """A successful hook execution must log both a start and a finish
        message, sharing the same execution id, and the finish message must
        report how long the hook took.
        """
        self._dispatch_lifecycle_hook()

        output = self.log_fixture.output
        execution_ids = self.EXECUTION_ID_RE.findall(output)

        self.assertIn('started', output)
        self.assertEqual(len(execution_ids), 2)
        self.assertEqual(execution_ids[0], execution_ids[1])
        self.assertIsNotNone(
            re.search(r"completed in \d+\.\d{3} seconds", output))

    def test_logs_finish_on_failure(self):
        """A hook that raises must still log the finish message, reporting
        the failure, and the exception must be propagated to the caller.
        """
        self.assertRaises(
            exception.SysinvException,
            self._dispatch_lifecycle_hook,
            hook_side_effect=exception.SysinvException("hook exploded"))

        output = self.log_fixture.output
        execution_ids = self.EXECUTION_ID_RE.findall(output)

        self.assertEqual(len(execution_ids), 2)
        self.assertEqual(execution_ids[0], execution_ids[1])
        self.assertIn('failed (SysinvException: hook exploded)', output)

    def test_logs_rejection_as_rejected(self):
        """An operation rejected by a semantic check is expected behaviour,
        not a failure, and must be reported as such.
        """
        self.assertRaises(
            exception.LifecycleSemanticCheckException,
            self._dispatch_lifecycle_hook,
            hook_side_effect=exception.LifecycleSemanticCheckException())

        output = self.log_fixture.output

        self.assertIn('rejected (LifecycleSemanticCheckException', output)
        self.assertNotIn('failed (', output)

    def test_logs_finish_on_plugin_activation_failure(self):
        """Plugin activation failures must not leave a start message without
        its matching finish message.
        """
        self.assertRaises(
            exception.SysinvException,
            self._dispatch_lifecycle_hook,
            activate_side_effect=exception.SysinvException("no plugins"))

        output = self.log_fixture.output
        execution_ids = self.EXECUTION_ID_RE.findall(output)

        self.assertEqual(len(execution_ids), 2)
        self.assertEqual(execution_ids[0], execution_ids[1])
        self.assertIn('failed (SysinvException: no plugins)', output)

    def test_execution_ids_are_unique(self):
        """Each hook execution must get its own id, so that concurrent
        executions can be told apart.
        """
        self._dispatch_lifecycle_hook(app_name='test-hook-app-1')
        self._dispatch_lifecycle_hook(app_name='test-hook-app-2')

        execution_ids = self.EXECUTION_ID_RE.findall(self.log_fixture.output)

        self.assertEqual(len(execution_ids), 4)
        self.assertEqual(execution_ids[0], execution_ids[1])
        self.assertEqual(execution_ids[2], execution_ids[3])
        self.assertNotEqual(execution_ids[0], execution_ids[2])


class GetListOfChartsFilterInactiveAppTestCase(base.DbTestCase):
    """_get_list_of_charts() filter_inactive_app handling.

    During an app update the from_app is set to inactive before
    perform_app_update() runs. The suspend, cleanup and resume helpers must
    still get its charts, while every other caller keeps the inactive filter.
    """

    APP_NAME = 'test-chart-app'
    APP_VERSION = '1.0-1'
    NAMESPACE = 'kube-system'
    METADATA_NAME = 'test-chart'
    CHART_LABEL = 'test-chart-label'
    CHART_VERSION = '1.0.0'
    RELEASE = 'test-release'
    REPO_URL = 'http://controller:8080/helm_charts/stx-platform'
    REPO_NAME = 'stx-platform'

    def setUp(self):
        super(GetListOfChartsFilterInactiveAppTestCase, self).setUp()
        self.service = manager.ConductorManager('test-host', 'test-topic')
        self.helm_operator = helm.HelmOperator(dbapi.get_instance())
        self.app_operator = kube_app.AppOperator(dbapi.get_instance(),
                                                 self.helm_operator,
                                                 self.service.apps_metadata)
        self.dbapi = dbapi.get_instance()
        self.temp_dir = self.useFixture(fixtures.TempDir())

        # Keep the synced FluxCD manifest under a temp dir.
        self.useFixture(fixtures.MonkeyPatch(
            'sysinv.common.constants.APP_FLUXCD_DATA_PATH',
            self.temp_dir.path))

        # Not a system app, so is_chart_enabled() is not consulted.
        self.useFixture(fixtures.MockPatchObject(
            kube_app.AppOperator.Application, 'system_app',
            new_callable=mock.PropertyMock, return_value=False))

        self.useFixture(fixtures.MockPatchObject(
            kube_app.helm_utils, 'extract_repository_info',
            return_value={'url': self.REPO_URL,
                          'name': self.REPO_NAME,
                          'path': self.temp_dir.path}))
        self.useFixture(fixtures.MockPatchObject(
            kube_app.helm_utils, 'get_chart_tarball_path',
            return_value='/fake/test-chart-label-1.0.0.tgz'))
        self.useFixture(fixtures.MockPatchObject(
            kube_app.helm_utils, 'call_fluxcd_repository_reconciliation'))

        helmrelease = self._helmrelease()
        self.m_kustomize = self.useFixture(fixtures.MockPatchObject(
            kube_app.cutils, 'get_resources_list_via_kubectl_kustomize',
            return_value=[helmrelease])).mock

        self.m_kube = self.useFixture(fixtures.MockPatchObject(
            self.app_operator, '_kube')).mock
        self.m_kube.get_helmcharts_info.return_value = {}

    def _helmrelease(self):
        return {
            'apiVersion': 'helm.toolkit.fluxcd.io/v2',
            'kind': 'HelmRelease',
            'metadata': {'name': self.METADATA_NAME,
                         'namespace': self.NAMESPACE},
            'spec': {
                'releaseName': self.RELEASE,
                'chart': {'spec': {'chart': self.CHART_LABEL,
                                   'version': self.CHART_VERSION}},
            },
        }

    def _write_manifest(self, app):
        manifest = app.sync_fluxcd_manifest
        chart_dir = os.path.join(manifest, self.METADATA_NAME)
        base_dir = os.path.join(manifest, 'base')
        os.makedirs(chart_dir)
        os.makedirs(base_dir)

        files = {
            os.path.join(manifest, constants.APP_ROOT_KUSTOMIZE_FILE):
                {'resources': ['base', self.METADATA_NAME]},
            os.path.join(base_dir, 'helmrepository.yaml'):
                {'kind': 'HelmRepository',
                 'metadata': {'name': self.REPO_NAME},
                 'spec': {'url': self.REPO_URL}},
            os.path.join(chart_dir, 'kustomization.yaml'):
                {'resources': ['helmrelease.yaml']},
            os.path.join(chart_dir, 'helmrelease.yaml'):
                self._helmrelease(),
        }
        for path, content in files.items():
            with open(path, 'w') as f:
                yaml.safe_dump(content, f)

    def _make_app(self, status):
        db_app = dbutils.create_test_app(name=self.APP_NAME,
                                         app_version=self.APP_VERSION,
                                         status=status)
        app = kube_app.AppOperator.Application(db_app)
        self._write_manifest(app)
        return app

    def _assert_single_chart(self, charts):
        self.assertEqual(1, len(charts))
        chart = charts[0]
        self.assertEqual(self.METADATA_NAME, chart.metadata_name)
        self.assertEqual(self.METADATA_NAME, chart.name)
        self.assertEqual(self.NAMESPACE, chart.namespace)
        self.assertEqual(self.RELEASE, chart.release)
        self.assertEqual(self.CHART_LABEL, chart.chart_label)
        self.assertEqual(self.CHART_VERSION, chart.chart_version)

    def test_inactive_app_filtered_by_default(self):
        app = self._make_app(constants.APP_INACTIVE_STATE)

        charts = self.app_operator._get_list_of_charts(app)

        self.assertEqual([], charts)
        self.m_kustomize.assert_not_called()

    def test_inactive_app_filtered_when_filter_inactive_app_true(self):
        app = self._make_app(constants.APP_INACTIVE_STATE)

        charts = self.app_operator._get_list_of_charts(
            app, filter_inactive_app=True)

        self.assertEqual([], charts)
        self.m_kustomize.assert_not_called()

    def test_inactive_app_returns_charts_when_filter_inactive_app_false(self):
        app = self._make_app(constants.APP_INACTIVE_STATE)

        charts = self.app_operator._get_list_of_charts(
            app, filter_inactive_app=False)

        self._assert_single_chart(charts)

    def test_applied_app_returns_charts_by_default(self):
        app = self._make_app(constants.APP_APPLY_SUCCESS)

        charts = self.app_operator._get_list_of_charts(app)

        self._assert_single_chart(charts)

    def test_applied_app_returns_charts_when_filter_inactive_app_false(self):
        app = self._make_app(constants.APP_APPLY_SUCCESS)

        charts = self.app_operator._get_list_of_charts(
            app, filter_inactive_app=False)

        self._assert_single_chart(charts)

    def test_deleted_app_returns_no_charts_when_filter_inactive_app_false(self):
        """An app missing from the DB still returns no charts, so the
        parallel update/delete race handling is kept.
        """
        app = self._make_app(constants.APP_INACTIVE_STATE)
        self.dbapi.kube_app_destroy(self.APP_NAME,
                                    version=self.APP_VERSION,
                                    inactive=True)

        charts = self.app_operator._get_list_of_charts(
            app, filter_inactive_app=False)

        self.assertEqual([], charts)
        self.m_kustomize.assert_not_called()

    def test_suspend_helm_releases_patches_inactive_from_app(self):
        from_app = self._make_app(constants.APP_INACTIVE_STATE)

        self.app_operator._suspend_helm_releases(from_app)

        self.m_kube.patch_custom_resource.assert_called_once_with(
            constants.FLUXCD_CRD_HELM_REL_GROUP,
            constants.FLUXCD_CRD_HELM_REL_VERSION,
            self.NAMESPACE,
            constants.FLUXCD_CRD_HELM_REL_PLURAL,
            self.METADATA_NAME,
            {'spec': {'suspend': True}})

    def test_cleanup_helm_charts_deletes_inactive_from_app_charts(self):
        from_app = self._make_app(constants.APP_INACTIVE_STATE)

        self.app_operator._cleanup_helm_charts(from_app)

        self.m_kube.delete_custom_resource.assert_called_once_with(
            constants.FLUXCD_CRD_HELM_CHART_GROUP,
            constants.FLUXCD_CRD_HELM_REPO_VERSION,
            self.NAMESPACE,
            constants.FLUXCD_CRD_HELM_CHART_PLURAL,
            '%s-%s' % (self.NAMESPACE, self.METADATA_NAME))

    def test_resume_helm_releases_patches_inactive_from_app(self):
        from_app = self._make_app(constants.APP_INACTIVE_STATE)

        self.app_operator._resume_helm_releases(from_app)

        self.m_kube.patch_custom_resource.assert_called_once_with(
            constants.FLUXCD_CRD_HELM_REL_GROUP,
            constants.FLUXCD_CRD_HELM_REL_VERSION,
            self.NAMESPACE,
            constants.FLUXCD_CRD_HELM_REL_PLURAL,
            self.METADATA_NAME,
            {'spec': {'suspend': False}})
