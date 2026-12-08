#
# Copyright (c) 2021-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the generic utils.
"""

from tempfile import NamedTemporaryFile

import fcntl
import errno
import mock
import os
import subprocess
import testtools
import time

from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import utils
from sysinv.tests import base


BASE_CONF_FILE = """
# Comment 1 before first section
# Comment 2 before first section

[First section]
# Comment line
# Comment line
# key1 = example_value1
key1=value1

# Comment line
# Comment line
# Comment line
# Comment line
# key2 = example_value2

[Second section]
# Comment line
# key3 = example_value3
key3=value3
[Third section]
# Comment line
# key4 = example_value4
# key4 = example_value4.1
key4=value4
"""

UPDATED_CONF_FILE = """
# Comment 1 before first section
# Comment 2 before first section

[First section]
# Comment line
# Comment line
# key1 = example_value1
key1=correct_value1

# Comment line
# Comment line
# Comment line
# Comment line
# key2 = example_value2
key2=correct_value2

[Second section]
# Comment line
# key3 = example_value3
key3=value3
key5=correct_value5
[Third section]
# Comment line
# key4 = example_value4
# key4 = example_value4.1
key4=correct_value4
[Fourth section]
key6=correct_value6
"""

TEST_JINJA_TEMPLATES_FULL_PATH = os.path.join(os.path.dirname(__file__), 'data')
# This is not supposed to be used as an actual 'timeout' value to be passed to any method that
# accepts timeout. Rather this is supposed to be used as a special constant to compare with to
# emulate an instant timeout. For an illustration, this is used in FakePopen.wait() method.
FAKE_WAIT_FOR_TIMEOUT_PURPOSE = '9999'


class FakePopen(object):

    def __init__(self, **kwargs):
        self.fake_kill_called = False
        self.fake_wait_called = False
        self.wait_timed_out = False
        self.wait_return_code = 0
        self.stdout = ["Fake stdout line1\n", "Fake stdout line2\n"]

    def wait(self, timeout=None):
        self.fake_wait_called = True
        if timeout == FAKE_WAIT_FOR_TIMEOUT_PURPOSE:
            self.wait_timed_out = True
            raise subprocess.TimeoutExpired(cmd='fake_cmd', timeout=timeout)
        return self.wait_return_code

    def kill(self):
        self.fake_kill_called = True


class TestCommonUtils(base.TestCase):
    def setUp(self):
        super(TestCommonUtils, self).setUp()

        self.lockfd = "fd"
        self.io_excp = IOError("test io error exception")
        self.io_excp.errno = errno.EAGAIN

    def test_parse_range_set(self):
        # Empty string
        self.assertEqual(utils.parse_range_set(""), [])
        # Single item
        self.assertEqual(utils.parse_range_set("11"), [11])
        # Multi non-consecutive items
        self.assertEqual(set(utils.parse_range_set("1,3,5")), set([1, 3, 5]))
        # Multi consecutive items
        self.assertEqual(set(utils.parse_range_set("1,2,3")), set([1, 2, 3]))
        # Out of order
        self.assertEqual(set(utils.parse_range_set("1,3,2")), set([1, 2, 3]))
        # Single range
        self.assertEqual(set(utils.parse_range_set("7-10")),
                         set([7, 8, 9, 10]))
        # Mix of single items and range
        self.assertEqual(set(utils.parse_range_set("1,3-7,11,2")),
                         set([1, 2, 3, 4, 5, 6, 7, 11]))
        # Duplicates
        self.assertEqual(set(utils.parse_range_set("1,2,3,2,1")),
                         set([1, 2, 3]))
        # Single items overlapping with range
        self.assertEqual(set(utils.parse_range_set("1-3,2,1")),
                         set([1, 2, 3]))

    @mock.patch("fcntl.flock")
    def test_exclusive_lock(self, flock_mock):
        utils.acquire_exclusive_nb_flock(self.lockfd)

        flock_mock.assert_called_with(self.lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    @mock.patch("fcntl.flock")
    def test_shared_lock(self, flock_mock):
        utils.acquire_shared_nb_flock(self.lockfd)

        flock_mock.assert_called_with(self.lockfd, fcntl.LOCK_SH | fcntl.LOCK_NB)

    @mock.patch("fcntl.flock")
    def test_exclusive_lock_with_retries(self, flock_mock):
        flock_mock.side_effect = [self.io_excp, self.io_excp, self.lockfd]

        utils.acquire_exclusive_nb_flock(self.lockfd, wait_interval=1)

        self.assertEqual(flock_mock.call_count, 3)

    @mock.patch("fcntl.flock")
    def test_shared_lock_with_retries(self, flock_mock):
        flock_mock.side_effect = [self.io_excp, self.io_excp, self.io_excp, self.lockfd]

        utils.acquire_shared_nb_flock(self.lockfd, wait_interval=1)

        self.assertEqual(flock_mock.call_count, 4)

    @mock.patch("fcntl.flock")
    def test_acquire_lock_returns_max_retries(self, flock_mock):
        flock_mock.side_effect = [self.io_excp, self.io_excp, self.io_excp, self.lockfd]

        result = utils.acquire_shared_nb_flock(self.lockfd, max_retry=3, wait_interval=1)

        self.assertEqual(flock_mock.call_count, 3)
        self.assertEqual(result, 0)

    @mock.patch("fcntl.flock")
    def test_release_lock(self, flock_mock):
        utils.release_flock(self.lockfd)

        flock_mock.assert_called_with(self.lockfd, fcntl.LOCK_UN)

    @mock.patch("fcntl.flock")
    def test_raise_if_unexpected_exception(self, flock_mock):
        self.io_excp.errno = errno.EBADF
        flock_mock.side_effect = self.io_excp

        self.assertRaises(IOError, utils.acquire_shared_nb_flock, self.lockfd)

    def test_skip_udev_acquires_shared_lock(self):
        mock_decorated_func = mock.MagicMock()
        utils.acquire_shared_nb_flock = mock.MagicMock()
        utils.release_flock = mock.MagicMock()

        f = utils.skip_udev_partition_probe(mock_decorated_func)

        mock_open = mock.mock_open()
        with mock.patch('six.moves.builtins.open', mock_open):
            f(device_node=self.lockfd)

        utils.acquire_shared_nb_flock.assert_called_once()
        mock_decorated_func.assert_called_once()
        utils.release_flock.assert_called_once()

    def test_skip_udev_skip_function_if_lock_fails(self):
        mock_decorated_func = mock.MagicMock()
        utils.acquire_shared_nb_flock = mock.MagicMock(return_value=0)
        utils.release_flock = mock.MagicMock()

        f = utils.skip_udev_partition_probe(mock_decorated_func)

        mock_open = mock.mock_open()
        with mock.patch('six.moves.builtins.open', mock_open):
            f(device_node=self.lockfd)

        utils.acquire_shared_nb_flock.assert_called_once()
        self.assertEqual(mock_decorated_func.call_count, 0)
        self.assertEqual(utils.release_flock.call_count, 0)

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_none_label_enabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = None
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'enabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_none_label_disabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = None
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_none_label_empty(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = None
        mock_host_label = mock.Mock()
        mock_host_label.label_key = ''
        mock_host_label.label_value = ''
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_none_label_none(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = None
        mock_host_label = mock.Mock()
        mock_host_label.label_key = None
        mock_host_label.label_value = None
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_ovs_dpdk_label_enabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'ovs-dpdk'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'enabled'
        self.assertTrue(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_ovs_dpdk_label_disabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'ovs-dpdk'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_ovs_dpdk_label_random(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'ovs-dpdk'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = '123123'
        mock_host_label.label_value = '123123'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_random_label_enabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = '123123'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'enabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_random_label_disabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = '123123'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openvswitch'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_random_label_random(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = '123123'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = '123123'
        mock_host_label.label_value = '123123'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_downstream_label_enabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'downstream_vswitch'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'downstream_vswitch'
        mock_host_label.label_value = 'enabled'
        self.assertTrue(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_downstream_label_disabled(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'downstream_vswitch'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'downstream_vswitch'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    @mock.patch('sysinv.common.utils.get_vswitch_type')
    def test_has_vswitch_enabled_vswitch_type_downstream_label_none(self, mock_get_vswitch_type):
        mock_get_vswitch_type.return_value = 'downstream_vswitch'
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'downstream_vswitch'
        mock_host_label.label_value = None
        self.assertFalse(utils.has_vswitch_enabled([mock_host_label], mock.Mock()))
        mock_get_vswitch_type.assert_called_once()

    def test_has_openstack_compute_label_enabled(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openstack-compute-node'
        mock_host_label.label_value = 'enabled'
        self.assertTrue(utils.has_openstack_compute([mock_host_label]))

    def test_has_openstack_compute_label_disabled(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openstack-compute-node'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_openstack_compute([mock_host_label]))

    def test_has_openstack_compute_label_none(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'openstack-compute-node'
        mock_host_label.label_value = None
        self.assertFalse(utils.has_openstack_compute([mock_host_label]))

    def test_has_sriovdp_enabled_label_enabled(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'sriovdp'
        mock_host_label.label_value = 'enabled'
        self.assertTrue(utils.has_sriovdp_enabled([mock_host_label]))

    def test_has_sriovdp_enabled_label_disabled(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'sriovdp'
        mock_host_label.label_value = 'disabled'
        self.assertFalse(utils.has_sriovdp_enabled([mock_host_label]))

    def test_has_sriovdp_enabled_label_none(self):
        mock_host_label = mock.Mock()
        mock_host_label.label_key = 'sriovdp'
        mock_host_label.label_value = None
        self.assertFalse(utils.has_sriovdp_enabled([mock_host_label]))

    @mock.patch("sysinv.common.utils.subprocess")
    def test_get_ostree_commit(self, mock_subprocess):
        commit = "c1bb601e1dc78b4a1ad7b687badd16edeb5ca59e28413902d1b3"

        refs_return = subprocess.CompletedProcess(
            args="",
            returncode=0,
            stdout="starlingx",
            stderr=None,
        )

        commit_return = subprocess.CompletedProcess(
            args="",
            returncode=0,
            stdout="""
            commit c1bb601e1dc78b4a1ad7b687badd16edeb5ca59e28413902d1b3
            ContentChecksum:  4aacd1c71b056f8e28a8be27c508f21f62afba955
            Date:  2022-12-18 18:55:09 +0000

            Commit-id: starlingx-intel-x86-64-20221218185325
            """,
            stderr=None,
        )

        mock_subprocess.run.side_effect = [
            refs_return,
            commit_return,
        ]

        result = utils.get_ostree_commit("/tmp/ostree_repo")

        self.assertTrue(mock_subprocess.method_calls)

        self.assertEqual(result, commit)

    @mock.patch("sysinv.common.utils.subprocess")
    def test_get_ostree_commit_without_commit(self, mock_subprocess):
        refs_return = subprocess.CompletedProcess(
            args="",
            returncode=0,
            stdout="starlingx",
            stderr=None,
        )

        commit_return = subprocess.CompletedProcess(
            args="",
            returncode=0,
            stdout="No metadata header found",
            stderr=None,
        )

        mock_subprocess.run.side_effect = [
            refs_return,
            commit_return,
        ]

        result = utils.get_ostree_commit("/tmp/ostree_repo")

        self.assertTrue(mock_subprocess.method_calls)

        self.assertIsNone(result)

    @mock.patch("sysinv.common.utils.subprocess")
    def test_get_ostree_commit_exception(self, mock_subprocess):
        mock_subprocess.CalledProcessError = \
            subprocess.CalledProcessError

        mock_subprocess.run.side_effect = \
            subprocess.CalledProcessError(1, "Generic error")

        self.assertRaises(
            exception.SysinvException,
            utils.get_ostree_commit,
            "/tmp/ostree_repo",
        )

        self.assertTrue(mock_subprocess.method_calls)

    def test_update_conf_file(self):
        with NamedTemporaryFile(mode="w", delete=False) as temp_file:
            temp_file.write(BASE_CONF_FILE)
        values_to_update = [
            {"section": "First section", "key": "key1", "value": "correct_value1"},
            {"section": "First section", "key": "key2", "value": "correct_value2"},
            {"section": "Second section", "key": "key5", "value": "correct_value5"},
            {"section": "Third section", "key": "key4", "value": "correct_value4"},
            {"section": "Fourth section", "key": "key6", "value": "correct_value6"}
        ]
        utils.update_config_file(temp_file.name, values_to_update)
        with open(temp_file.name, "r") as updated_file:
            updated_lines = updated_file.read()
        self.assertEqual(updated_lines, UPDATED_CONF_FILE)

    def test_pmon_restart_service_success(self):
        """Test successful pmon-restart service
        """
        fake_service_name = "fake_service"
        cmd = [constants.PMON_RESTART_FULL_PATH, fake_service_name]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start()
        self.addCleanup(p.stop)

        utils.pmon_restart_service(fake_service_name)
        mock_utils_execute.assert_called_once_with(*cmd, check_exit_code=0)

    def test_pmon_restart_service_failure(self):
        """Test pmon-restart service failure
        """
        fake_service_name = "fake_service"
        cmd = [constants.PMON_RESTART_FULL_PATH, fake_service_name]

        mock_utils_execute = mock.MagicMock()
        p = mock.patch('sysinv.common.utils.execute', mock_utils_execute)
        p.start().side_effect = exception.SysinvException("Fake error")
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          utils.pmon_restart_service,
                          fake_service_name)

        mock_utils_execute.assert_called_once_with(*cmd, check_exit_code=0)

    def test_render_jinja_template_from_file_success_without_values(self):
        """Test successful rendering of a simple Jinja template: without values and filters
        """
        template_path = TEST_JINJA_TEMPLATES_FULL_PATH
        template_file_name = "simple_jinja_template.yaml.j2"
        custom_filters = None
        values = None
        expected_rendered_string = '---\nfake_field: "fake_value"'

        actual_rendered_string = utils.render_jinja_template_from_file(template_path,
                                                                       template_file_name,
                                                                       custom_filters,
                                                                       values)

        self.assertEqual(actual_rendered_string, expected_rendered_string)

    def test_render_jinja_template_from_file_success_with_values(self):
        """Test successful rendering of a Jinja template with values
        """
        template_path = TEST_JINJA_TEMPLATES_FULL_PATH
        template_file_name = "jinja_template_with_values.yaml.j2"
        custom_filters = None
        values = {"value": "fake_value"}
        expected_rendered_string = '---\nfake_field: "fake_value"'

        actual_rendered_string = utils.render_jinja_template_from_file(template_path,
                                                                       template_file_name,
                                                                       custom_filters,
                                                                       values)

        self.assertEqual(actual_rendered_string, expected_rendered_string)

    def test_render_jinja_template_from_file_success_with_filters(self):
        """Test successful rendering of a Jinja template with values and filters
        """
        template_path = TEST_JINJA_TEMPLATES_FULL_PATH
        template_file_name = "jinja_template_with_custom_filters.yaml.j2"

        def fake_custom_filter_handler(value):
            return "fake_custom_filtered_" + value

        custom_filters = {"fake_filter": fake_custom_filter_handler}
        values = {"value": "fake_value"}
        expected_rendered_string = '---\nfake_field: "fake_custom_filtered_fake_value"'

        actual_rendered_string = utils.render_jinja_template_from_file(template_path,
                                                                       template_file_name,
                                                                       custom_filters,
                                                                       values)

        self.assertEqual(actual_rendered_string, expected_rendered_string)

    def test_render_jinja_template_from_file_failure_template_not_found(self):
        """Test failure: template not found
        """
        template_path = TEST_JINJA_TEMPLATES_FULL_PATH
        template_file_name = "unexisting_template.yaml.j2"
        custom_filters = None
        values = None

        self.assertRaises(exception.SysinvException,
                          utils.render_jinja_template_from_file,
                          template_path, template_file_name, custom_filters, values)

    def test_execute_and_watch_success(self):
        """Test successful execution of execute_and_watch
        """
        fake_cmd = ['fake', 'command']
        timeout = 1
        log_prefix = "fake_prefix"

        mock_popen = mock.MagicMock()
        p = mock.patch('eventlet.green.subprocess.Popen', mock_popen)
        p.start().return_value = FakePopen()
        self.addCleanup(p.stop)

        mock_sys_stdout_flush = mock.MagicMock()
        p = mock.patch('sys.stdout.flush', mock_sys_stdout_flush)
        p.start()
        self.addCleanup(p.stop)

        utils.execute_and_watch(fake_cmd, timeout, log_prefix)

        self.assertTrue(mock_popen.fake_wait_called)
        mock_sys_stdout_flush.assert_called()

    def test_execute_and_watch_failure(self):
        """Test failed execution of execute_and_watch
        """
        fake_cmd = ['fake', 'command']
        timeout = '1'
        log_prefix = "fake_prefix"

        fake_popen = FakePopen()
        fake_popen.wait_return_code = 1

        mock_popen = mock.MagicMock()
        p = mock.patch('eventlet.green.subprocess.Popen', mock_popen)
        p.start().return_value = fake_popen
        self.addCleanup(p.stop)

        mock_sys_stdout_flush = mock.MagicMock()
        p = mock.patch('sys.stdout.flush', mock_sys_stdout_flush)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          utils.execute_and_watch,
                          fake_cmd,
                          timeout,
                          log_prefix)

        self.assertTrue(mock_popen.fake_wait_called)
        self.assertTrue(mock_popen.fake_kill_called)

    def test_execute_and_watch_timeout(self):
        """Test failed execution of execute_and_watch: Timeout
        """
        fake_cmd = ['fake', 'command']
        log_prefix = "fake_prefix"

        # To emulate a timeout, a special constant: 'FAKE_WAIT_FOR_TIMEOUT_PURPOSE' is used which is
        # used to instantly throw a TimedoutException. To emulate command execution, sleep is added
        # inside mocked sys.stdout.flush method. Although sleep is 10 seconds, it does not take that
        # much seconds to execute this test, as using the special constant, FakePopen.wait()
        # emulates the timeout instantly and this particular test finishes about in a second
        # (or less than that).
        FAKE_FLUSH_SLEEP_SECONDS = 10
        timeout = FAKE_WAIT_FOR_TIMEOUT_PURPOSE

        mock_popen = mock.MagicMock()
        p = mock.patch('eventlet.green.subprocess.Popen', mock_popen)
        p.start().return_value = FakePopen()
        self.addCleanup(p.stop)

        def fake_sys_stdout_flush():
            time.sleep(FAKE_FLUSH_SLEEP_SECONDS)

        mock_sys_stdout_flush = fake_sys_stdout_flush
        p = mock.patch('sys.stdout.flush', mock_sys_stdout_flush)
        p.start()
        self.addCleanup(p.stop)

        self.assertRaises(exception.SysinvException,
                          utils.execute_and_watch,
                          fake_cmd,
                          timeout,
                          log_prefix)

        self.assertTrue(mock_popen.fake_wait_called)
        self.assertTrue(mock_popen.wait_timed_out)
        self.assertTrue(mock_popen.fake_kill_called)

    def test_execute_and_watch_invalid_timeout_value(self):
        """Test successful execution of execute_and_watch: invalid timeout value
        """
        fake_cmd = ['fake', 'command']
        log_prefix = "fake_prefix"
        invalid_timeouts = [64.53, True, 'invalid_value']

        for timeout in invalid_timeouts:
            mock_popen = mock.MagicMock()
            p = mock.patch('eventlet.green.subprocess.Popen', mock_popen)
            p.start().return_value = FakePopen()
            self.addCleanup(p.stop)

            mock_sys_stdout_flush = mock.MagicMock()
            p = mock.patch('sys.stdout.flush', mock_sys_stdout_flush)
            p.start()
            self.addCleanup(p.stop)

            self.assertRaises(exception.SysinvException,
                            utils.execute_and_watch,
                            fake_cmd,
                            timeout,
                            log_prefix)

            mock_popen.assert_not_called()
            mock_sys_stdout_flush.assert_not_called()


class TestParseAlarmIgnoreList(testtools.TestCase):
    """Unit tests for sysinv.common.utils.parse_alarm_ignore_list.

    The helper accepts the alarm_ignore_list value coming from a request,
    which may be: None, an already-parsed list (kube-upgrade-start
    request body), a string-serialized Python literal (older clients and
    the USM deploy precheck), a comma-separated list of alarm ids (query
    string), or unexpected types. All cases must be normalized to a list
    of alarm-id strings.

    The three accepted forms are held to one contract: every entry must
    look like an alarm id, otherwise the whole value is rejected. The
    form the value arrived in must not change how strictly it is
    validated.
    """

    def test_none_returns_empty_list(self):
        result = utils.parse_alarm_ignore_list(None)
        self.assertEqual(result, [])

    def test_empty_string_returns_empty_list(self):
        result = utils.parse_alarm_ignore_list('')
        self.assertEqual(result, [])

    def test_whitespace_string_returns_empty_list(self):
        result = utils.parse_alarm_ignore_list('   ')
        self.assertEqual(result, [])

    def test_python_list_passes_through(self):
        result = utils.parse_alarm_ignore_list(
            ['900.023', '900.401'])
        self.assertEqual(result, ['900.023', '900.401'])

    def test_legacy_string_serialized_list_is_parsed(self):
        # cgts-client used to send the list as repr of a Python list
        result = utils.parse_alarm_ignore_list(
            "['900.023', '900.401']")
        self.assertEqual(result, ['900.023', '900.401'])

    def test_legacy_string_with_trailing_comma_is_parsed(self):
        # cgts-client formatted the list with a trailing comma
        result = utils.parse_alarm_ignore_list(
            "['900.401',]")
        self.assertEqual(result, ['900.401'])

    def test_comma_separated_string_is_parsed(self):
        # Format used on the health check query string
        result = utils.parse_alarm_ignore_list(
            '900.023,900.401')
        self.assertEqual(result, ['900.023', '900.401'])

    def test_comma_separated_string_with_spaces_is_parsed(self):
        result = utils.parse_alarm_ignore_list(
            '  900.023 , 900.401  ')
        self.assertEqual(result, ['900.023', '900.401'])

    def test_single_alarm_id_is_a_list_of_one(self):
        # A single alarm id has no comma, but is still a valid list
        result = utils.parse_alarm_ignore_list(
            '900.007')
        self.assertEqual(result, ['900.007'])

    def test_comma_separated_string_with_empty_tokens_is_parsed(self):
        result = utils.parse_alarm_ignore_list(
            '900.023,,900.401,')
        self.assertEqual(result, ['900.023', '900.401'])

    def test_comma_separated_string_with_invalid_token_is_rejected(self):
        # All-or-nothing: rejecting the whole value fails closed, i.e. no
        # alarm is ignored, instead of silently dropping the bad token
        result = utils.parse_alarm_ignore_list(
            '900.023,not-an-alarm-id')
        self.assertEqual(result, [])

    def test_alarm_id_embedded_in_another_string_is_rejected(self):
        # Guards against the previous substring matching behaviour
        result = utils.parse_alarm_ignore_list(
            'XX900.023XX')
        self.assertEqual(result, [])

    def test_only_commas_returns_empty_list(self):
        result = utils.parse_alarm_ignore_list(',,')
        self.assertEqual(result, [])

    def test_tuple_is_normalized_to_list(self):
        result = utils.parse_alarm_ignore_list(
            ('900.023', '900.401'))
        self.assertEqual(sorted(result), ['900.023', '900.401'])

    def test_set_is_normalized_to_list(self):
        result = utils.parse_alarm_ignore_list(
            {'900.023', '900.401'})
        self.assertEqual(sorted(result), ['900.023', '900.401'])

    def test_invalid_string_returns_empty_list(self):
        # Unparseable garbage must not raise; just log and ignore
        result = utils.parse_alarm_ignore_list(
            'not-a-list')
        self.assertEqual(result, [])

    def test_string_parsing_to_non_list_returns_empty_list(self):
        # The string parses to a dict, which is not list-like
        result = utils.parse_alarm_ignore_list(
            "{'foo': 'bar'}")
        self.assertEqual(result, [])

    def test_unexpected_type_returns_empty_list(self):
        # Any non-string/non-iterable type is rejected gracefully
        result = utils.parse_alarm_ignore_list(42)
        self.assertEqual(result, [])

    def test_non_string_entries_are_stringified(self):
        # A caller may pass entries that are not strings; they are
        # converted before being matched against the pattern
        result = utils.parse_alarm_ignore_list([900.007])
        self.assertEqual(result, ['900.007'])

    def test_dotless_entry_is_rejected(self):
        # No alarm id has a single component. Accepting one would make
        # the '900,007' typo below look like a valid list of two ids
        result = utils.parse_alarm_ignore_list([900, 901])
        self.assertEqual(result, [])

    def test_comma_typed_instead_of_dot_is_rejected(self):
        # '900,007' is '900.007' with the dot mistyped. Both tokens are
        # numeric, so only the missing dot tells them apart from real
        # alarm ids. Rejecting the value is what lets the API boundary
        # report the mistake instead of returning a clean [Fail] that
        # ignored nothing.
        result = utils.parse_alarm_ignore_list('900,007')
        self.assertEqual(result, [])

    def test_list_with_invalid_entry_is_rejected(self):
        # The kube-upgrade-start request body reaches the helper as a
        # real list. It gets the same treatment as the query string form:
        # one bad entry rejects the value, and 900.023 is not ignored
        # just because it shared a list with a valid-looking id
        result = utils.parse_alarm_ignore_list(
            ['900.023', 'not-an-alarm-id'])
        self.assertEqual(result, [])

    def test_legacy_literal_with_invalid_entry_is_rejected(self):
        # Same for the serialized literal form
        result = utils.parse_alarm_ignore_list(
            "['900.023', 'not-an-alarm-id']")
        self.assertEqual(result, [])

    def test_tuple_with_invalid_entry_is_rejected(self):
        result = utils.parse_alarm_ignore_list(
            ('not-an-alarm-id',))
        self.assertEqual(result, [])

    def test_the_three_input_forms_agree(self):
        # One contract, three forms: the same content must give the same
        # answer whichever way it arrives, both when valid and when not
        valid = ['900.023', '900.401']
        self.assertEqual(utils.parse_alarm_ignore_list(valid), valid)
        self.assertEqual(
            utils.parse_alarm_ignore_list(str(valid)), valid)
        self.assertEqual(
            utils.parse_alarm_ignore_list(','.join(valid)), valid)

        invalid = ['900.023', 'bogus']
        self.assertEqual(utils.parse_alarm_ignore_list(invalid), [])
        self.assertEqual(utils.parse_alarm_ignore_list(str(invalid)), [])
        self.assertEqual(
            utils.parse_alarm_ignore_list(','.join(invalid)), [])

    def test_loose_alarm_id_shapes_are_accepted(self):
        # ALARM_ID_PATTERN constrains the shape, not the format: any
        # number of components beyond the first and any number of digits
        # are accepted, so a future id format does not break here
        result = utils.parse_alarm_ignore_list('1.2,1.2.3.4.5')
        self.assertEqual(result, ['1.2', '1.2.3.4.5'])


class TestReadKeyValueConfig(base.TestCase):
    """Tests for utils.read_key_value_config"""

    def test_read_key_value_config(self):
        content = ('# a comment\n'
                   '\n'
                   'ETCD_NAME=fixed-0\n'
                   'ETCD_DATA_DIR="/opt/etcd-fixed/db/fixed-0.etcd"\n'
                   "ETCD_PEER='https://[fd01::1]:2380'\n"
                   'not a setting\n')
        with mock.patch('builtins.open', mock.mock_open(read_data=content)):
            result = utils.read_key_value_config('/fake/config')
        self.assertEqual(
            {'ETCD_NAME': 'fixed-0',
             'ETCD_DATA_DIR': '/opt/etcd-fixed/db/fixed-0.etcd',
             'ETCD_PEER': 'https://[fd01::1]:2380'}, result)

    def test_read_key_value_config_strips_one_matching_pair(self):
        content = ('A="x"\n'
                   "B='x'\n"
                   'C=""x""\n'
                   'D="a\'\n'
                   'E="\n'
                   'F=""\n')
        with mock.patch('builtins.open', mock.mock_open(read_data=content)):
            result = utils.read_key_value_config('/fake/config')
        self.assertEqual(
            {'A': 'x', 'B': 'x', 'C': '"x"', 'D': '"a\'', 'E': '"', 'F': ''},
            result)


class _FakeHost(object):
    """Minimal host stub for unit-number helpers (attribute access)."""
    def __init__(self, hostname=None, personality=None, unit_number=None):
        self.hostname = hostname
        self.personality = personality
        if unit_number is not None:
            self.unit_number = unit_number


class TestControllerUnitNumber(base.TestCase):
    """get_controller_unit_number / is_sm_managed_controller."""

    def test_unit_number_column_is_authoritative(self):
        # The inventory column wins even when the hostname suffix differs.
        host = _FakeHost(hostname='controller-9', unit_number=2)
        self.assertEqual(2, utils.get_controller_unit_number(host))

    def test_falls_back_to_hostname_when_column_absent(self):
        # No unit_number attribute: derive from the controller-N hostname.
        host = _FakeHost(hostname='controller-3')
        self.assertEqual(3, utils.get_controller_unit_number(host))

    def test_zero_unit_number_from_column(self):
        host = _FakeHost(hostname='controller-5', unit_number=0)
        self.assertEqual(0, utils.get_controller_unit_number(host))

    def test_non_controller_hostname_returns_none(self):
        host = _FakeHost(hostname='worker-0')
        self.assertIsNone(utils.get_controller_unit_number(host))

    def test_sm_managed_true_for_pair(self):
        for unit in (0, 1):
            host = _FakeHost(hostname='controller-%d' % unit,
                             personality=constants.CONTROLLER,
                             unit_number=unit)
            self.assertTrue(utils.is_sm_managed_controller(host))

    def test_sm_managed_false_for_extended_controller(self):
        host = _FakeHost(hostname='controller-2',
                         personality=constants.CONTROLLER,
                         unit_number=2)
        self.assertFalse(utils.is_sm_managed_controller(host))

    def test_sm_managed_false_for_non_controller(self):
        host = _FakeHost(hostname='worker-0',
                         personality=constants.WORKER)
        self.assertFalse(utils.is_sm_managed_controller(host))


class ControllerHostnameTestCase(base.TestCase):
    """controller-<number> naming: no list and no upper bound."""

    def test_unit_from_hostname(self):
        self.assertEqual(0, utils.get_controller_unit_from_hostname(
            'controller-0'))
        self.assertEqual(12, utils.get_controller_unit_from_hostname(
            'controller-12'))
        for name in ('controller', 'controller-', 'controller-x',
                     'compute-0', 'controller-1a', '', None):
            self.assertIsNone(utils.get_controller_unit_from_hostname(name))

    def test_unit_from_hostname_only_accepts_the_canonical_spelling(self):
        # controller-02 must not alias controller-2, and non-ASCII digits
        # are not numbers.
        for name in ('controller-02', 'controller-007', 'controller-00',
                     'controller-\u0662', 'controller-\u00b2',
                     'controller--1', 'controller- 2'):
            self.assertIsNone(utils.get_controller_unit_from_hostname(name),
                              name)
        self.assertEqual(10, utils.get_controller_unit_from_hostname(
            'controller-10'))

    def test_valid_hostname_on_multiplex_has_no_upper_bound(self):
        dbapi = mock.Mock()
        with mock.patch.object(utils, 'is_multiplex_system',
                               return_value=True):
            self.assertTrue(utils.is_valid_controller_hostname(
                dbapi, 'controller-9'))
            self.assertTrue(utils.is_valid_controller_hostname(
                dbapi, 'controller-40'))
            self.assertFalse(utils.is_valid_controller_hostname(
                dbapi, 'controllerX'))

    def test_valid_hostname_off_multiplex_is_the_sm_pair(self):
        dbapi = mock.Mock()
        with mock.patch.object(utils, 'is_multiplex_system',
                               return_value=False):
            self.assertTrue(utils.is_valid_controller_hostname(
                dbapi, 'controller-1'))
            self.assertFalse(utils.is_valid_controller_hostname(
                dbapi, 'controller-2'))
