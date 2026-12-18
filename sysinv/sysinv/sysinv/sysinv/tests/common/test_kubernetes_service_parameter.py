#
# Copyright (c) 2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Tests for the kubernetes 'defer_to_k8s_operator' service parameter.
"""
import unittest

import wsme.exc

from sysinv.common import constants
from sysinv.common import service_parameter


def _k8s_config_schema():
    return service_parameter.SERVICE_PARAMETER_SCHEMA[
        constants.SERVICE_TYPE_KUBERNETES][
        constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG]


class TestDeferToK8sOperatorMembership(unittest.TestCase):
    def test_parameter_name(self):
        self.assertEqual(
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
            'defer_to_k8s_operator')

    def test_member_of_kubernetes_config_section(self):
        schema = _k8s_config_schema()
        self.assertIn(
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
            schema[service_parameter.SERVICE_PARAM_OPTIONAL])
        self.assertIn(
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
            schema[service_parameter.SERVICE_PARAM_VALIDATOR])
        self.assertIn(
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
            schema[service_parameter.SERVICE_PARAM_RESOURCE])

    def test_in_data_format(self):
        schema = _k8s_config_schema()
        self.assertEqual(
            service_parameter.SERVICE_PARAMETER_DATA_FORMAT_BOOLEAN,
            schema[service_parameter.SERVICE_PARAM_DATA_FORMAT][
                constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR])


class TestDeferToK8sOperatorValidation(unittest.TestCase):
    def setUp(self):
        self.validate = service_parameter.KUBERNETES_CONFIG_PARAMETER_VALIDATOR[
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR]

    def test_accepts_boolean_forms(self):
        for value in ('true', 'false', 'True', 'FALSE'):
            self.validate(
                constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
                value)

    def test_rejects_non_boolean_values(self):
        for value in ('yes', 'no', '1', '0', '', 'enabled', 'tru'):
            with self.assertRaises(wsme.exc.ClientSideError):
                self.validate(
                    constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
                    value)

    def test_error_message_names_parameter(self):
        with self.assertRaises(wsme.exc.ClientSideError) as ctx:
            self.validate(
                constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
                'maybe')
        self.assertIn(
            constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
            str(ctx.exception))
