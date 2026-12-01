# Copyright (c) 2017-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

# vim: tabstop=4 shiftwidth=4 softtabstop=4
# coding=utf-8
#

import difflib
import json
import netaddr
import os
import pecan
import re
import stat
import wsme

from oslo_config import cfg
from oslo_log import log
from oslo_utils import uuidutils
from pathlib import Path
from urllib.parse import urlparse
from sysinv._i18n import _
from sysinv.common import constants
from sysinv.common import exception
from sysinv.common import utils as cutils
from sysinv.common.storage_backend_conf import StorageBackendConfig

LOG = log.getLogger(__name__)

SERVICE_PARAMETER_DATA_FORMAT_ARRAY = 'array'
SERVICE_PARAMETER_DATA_FORMAT_BOOLEAN = 'boolean'
SERVICE_PARAMETER_DATA_FORMAT_DICT = 'dict'
SERVICE_PARAMETER_DATA_FORMAT_SKIP = 'skip'

IDENTITY_CONFIG_TOKEN_EXPIRATION_MIN = 3600
IDENTITY_CONFIG_TOKEN_EXPIRATION_MAX = 14400

protected_kernel_parameters_opts = [
    cfg.ListOpt('protected_kernel_parameters',
                default=[
                    # These are overridden by Kubelet
                    'vm.panic_on_oom',
                    'vm.overcommit_memory',
                    'kernel.panic',
                    'kernel.panic_on_oops',
                    'kernel.keys.root_maxkeys',
                    'kernel.keys.root_maxbytes',

                    # Considered unsafe to modify via service-parameters
                    'kernel.sysrq',
                    'kernel.modules_disabled',
                    'kernel.hostname',
                    'kernel.ctrl-alt-del',
                ],
                help='List of kernel parameters that cannot be modified by '
                     'the system configuration service. They are either unsafe'
                     ' or will get overriden by another app like Kubelet.'
                )
]

CONF = cfg.CONF
CONF.register_opts(protected_kernel_parameters_opts)


def _validate_sysctl_kernel_parameter(name, value):
    file_name = f'/proc/sys/{name}'.replace('.', '/')
    file_path = Path(file_name)

    protected_kernel_parameters = CONF.protected_kernel_parameters
    if name in protected_kernel_parameters:
        msg = f"Parameter '{name}={value}' cannot be modified."
        msg += " It may not persist or is unsafe to modify."
        LOG.error(_(msg))
        raise wsme.exc.ClientSideError(_(msg))

    if not file_path.is_file():
        # File not found, suggest similar parameters ( if any exist )
        msg = f"Parameter '{name}={value}' is not supported. "
        dir_path = file_path.parent
        if dir_path.is_dir():
            similar_list = [str(f) for f in dir_path.iterdir() if f.is_file()]
            matches = difflib.get_close_matches(name,
                                                similar_list,
                                                cutoff=0.2)
            if matches:
                match_str = matches[0]
                relative_path = \
                    dir_path.joinpath(match_str).relative_to('/proc/sys')
                close_match = str(relative_path).replace('/', '.')
                msg += f"Did you mean '{close_match}'?"
        LOG.error(_(msg))
        raise wsme.exc.ClientSideError(_(msg))
    else:
        # Check file permissions
        file_stats = os.stat(file_path)
        mode = file_stats.st_mode
        have_read_permissions = bool(mode & stat.S_IRUSR)
        have_write_permissions = bool(mode & stat.S_IWUSR)

        if not have_read_permissions:
            msg = f"Parameter '{name}={value}' cannot be read."
            msg += " It is write-only."
            LOG.error(_(msg))
            raise wsme.exc.ClientSideError(_(msg))

        if not have_write_permissions:
            msg = f"Parameter '{name}={value}' cannot be modified."
            msg += " It is read-only."
            LOG.error(_(msg))
            raise wsme.exc.ClientSideError(_(msg))


def _validate_boolean(name, value):
    if value.lower() not in ['true', 'false']:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a boolean value." % name))


def _validate_no_update(name, value):
    msg = _(
        "Unable to configure service parameter,"
        " %s is disabled." % name)
    raise wsme.exc.ClientSideError(msg)


def _validate_yes_no(name, value):
    if value.lower() not in ['y', 'n']:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a yes/no value." % name))


def _validate_enabled_disabled(name, value):
    if value.lower() not in ['enabled', 'disabled']:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be of either enabled or disabled value."
            % name))


def _validate_tls_min_version(name, value):
    """Validate TLS minimum version parameter."""
    if value not in constants.SERVICE_PARAM_PLATFORM_TLS_VERSIONS:
        raise wsme.exc.ClientSideError(_(
            "Invalid TLS version '%s'. Valid values are: %s" %
            (value, ', '.join(constants.SERVICE_PARAM_PLATFORM_TLS_VERSIONS))))


def _validate_tls_cipher_suite(name, value):
    """Validate TLS cipher suite parameter."""
    ciphers = [c.strip() for c in value.split(',')]
    invalid_ciphers = [
        c for c in ciphers
        if c not in constants.SERVICE_PARAM_PLATFORM_TLS_CIPHERS_VALID]

    if invalid_ciphers:
        raise wsme.exc.ClientSideError(_(
            "Invalid cipher suite(s): %s. Valid ciphers are: %s" %
            (', '.join(invalid_ciphers),
             ', '.join(constants.SERVICE_PARAM_PLATFORM_TLS_CIPHERS_VALID))))


def _validate_integer(name, value):
    try:
        int(value)
    except ValueError:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be an integer value." % name))


def _validate_positive_integer(name, value):
    _validate_integer(name, value)

    if int(value) <= 0:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be positive integer.") % name)


def _validate_zero_or_positive_integer(name, value):
    _validate_integer(name, value)

    if int(value) < 0:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be positive integer or zero.") % name)


def _validate_float(name, value):
    try:
        float(value)
    except ValueError:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a float value." % name))


def _validate_not_empty(name, value):
    if not value or value == '':
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must not be an empty value." % name))


def _validate_range(name, value, min, max):
    try:
        if int(value) < min or int(value) > max:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' must be between %d and %d.")
                % (name, min, max))
    except ValueError:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be an integer value." % name))


def _validate_zero_or_range(name, value, min, max):
    try:
        if int(value) != 0:
            if int(value) < min or int(value) > max:
                raise wsme.exc.ClientSideError(_(
                    "Parameter '%s' must be zero or between %d and %d.")
                    % (name, min, max))
    except ValueError:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be an integer value." % name))


def _validate_value_in_set(name, value, _set):
    if value not in _set:
        raise wsme.exc.ClientSideError(_(
            "Parameter '{}' must be{}: {}".format(
                name,
                " one of" if (len(_set) > 1) else "",
                ", ".join(_set))))


def _validate_token_expiry_time(name, value):
    """Check if timeout value is valid"""
    try:
        if int(value) < IDENTITY_CONFIG_TOKEN_EXPIRATION_MIN \
                or int(value) > IDENTITY_CONFIG_TOKEN_EXPIRATION_MAX:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' must be between %d and %d seconds.")
                % (name, IDENTITY_CONFIG_TOKEN_EXPIRATION_MIN,
                   IDENTITY_CONFIG_TOKEN_EXPIRATION_MAX))
    except ValueError:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be an integer value." % name))


def _validate_identity_role_bindings(name, value):
    """Check role bindings syntax"""
    valid_domains = ["Default"]
    valid_projects = ["admin"]
    lines = value.split(";")
    for line in lines:
        split_line = line.split(":")
        if len(split_line) != 2:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' misconfigured: %s"
                % (name, line)))
        if "" in split_line:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' misconfigured with empty string: %s"
                % (name, line)))
        rhs = split_line[1].split(",")
        if len(rhs) > 3 or len(rhs) < 1:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' misconfigured: %s must contain 1-3 terms"
                % (name, split_line[1])))
        if "" in rhs:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' misconfigured: %s has an empty term"
                % (name, rhs)))
        if len(rhs) > 1 and rhs[-2] not in valid_projects:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' invalid project %s: valid projects: %s"
                % (name, rhs[-2], valid_projects)))
        if len(rhs) > 2 and rhs[-3] not in valid_domains:
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' invalid domain %s: valid domains: %s"
                % (name, rhs[-3], valid_domains)))

    # Check for group name substring collisions
    group_names = []
    for line in lines:
        subject = line.split(":")[0]
        if subject.startswith('%'):
            group_names.append(subject[1:])

    # Deduplicate (same group with multiple roles is valid)
    unique_groups = list(set(group_names))
    for i, g1 in enumerate(unique_groups):
        for g2 in unique_groups[i + 1:]:
            if g1 in g2 or g2 in g1:
                shorter = g1 if len(g1) <= len(g2) else g2
                longer = g2 if len(g1) <= len(g2) else g1
                raise wsme.exc.ClientSideError(_(
                    "Parameter '%s': group name '%s' is a substring of '%s'. "
                    "Use distinct group names to avoid ambiguous matching."
                    % (name, shorter, longer)))


def _validate_ip_address(name, value):
    """Check if ip value is valid"""
    if not cutils.is_valid_ip(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be an IP address." % name))


def _validate_read_only(name, value):
    raise wsme.exc.ClientSideError(_(
        "Parameter '%s' is readonly" % name))


def _validate_SAN_list(name, value):
    """
    Validate list of Subject Alternative Name for x509 certificates. Each entry
    must be an IP address or domain name
    For example:
      "localhost.localdomain,192.168.204.2,controller"
    """
    san_entries = value.split(',')
    if len(san_entries) == 0:
        raise wsme.exc.ClientSideError(_(
            "No values provided for '%s'" % name))

    for entry in san_entries:
        if not cutils.is_valid_domain_or_ip(entry):
            raise wsme.exc.ClientSideError(_(
                "The value provided is not a domain name or IP address. (%s)"
                % entry))


def _validate_uri(name, parsed_value):
    """Check if the uri is valid"""

    if not parsed_value.netloc or not parsed_value.scheme:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid uri." % name))

    if parsed_value.netloc and parsed_value.netloc != parsed_value.hostname:
        try:
            parsed_value.port
        except ValueError as e:
            raise wsme.exc.ClientSideError(_(
                "Invalid port in uri: %s" % str(e)))
        if parsed_value.netloc[-1] == ":" and parsed_value.port is None:
            raise wsme.exc.ClientSideError(_(
                "Port number is missing in uri"))

    if parsed_value.hostname is None or not cutils.is_valid_domain_or_ip(parsed_value.netloc):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' has invalid domain name or IP address." % name))

    if parsed_value.path == "/":
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' has an empty path" % name))


def _validate_oidc_issuer_url(name, value):
    """Check if oidc issuer address is valid"""

    _validate_not_empty(name, value)
    parsed_value = urlparse(value)
    _validate_uri(name, parsed_value)


def _deprecated_oidc_params(name, value):
    """Check oidc deprecated parameters"""
    msg = "This parameter '{}' is deprecated you must use a valid parameter like " \
          "(oidc-issuer-url, oidc-client-id, oidc-username-claim, oidc-groups-claim).".format(name)
    LOG.warning(msg)


def _validate_cri_class_format(name, value):
    """
    Validate string into cri runtimeClassName:runtimeBinary format,
    criHandler format: Alphanumeric plus underscore,
    criBinary format: Portable filename plus '/'.
    For example:
      "my_runtimeClassName:/usr/bin/my-runtimeBinary"
    """

    msg_example = "Example: my_runtimeClassName:/usr/bin/my-runtimeBinary\n"
    msg_format = " format: runtimeClassName:runtimeBinaryName\n"
    msg_runtimeBinaryName = "runtimeBinary: Portable filename plus \'/\'\n"
    msg_runtimeClassName = "runtimeClassName: Alphanumeric and underscore\n"

    if len(value) == 0:
        raise wsme.exc.ClientSideError(_(
            "syntax: custom_container_runtime=runtimeClassName:runtimeBinary"))
    for cri in value.split(','):
        try:
            criHandler, criBinary = cri.split(':')
        except ValueError:
            raise wsme.exc.ClientSideError(_(
                 "Parameter ValueError in %s"
                 % (name + msg_format + msg_runtimeClassName +
                     msg_runtimeBinaryName + msg_example)))

        if (len(criHandler) == 0 or
               (len(criBinary) == 0 or len(criBinary) > 4095)):
                    raise wsme.exc.ClientSideError(_(
                        "Parameter %s"
                        % (name + msg_format + msg_runtimeClassName +
                           msg_runtimeBinaryName + msg_example)))

        # criHandler format: Alphanumeric and underscore
        if len(re.findall(r"[^\w+]", criHandler)):
            raise wsme.exc.ClientSideError(_(
                "Parameter %s "
                % (name + msg_format + msg_runtimeClassName +
                   "Invalid Characters in runtimeClassName: " + criHandler +
                   "\n" + msg_example)))

        # criBinary format: Absolute path, portable filename
        if len(re.findall(r"^[^/]|[^a-zA-Z0-9-_./]|\/\.|\/$", criBinary)):
            raise wsme.exc.ClientSideError(_(
                "Parameter %s "
                % (name + msg_format + msg_runtimeBinaryName +
                   "Invalid Characters in runtimeBinaryName: " + criBinary +
                   "\n" + msg_example)))


def _validate_ldap_uri(name, value):
    """Check if the ldap domain uri is valid"""

    _validate_not_empty(name, value)
    parsed_value = urlparse(value)

    if parsed_value.scheme and parsed_value.scheme != "ldaps":
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid ldap uri using ldaps protocol." % name))

    _validate_uri(name, parsed_value)


def _validate_ldap_dn(name, value):
    """Check if ldap dn is valid"""

    match = re.fullmatch(
            r"((CN=([^,]*)),)?((((?:CN|OU)=[^,]+,?)+),)?((DC=[^,]+,?)+)$",
            value, re.IGNORECASE)
    if match is None:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid dn." % name))


def _validate_ldap_access_filter(name, value):
    """Check if ldap_access_filter is empty"""

    _validate_not_empty(name, value)


def _validate_intel_pstate(name, value):
    """Check if intel_pstate value is valid"""

    if value not in constants.SERVICE_PARAM_PLAT_CONFIG_INTEL_PSTATE_VALUES:
        raise wsme.exc.ClientSideError(_(
            "Parameter '{}' value must be one of {}".format(
                name, constants.SERVICE_PARAM_PLAT_CONFIG_INTEL_PSTATE_VALUES)))


def _validate_amd_pstate(name, value):
    """Check if amd_pstate value is valid"""

    if value not in constants.SERVICE_PARAM_PLAT_CONFIG_AMD_PSTATE_VALUES:
        raise wsme.exc.ClientSideError(_(
            "Parameter '{}' value must be one of {}".format(
                name, constants.SERVICE_PARAM_PLAT_CONFIG_AMD_PSTATE_VALUES)))


def _get_network_pool_from_ip_address(ip, networks):
    for name in networks:
        try:
            network = pecan.request.dbapi.network_get_by_type(name)
        except exception.NetworkTypeNotFound:
            continue
        pool = pecan.request.dbapi.address_pool_get(network.pool_uuid)
        #
        # IP address in the pool's network?  If so, return the pool.
        #
        ipnet = netaddr.IPNetwork("%s/%u" % (pool["network"], pool["prefix"]))
        if ip in ipnet:
            return pool
    #
    # Pool not found.
    #
    return None


def _validate_worker_boot_timeout(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT_MIN,
                    SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT_MAX)


def _validate_controller_boot_timeout(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT_MIN,
                    SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT_MAX)


def _validate_hbs_period(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD_MIN,
                    SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD_MAX)


def _validate_sched_rt_prio(name, value):
    _validate_range(name, value,
                    constants.SERVICE_PARAM_PLATFORM_SCHED_RT_MIN_PRIO,
                    constants.SERVICE_PARAM_PLATFORM_SCHED_RT_MAX_PRIO)


def _validate_hbs_failure_action(name, value):
    error = False
    try:
        if str(value) != SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_FAIL and \
                str(value) != SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_DEGRADE and \
                str(value) != SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_ALARM and \
                str(value) != SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_NONE:
            error = True

    except ValueError:
        error = True

    if error is True:
        raise wsme.exc.ClientSideError(_(
            "Action must be one of '%s', '%s', '%s' or '%s'" %
            (SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_FAIL,
             SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_DEGRADE,
             SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_ALARM,
             SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_NONE)))


def _validate_hbs_failure_threshold(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD_MIN,
                    SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD_MAX)


def _validate_hbs_degrade_threshold(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD_MIN,
                    SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD_MAX)


def _validate_mnfa_threshold(name, value):
    _validate_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD_MIN,
                    SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD_MAX)


def _validate_mnfa_timeout(name, value):
    # accept zero (no timeout) or a reasonable/tested specific range
    _validate_zero_or_range(name, value,
                    SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT_MIN,
                    SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT_MAX)


def _validate_ipv4(name, value):
    """Check if router_id value is valid"""
    if not netaddr.valid_ipv4(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid router_id." % name))


def _validate_mac_address(name, value):
    """Check if a given value is a valid MAC address."""
    try:
        if not netaddr.valid_mac(value):
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' must be a valid MAC address" % name))
        if not int(netaddr.EUI(value).oui):
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' must be a MAC address with a non-zero OUI" %
                name))
    except netaddr.core.NotRegisteredError:
        pass  # allow any OUI value regardless of registration


def _validate_radosgw_enabled(name, value):
    if not cutils.is_valid_boolstr(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid bool string." % name))


def _validate_docker_proxy_address(name, value):
    """Check if proxy value is valid"""
    if not cutils.is_url(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid address." % name))


def _validate_docker_no_proxy_address(name, value):
    """Check if no proxy value is valid"""
    values = value.split(',')
    for item in values:
        # will extend to more cases if CIDR notation is supported
        if not cutils.is_valid_domain_or_ip(item):
            raise wsme.exc.ClientSideError(_(
                "Parameter '%s' includes an invalid address '%s'." %
                (name, item)))


def _validate_docker_registry_address(name, value):
    """Check if registry address is valid"""
    if not cutils.is_valid_domain_or_ip(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid address." % name))


def _validate_docker_registry_auth_secret(name, value):
    """Check if registry auth secret is a valid UUID"""
    if not cutils.is_uuid_like(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid UUID." % name))


def _validate_docker_registry_type(name, value):
    """Check if registry type is supported or not"""
    if value not in [constants.DOCKER_REGISTRY_TYPE_DOCKER,
                     constants.DOCKER_REGISTRY_TYPE_AWS_ECR]:
        raise wsme.exc.ClientSideError(_(
            "%s is not supported. Parameter %s must be one of %s or %s") %
            (value, constants.DOCKER_REGISTRY_TYPE_DOCKER,
             constants.DOCKER_REGISTRY_TYPE_AWS_ECR))


def _validate_docker_insecure_registry_bool(name, value):
    """Check if insecure registry is a valid bool"""
    if not cutils.is_valid_boolstr(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid bool string." % name))


def _validate_domain(name, value):
    """Check if domain name is valid"""
    if not cutils.is_valid_domain_name(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' includes an invalid domain name '%s'." %
            (name, value)))


def _validate_pod_max_pids(name, value):
    """Check if specified value is supported"""
    _validate_range(name, value,
                    constants.SERVICE_PARAM_KUBERNETES_POD_MAX_PIDS_MIN,
                    constants.SERVICE_PARAM_KUBERNETES_POD_MAX_PIDS_MAX)


def _validate_kernel_audit(name, value):
    """Check if specified value is supported"""
    try:
        if str(value) in [constants.SERVICE_PARAM_PLATFORM_AUDITD_DISABLED,
                          constants.SERVICE_PARAM_PLATFORM_AUDITD_ENABLED]:
            return
    except ValueError:
        pass

    raise wsme.exc.ClientSideError(_(
        "Parameter '%s' value must be either '%s' or '%s'" %
        (name, constants.SERVICE_PARAM_PLATFORM_AUDITD_DISABLED,
         constants.SERVICE_PARAM_PLATFORM_AUDITD_ENABLED)))


def _validate_sctp_autoload(name, value):
    """Check if specified value is supported"""
    try:
        if str(value) in [constants.SERVICE_PARAM_PLATFORM_SCTP_AUTOLOAD_DISABLED,
                          constants.SERVICE_PARAM_PLATFORM_SCTP_AUTOLOAD_ENABLED]:
            return
    except ValueError:
        pass

    raise wsme.exc.ClientSideError(_(
        "Parameter '%s' value must be either '%s' or '%s'" %
        (name, constants.SERVICE_PARAM_PLATFORM_SCTP_AUTOLOAD_DISABLED,
         constants.SERVICE_PARAM_PLATFORM_SCTP_AUTOLOAD_ENABLED)))


def _validate_human_readable(name, value):
    pattern = r'^\d+(?:[.,]\d+)?\s*(K|Ki|M|Mi|G|Gi|T|Ti)$'

    if not re.match(pattern, value):
        raise wsme.exc.ClientSideError(
            "Parameter '%s' value must be written in human readable format, "
            "e.g., '100M', '2.5Gi', '500K', etc." % name)


def _validate_human_readable_or_unlimited(name, value):
    if value != 'unlimited':
        _validate_human_readable(name, value)


def _byte_transform(param_value, param_name):
    format1 = re.search(r"^(-*[0-9]+([\.][0-9]+)*)([B|K|M|G|T|P|E])$", str(param_value))
    format2 = re.search(r"^(0)$", str(param_value))

    if not (format1 or format2):
        raise wsme.exc.ClientSideError("Parameter '%s' has invalid value format." % param_name)

    if format1:
        size_greatness = format1.group(3)
        if format1.group(2):
            size_value = float(format1.group(1))
        else:
            size_value = int(format1.group(1))
        greatness_list = ['B', 'K', 'M', 'G', 'T', 'P', 'E']
        if size_greatness in greatness_list:
            index = greatness_list.index(size_greatness)
            size_in_bytes = (1024**index) * size_value
    else:
        size_in_bytes = int(format2.group(1))

    return size_in_bytes


def _validate_minimum_value(name, value, min_value):
    min_value_in_bytes = _byte_transform(min_value, name)
    if value < min_value_in_bytes:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be greater than or equal to %s.") % (name, min_value))


def _validate_process_size_max(name, value):
    _validate_not_empty(name, value)
    size_in_bytes = _byte_transform(value, name)
    _validate_minimum_value(name, size_in_bytes,
                            constants.SERVICE_PARAM_PLAT_PROCESS_SIZE_MAX_MINSIZE)


def _validate_external_size_max(name, value):
    _validate_not_empty(name, value)
    size_in_bytes = _byte_transform(value, name)
    _validate_minimum_value(name, size_in_bytes,
                            constants.SERVICE_PARAM_PLAT_EXTERNAL_SIZE_MAX_MINSIZE)


def _validate_max_use(name, value):
    _validate_not_empty(name, value)
    size_in_bytes = _byte_transform(value, name)
    _validate_minimum_value(name, size_in_bytes,
                            constants.SERVICE_PARAM_PLAT_MAX_USE_MINSIZE)


def _validate_keep_free(name, value):
    _validate_not_empty(name, value)
    size_in_bytes = _byte_transform(value, name)
    _validate_minimum_value(name, size_in_bytes,
                            constants.SERVICE_PARAM_PLAT_KEEP_FREE_MINSIZE)


def _validate_regex(name, value):
    """Check if specified regex is valid"""
    try:
        re.compile(value)
    except re.error:
        raise wsme.exc.ClientSideError(_(
            "Parameter %s must be a valid regex" % name))


def _validate_auth_id_reclaim_enabled(name, value):
    if not StorageBackendConfig.has_backend_configured(
            pecan.request.dbapi,
            constants.CINDER_BACKEND_CEPH):
        raise wsme.exc.ClientSideError(_(
            "A Ceph backend must be configured before trying to set '%s' parameter." %
            name))
    if not cutils.is_valid_boolstr(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must be a valid bool string." % name))


def _validate_dns_hostname(name, value):
    hostname = value if '.' in value else value + '.dummy'
    if not cutils.is_valid_dns_hostname(hostname):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' includes an invalid domain name '%s'." %
            (name, value)))


def _validate_dns_host_record(name, value):
    _validate_not_empty(name, value)
    no_ip, no_address = True, True
    for record in map(str.strip, value.split(',')):
        try:
            int(record)
            continue
        except ValueError:
            if cutils.is_valid_ip(record):
                no_ip = False
            else:
                _validate_dns_hostname(name, record)
                no_address = False
    if no_ip or no_address:
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' must contain valid ip address and host name." % name))


def _validate_dns_local(name, value):
    if not cutils.is_valid_dns_local(value):
        raise wsme.exc.ClientSideError(_(
            "Parameter '%s' includes an invalid domain '%s'." %
            (name, value)))


def _validate_max_cpu_min_percentage(name, value):
    return _validate_range(name, value, 60, 100)


def _validate_sysinv_api_workers(name, value):
    """Check if sysinv_api_workers value is valid"""
    MAX_WORKERS = cutils.get_platform_core_count(pecan.request.dbapi)
    MIN_WORKERS = 1
    return _validate_range(name, value, MIN_WORKERS, MAX_WORKERS)


def _validate_host_unlock_blocking_period(name, value):
    """
    Check if the blocking period is valid.
    Values between 1 second and 600 seconds accepted.
    """
    return _validate_range(name, value, 1, 600)


def _validate_drbd_net_hmac(name, value):
    try:
        if str(value) in [constants.SERVICE_PARAM_PLATFORM_DRBD_HMAC_SHA1,
                          constants.SERVICE_PARAM_PLATFORM_DRBD_HMAC_SHA256]:
            return
    except ValueError:
        pass

    raise wsme.exc.ClientSideError(_(
        "Parameter '%s' value must be either '%s' or '%s'" %
        (name, constants.SERVICE_PARAM_PLATFORM_DRBD_HMAC_SHA1,
         constants.SERVICE_PARAM_PLATFORM_DRBD_HMAC_SHA256)))


def _validate_cli_confirmations(name, value):
    """Check if specified value is supported"""
    try:
        if str(value) in [constants.SERVICE_PARAM_DISABLED,
                          constants.SERVICE_PARAM_ENABLED]:
            return
    except ValueError:
        pass

    raise wsme.exc.ClientSideError(_(
        "Parameter '%s' value must be either '%s' or '%s'" %
        (name, constants.SERVICE_PARAM_DISABLED,
         constants.SERVICE_PARAM_ENABLED)))


def _validate_postgres_pool_configuration(name, value):
    """Check if the system type, distributed cloud role and the values respects
    the requirements"""
    _validate_positive_integer(name, value)

    try:
        system = pecan.request.dbapi.isystem_get_one()
        if system.distributed_cloud_role != constants.\
                DISTRIBUTED_CLOUD_ROLE_SYSTEMCONTROLLER and \
                system.system_type == constants.TIS_AIO_BUILD:
            return
    except Exception:
        pass

    raise wsme.exc.ClientSideError(_(
        "Connection Pool parameters are only accepted on AIO systems."))


def parse_volume_string_to_dict(parameter):
    """
    Parse volume string value from parameter to dictionary.
    The fields and values are validated.

    Parameters
    ----------
    parameter : dict
        Dictionary with service-parameter extra-volume data.
          * name : str
            Service-parameter name to be used.

          * value : str or json format
            Contains the required data to create the k8s volumes.
            - There are two expected formats:
              * field:value pairs separated by comma.
                ex: "fieldName1:value1,fieldName2:value2"
              * JSON format string

            If the field is successfully parsed, a dictionary is created as
            result and the expected mandatory and optional parameters are
            checked:
            - Mandatory fields:
              * hostPath : str
                Host path of the configuration file or directory.
            - Optional fields:
              * pathType : str
                K8s volume type. Valid options are: 'File', 'DirectoryOrCreate'.
                The default value is 'File'.
              * readOnly : boolean or str
                If defined and its value is True or 'true' the volume will be
                configured as read only. The default value is False.
              * mountPath : str
                Pod path of the configuration file or directory.
                If not defined, hostPath value is used.
              * noConfigmap : boolean or str
                If defined and its value is True or 'true', the function
                return code is set to 1. This return code indicates to create
                only the parameter entry in the sysinv database and avoid
                creating the k8s configmap. Otherwise the return code is 0.
              * content : str
                Configuration file content. This field is useful only during
                Bootstrap. It is always removed from the return dictionary.
    Raises
    ------
    wsme.exc.ClientSideError

    Returns
    -------
    new_volume : dict
        Dictionary with validated volume fields and values.
    return_code:
        - rc = 0, parsed successful.
        - rc = 1, parsed successful with noConfigmap flag.
    """
    mandatory_fields = {
        'hostPath': [],
        'name': []
    }

    optional_fields = {
        'pathType': ['File', 'DirectoryOrCreate'],
        'readOnly': ['true', 'false', True, False],
        'mountPath': [],
        'noConfigmap': ['true', True],
        'content': []
    }

    if not isinstance(parameter, dict):
        msg = _("Wrong input type: '%s', expected type 'dict'."
                % (type(parameter)))
        raise wsme.exc.ClientSideError(msg)

    if 'value' not in parameter.keys():
        msg = _("'value' key missing, existing keys: %s."
                % (list(parameter.keys())))
        raise wsme.exc.ClientSideError(msg)

    if 'name' not in parameter.keys():
        msg = _("'name' key missing, existing keys: %s."
                % (list(parameter.keys())))
        raise wsme.exc.ClientSideError(msg)

    # parse and load values into volume dict
    new_volume = {'name': parameter['name']}
    if not parameter['value'].startswith('{') and not parameter['value'].endswith('}'):
        for field in parameter['value'].split(','):
            try:
                field_name, field_value = field.split(':')
            except ValueError:
                msg = _("Wrong value format: '%s', expected format 'name:value'."
                        % (field))
                raise wsme.exc.ClientSideError(msg)
            new_volume[field_name.strip()] = field_value.strip()
    else:
        try:
            _dict_values = json.loads(parameter['value'])
        except Exception as e:
            msg = _("Wrong value type, expected str or json format. [Error: %s]" % (e))
            raise wsme.exc.ClientSideError(msg)
        new_volume.update(_dict_values)

    # verifying mandatory fields
    for mandatory_field, valid_options in mandatory_fields.items():
        if mandatory_field not in new_volume:
            msg = _("Mandatory field missing, expected fields: %s."
                    % (list(mandatory_fields.keys())))
            raise wsme.exc.ClientSideError(msg)

        field_value = new_volume[mandatory_field]
        if valid_options and field_value not in valid_options:
            msg = _("Invalid value for %s: %s. Valid options: %s."
                    % (mandatory_field, field_value, mandatory_fields[mandatory_field]))
            raise wsme.exc.ClientSideError(msg)

    # verifying optional fields
    for optional_field, valid_options in optional_fields.items():
        if optional_field in new_volume:
            field_value = new_volume[optional_field]
            if valid_options and field_value not in valid_options:
                msg = _("Invalid value for %s: '%s'. Valid options: %s."
                        % (optional_field, field_value, optional_fields[optional_field]))
                raise wsme.exc.ClientSideError(msg)

    # verifying invalid fields
    for field_name in new_volume.keys():
        valid_fields = list(mandatory_fields.keys()) + list(optional_fields.keys())
        if field_name not in valid_fields:
            msg = _("Invalid field: '%s'. Valid fields: %s."
                    % (field_name, valid_fields))
            raise wsme.exc.ClientSideError(msg)

    # casting values to expected types
    if 'readOnly' in new_volume.keys():
        if new_volume['readOnly'] == 'false':
            new_volume['readOnly'] = False
        elif new_volume['readOnly'] == 'true':
            new_volume['readOnly'] = True

    # setting defaults for optional fields
    if 'mountPath' not in new_volume:
        new_volume['mountPath'] = new_volume['hostPath']

    if 'readOnly' not in new_volume:
        new_volume['readOnly'] = True

    if 'pathType' not in new_volume:
        new_volume['pathType'] = 'File'

    # During system bootstrap, the user sets the content of the k8s
    # configuration files via the 'content' field. After the configuration
    # files are created, this field is no longer needed.
    if new_volume.get('content'):
        new_volume.pop('content')

    # During bootstrap, user-defined extra-volumes parameters are saved in
    # the sysinv postgres database during the 'persist-config' role. At this
    # step, the k8s cluster is not yet initialized. So the 'noConfigmap' field
    # is used to create only the parameter entry in the sysinv database and
    # avoid the creation of the k8s configmap.
    if new_volume.get('noConfigmap'):
        new_volume.pop('noConfigmap')
        return new_volume, 1

    return new_volume, 0


def get_k8s_configmap_name(parameter):
    """The function returns a valid name for a k8s configmap resource.

    The resulting name is a combination of the service parameter section
    name and the parameter name. A conversion must be done on the section
    name because it is defined with a 'snake_case' style and k8s does not
    support it.

    Parameters
    ----------
    parameter : dict
        Dictionary with service-parameter extra-volume data.

    Returns
    -------
    configmap_name : str
        Valid name for a k8s configmap resource.
    """
    return parameter['section'].replace('_', '-') + '---' + parameter['name']


def create_service_parameter(dbapi, params):
    """
    Creates service parameter in the database.

    Args:
        dbapi: Database API object.
        value: The value of the service parameter.
    """

    try:
        dbapi.service_parameter_create({
            'uuid': uuidutils.generate_uuid(),
            'service': params['service_param'],
            'section': params['param_section'],
            'name': params['param_name'],
            'value': params['value'],
        })
        LOG.info(f"Service parameter '{params}'created successfully.")
    except Exception as e:
        LOG.error(f"Failed to create k8s application audit service parameter: {e}")
        raise


def get_service_parameter(dbapi, service, section, name):
    """
    Retrieve the value of a service parameter.

    Args:
        dbapi: Database API object.
        service: Service type.
        section: Parameter section.
        name: Parameter name.
    Returns:
        str: The value of the service parameter value.
    """
    try:
        service_parameter = dbapi.service_parameter_get_one(
            service,
            section,
            name)
        LOG.debug(f"{name} service parameter found with value: {service_parameter.value}")
        return service_parameter.value
    except exception.NotFound:
        raise
    except Exception as e:
        LOG.error(f"Failed to retrieve {name} service parameter: {e}")
        raise


def get_service_parameter_autoreapply_after_apply_runtime_manifest(dbapi):
    """
    Retrieve the status of the 'autoreapply_apps_after_apply_runtime_manifest' service parameter.
    This function attempts to fetch the value of the 'autoreapply_apps_after_apply_runtime_manifest'
    parameter from the database. If the parameter is not found, it creates the parameter
    with a default value of 'enabled' and returns 'enabled'.

    Args:
        dbapi: Database API object.
    Returns:
        str: The status of the 'autoreapply_apps_after_apply_runtime_manifest' parameter,
             either 'enabled' or 'disabled'.
    """
    try:
        service_parameter = get_service_parameter(
            dbapi,
            constants.SERVICE_TYPE_PLATFORM,
            # TODO dbarbosa: Change 'param_section' from SERVICE_PARAM_SECTION_KUBERNETES_CONFIG to
            # SERVICE_PARAM_SECTION_PLATFORM_CONFIG, as it is the correct semantic constant for
            # this service parameter, even though both have the same content.
            constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG,
            constants.SERVICE_PARAM_NAME_AUTOREAPPLY_APPS_AFTER_APPLY_RUNTIME_MANIFEST
        )
        return (
            service_parameter
            if service_parameter == constants.SERVICE_PARAM_ENABLED
            else constants.SERVICE_PARAM_DISABLED
        )
    except exception.NotFound:
        LOG.info("'autoreapply_apps_after_apply_runtime_manifestservice' parameter not found. "
                 "Creating with default 'enabled' value.")
        params = {
            "service_param": constants.SERVICE_TYPE_PLATFORM,
            # TODO dbarbosa: Change 'param_section' from SERVICE_PARAM_SECTION_KUBERNETES_CONFIG to
            # SERVICE_PARAM_SECTION_PLATFORM_CONFIG, as it is the correct semantic constant for
            # this service parameter, even though both have the same content.
            "param_section": constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG,
            "param_name":
            constants.SERVICE_PARAM_NAME_AUTOREAPPLY_APPS_AFTER_APPLY_RUNTIME_MANIFEST,
            "value": constants.SERVICE_PARAM_ENABLED,
        }
        create_service_parameter(
            dbapi, params
        )
        return constants.SERVICE_PARAM_ENABLED


def get_service_parameter_evaluate_apps_reapply(dbapi):
    """
    Retrieve the status of the 'evaluate_apps_reapply' service parameter.
    This function attempts to fetch the value of the 'evaluate_apps_reapply'
    parameter from the database. If the parameter is not found, it creates the
    parameter with a default value of 'enabled' and returns 'enabled'.

    Args:
        dbapi: Database API object.
    Returns:
        str: The status of the 'evaluate_apps_reapply' parameter,
             either 'enabled' or 'disabled'.
    """
    try:
        service_parameter = get_service_parameter(
            dbapi,
            constants.SERVICE_TYPE_PLATFORM,
            constants.SERVICE_PARAM_SECTION_PLATFORM_CONFIG,
            constants.SERVICE_PARAM_NAME_EVALUATE_APPS_REAPPLY
        )
        return (
            service_parameter
            if service_parameter == constants.SERVICE_PARAM_ENABLED
            else constants.SERVICE_PARAM_DISABLED
        )
    except exception.NotFound:
        LOG.info("'evaluate_apps_reapply' parameter not found. "
                 "Creating with default 'enabled' value.")
        params = {
            "service_param": constants.SERVICE_TYPE_PLATFORM,
            "param_section": constants.SERVICE_PARAM_SECTION_PLATFORM_CONFIG,
            "param_name": constants.SERVICE_PARAM_NAME_EVALUATE_APPS_REAPPLY,
            "value": constants.SERVICE_PARAM_ENABLED,
        }
        create_service_parameter(
            dbapi, params
        )
        return constants.SERVICE_PARAM_ENABLED


def get_service_parameter_k8s_application_audit(dbapi):
    """
    Retrieve the status of the 'k8s_application_audit' service parameter. This function
    attempts to fetch the value of the 'k8s_application_audit' parameter from the database.
    If the parameter is not found, it creates the parameter with a default value of
    'enabled' and returns 'enabled'.

    Args:
        dbapi: Database API object.
    Returns:
        str: The status of the 'k8s_application_audit' parameter,
             either 'enabled' or 'disabled'.
    """
    try:
        service_parameter = get_service_parameter(
            dbapi,
            constants.SERVICE_TYPE_PLATFORM,
            constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG,
            constants.SERVICE_PARAM_NAME_K8S_APPLICATION_AUDIT,
        )
        return (
            service_parameter
            if service_parameter == constants.SERVICE_PARAM_ENABLED
            else constants.SERVICE_PARAM_DISABLED
        )
    except exception.NotFound:
        LOG.info("'k8s_application_audit' parameter not found. "
                 "Creating with default 'enabled' value.")
        params = {
            "service_param": constants.SERVICE_TYPE_PLATFORM,
            "param_section": constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG,
            "param_name": constants.SERVICE_PARAM_NAME_K8S_APPLICATION_AUDIT,
            "value": constants.SERVICE_PARAM_ENABLED,
        }
        create_service_parameter(
            dbapi, params
        )
        return constants.SERVICE_PARAM_ENABLED


PLATFORM_CONFIG_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_VIRTUAL,
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_CPU_PERCENTAGE,
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_INTEL_PSTATE,
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_AMD_PSTATE,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_API_WORKERS,
    constants.SERVICE_PARAM_NAME_PLATFORM_SCTP_AUTOLOAD,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_SIZE,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_TIMEOUT,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_OVERFLOW_SIZE,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_HOST_UNLOCK_BLOCKING_PERIOD,
    constants.SERVICE_PARAM_NAME_K8S_APPLICATION_AUDIT,
    constants.SERVICE_PARAM_NAME_AUTOREAPPLY_APPS_AFTER_APPLY_RUNTIME_MANIFEST,
    constants.SERVICE_PARAM_NAME_EVALUATE_APPS_REAPPLY,
    constants.SERVICE_PARAM_NAME_MAX_APP_OPERATIONS_PER_PLATFORM_CORE,
    constants.SERVICE_PARAM_NAME_PLATFORM_TLS_MIN_VERSION,
    constants.SERVICE_PARAM_NAME_PLATFORM_TLS_CIPHER_SUITE,
    constants.SERVICE_PARAM_NAME_CGROUP_V2_ENABLED,
]

PLATFORM_CONFIG_PARAMETER_READONLY = [
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_VIRTUAL,
]

PLATFORM_CONFIG_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_VIRTUAL:
        _validate_boolean,
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_CPU_PERCENTAGE:
        _validate_max_cpu_min_percentage,
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_INTEL_PSTATE:
        _validate_intel_pstate,
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_AMD_PSTATE:
        _validate_amd_pstate,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_API_WORKERS:
        _validate_sysinv_api_workers,
    constants.SERVICE_PARAM_NAME_PLATFORM_SCTP_AUTOLOAD:
        _validate_sctp_autoload,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_SIZE:
        _validate_postgres_pool_configuration,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_TIMEOUT:
        _validate_postgres_pool_configuration,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_OVERFLOW_SIZE:
        _validate_postgres_pool_configuration,
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_HOST_UNLOCK_BLOCKING_PERIOD:
        _validate_host_unlock_blocking_period,
    constants.SERVICE_PARAM_NAME_K8S_APPLICATION_AUDIT:
        _validate_enabled_disabled,
    constants.SERVICE_PARAM_NAME_AUTOREAPPLY_APPS_AFTER_APPLY_RUNTIME_MANIFEST:
        _validate_enabled_disabled,
    constants.SERVICE_PARAM_NAME_EVALUATE_APPS_REAPPLY:
        _validate_enabled_disabled,
    constants.SERVICE_PARAM_NAME_MAX_APP_OPERATIONS_PER_PLATFORM_CORE:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_PLATFORM_TLS_MIN_VERSION:
        _validate_tls_min_version,
    constants.SERVICE_PARAM_NAME_PLATFORM_TLS_CIPHER_SUITE:
        _validate_tls_cipher_suite,
    constants.SERVICE_PARAM_NAME_CGROUP_V2_ENABLED:
        _validate_boolean,
}

PLATFORM_CONFIG_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_VIRTUAL:
        'platform::params::virtual_system',
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_INTEL_PSTATE:
        'platform::compute::grub::params::g_intel_pstate',
    constants.SERVICE_PARAM_NAME_PLAT_CONFIG_AMD_PSTATE:
        'platform::compute::grub::params::g_amd_pstate',
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_API_WORKERS:
        'platform::sysinv::params::sysinv_api_workers',
    constants.SERVICE_PARAM_NAME_PLATFORM_SCTP_AUTOLOAD:
        'platform::params::sctp_autoload',
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_SIZE:
        'platform::sysinv::custom::params::db_pool_size',
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_POOL_TIMEOUT:
        ('platform::sysinv::custom::params::db_idle_timeout'
         if cutils.get_debian_release_codename() == 'bullseye'
         else 'platform::sysinv::custom::params::db_connection_recycle_time'),
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_DATABASE_MAX_OVERFLOW_SIZE:
        'platform::sysinv::custom::params::db_over_size',
    constants.SERVICE_PARAM_NAME_PLATFORM_SYSINV_HOST_UNLOCK_BLOCKING_PERIOD:
        'platform::sysinv::params::host_unlock_blocking_period',
    constants.SERVICE_PARAM_NAME_CGROUP_V2_ENABLED:
        'platform::params::cgroup_v2_enabled',
}

IDENTITY_LDAP_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DOMAIN,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_URI,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_ACCESS_FILTER,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_SEARCH_BASE,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_USER_SEARCH_BASE,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_GROUP_SEARCH_BASE,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_BIND_DN,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_AUTH_TOK,
]

IDENTITY_LDAP_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DOMAIN:
        _validate_domain,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_URI:
        _validate_ldap_uri,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_ACCESS_FILTER:
        _validate_ldap_access_filter,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_SEARCH_BASE:
        _validate_ldap_dn,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_USER_SEARCH_BASE:
        _validate_ldap_dn,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_GROUP_SEARCH_BASE:
        _validate_ldap_dn,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_BIND_DN:
        _validate_ldap_dn,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_AUTH_TOK:
        _validate_not_empty,
}

IDENTITY_LDAP_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DOMAIN: 'platform::sssd::params::domain_name',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_URI: 'platform::sssd::params::ldap_uri',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_ACCESS_FILTER: 'platform::sssd::params::ldap_access_filter',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_SEARCH_BASE: 'platform::sssd::params::ldap_search_base',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_USER_SEARCH_BASE: 'platform::sssd::params::ldap_user_search_base',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_GROUP_SEARCH_BASE: 'platform::sssd::params::ldap_group_search_base',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_BIND_DN: 'platform::sssd::params::ldap_default_bind_dn',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_DEFAULT_AUTH_TOK: 'platform::sssd::params::ldap_default_authtok',

}

IDENTITY_LDAP_LOCKOUT_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_DURATION,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_FAILURE_ATTEMPTS,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_INACTIVE_SESSION_TERM_TIMEOUT,
]

IDENTITY_LDAP_LOCKOUT_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_DURATION:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_FAILURE_ATTEMPTS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_INACTIVE_SESSION_TERM_TIMEOUT:
        _validate_positive_integer,
}

IDENTITY_LDAP_LOCKOUT_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_DURATION:
        'platform::faillock::params::suspended_timeout',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_LOCKOUT_FAILURE_ATTEMPTS:
        'platform::faillock::params::failed_login_attempts',
    constants.SERVICE_PARAM_NAME_IDENTITY_LDAP_INACTIVE_SESSION_TERM_TIMEOUT:
        'platform::customsh::params::tmout',
}

IDENTITY_CONFIG_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_IDENTITY_CONFIG_TOKEN_EXPIRATION,
]

IDENTITY_CONFIG_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_IDENTITY_CONFIG_TOKEN_EXPIRATION:
        _validate_token_expiry_time,
}

IDENTITY_CONFIG_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_IDENTITY_CONFIG_TOKEN_EXPIRATION: 'openstack::keystone::params::token_expiration',
}

IDENTITY_STX_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_IDENTITY_STX_ROLE_BINDINGS,
]

IDENTITY_STX_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_IDENTITY_STX_ROLE_BINDINGS:
        _validate_identity_role_bindings,
}

IDENTITY_STX_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_IDENTITY_STX_ROLE_BINDINGS: 'platform::params::oidc_role_binding',
}

IDENTITY_LOCAL_OPENLDAP_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_IDENTITY_LOCAL_OPENLDAP_INSECURE_SERVICE,
]

IDENTITY_LOCAL_OPENLDAP_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LOCAL_OPENLDAP_INSECURE_SERVICE:
        _validate_enabled_disabled,
}

IDENTITY_LOCAL_OPENLDAP_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_IDENTITY_LOCAL_OPENLDAP_INSECURE_SERVICE:
        'platform::ldap::params::insecure_service',
}
# Maintenance Service Parameters
PLATFORM_MTCE_PARAMETER_MANDATORY = [
    constants.SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT,
    constants.SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD,
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD,
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT,
]

PLATFORM_SYSINV_PARAMETER_PROTECTED = ['firewall_rules_id']

PLATFORM_CRI_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PLATFORM_CRI_RUNTIME_CLASS,
]

PLATFORM_CRI_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PLATFORM_CRI_RUNTIME_CLASS:
        _validate_cri_class_format,
}

PLATFORM_CRI_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_PLATFORM_CRI_RUNTIME_CLASS:
        'platform::containerd::params::custom_container_runtime',
}

PLATFORM_CRI_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_PLATFORM_CRI_RUNTIME_CLASS:
        SERVICE_PARAMETER_DATA_FORMAT_DICT,
}

SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT_MIN = 720
SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT_MAX = 1800
SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT_MIN = 1200
SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT_MAX = 1800
SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD_MIN = 100
SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD_MAX = 1000
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD_MIN = 10
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD_MAX = 100
SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD_MIN = 4
SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD_MAX = 100
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_FAIL = 'fail'
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_DEGRADE = 'degrade'
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_ALARM = 'alarm'
SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION_NONE = 'none'
SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD_MIN = 2
SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD_MAX = 100
SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT_MIN = 100
SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT_MAX = 86400

PLATFORM_MTCE_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT:
        _validate_worker_boot_timeout,
    constants.SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT:
        _validate_controller_boot_timeout,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD:
        _validate_hbs_period,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION:
        _validate_hbs_failure_action,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD:
        _validate_hbs_failure_threshold,
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD:
        _validate_hbs_degrade_threshold,
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD:
        _validate_mnfa_threshold,
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT:
        _validate_mnfa_timeout,
}

PLATFORM_MTCE_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_PLAT_MTCE_WORKER_BOOT_TIMEOUT: 'platform::mtce::params::worker_boot_timeout',
    constants.SERVICE_PARAM_PLAT_MTCE_CONTROLLER_BOOT_TIMEOUT: 'platform::mtce::params::controller_boot_timeout',
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_PERIOD: 'platform::mtce::params::heartbeat_period',
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_ACTION: 'platform::mtce::params::heartbeat_failure_action',
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_FAILURE_THRESHOLD: 'platform::mtce::params::heartbeat_failure_threshold',
    constants.SERVICE_PARAM_PLAT_MTCE_HBS_DEGRADE_THRESHOLD: 'platform::mtce::params::heartbeat_degrade_threshold',
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_THRESHOLD: 'platform::mtce::params::mnfa_threshold',
    constants.SERVICE_PARAM_PLAT_MTCE_MNFA_TIMEOUT: 'platform::mtce::params::mnfa_timeout',
}

PLATFORM_KERNEL_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PLATFORM_AUDITD,
    constants.SERVICE_PARAM_PLATFORM_KSOFTIRQD_PRIO,
    constants.SERVICE_PARAM_PLATFORM_IRQ_WORK_PRIO,
    constants.SERVICE_PARAM_PLATFORM_KTHREAD_PRIO,
]

PLATFORM_KEYSTONE_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_UNIQUE_LAST_PASSWORD_COUNT,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX_DESCRIPTION,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_DURATION,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_FAILURE_ATTEMPTS,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_EXPIRES_DAYS,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_INACTIVE_SESSION_TERM_TIMEOUT,
]

PLATFORM_COREDUMP_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PLATFORM_PROCESS_SIZE_MAX,
    constants.SERVICE_PARAM_NAME_PLATFORM_EXTERNAL_SIZE_MAX,
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_USE,
    constants.SERVICE_PARAM_NAME_PLATFORM_KEEP_FREE
]

PLATFORM_POSTGRESQL_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_POSTGRESQL_AUTOVACUUM_WORKERS,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_WORKER_PROCESSES,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_MAINTENANCE_WORKERS,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS_PER_GATHER,
]

PLATFORM_FM_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_SIZE,
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_TIMEOUT,
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_OVERFLOW_SIZE,
]

PLATFORM_DRBD_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_DRBD_HMAC,
    constants.SERVICE_PARAM_NAME_DRBD_SECRET,
    constants.SERVICE_PARAM_NAME_DRBD_SECURE,
]

PLATFORM_KERNEL_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PLATFORM_AUDITD: _validate_kernel_audit,
    constants.SERVICE_PARAM_PLATFORM_KSOFTIRQD_PRIO: _validate_sched_rt_prio,
    constants.SERVICE_PARAM_PLATFORM_IRQ_WORK_PRIO: _validate_sched_rt_prio,
    constants.SERVICE_PARAM_PLATFORM_KTHREAD_PRIO: _validate_sched_rt_prio,
}

PLATFORM_KEYSTONE_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_UNIQUE_LAST_PASSWORD_COUNT:
        _validate_zero_or_positive_integer,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX:
        _validate_regex,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX_DESCRIPTION:
        _validate_not_empty,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_DURATION:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_FAILURE_ATTEMPTS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_EXPIRES_DAYS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_INACTIVE_SESSION_TERM_TIMEOUT:
        _validate_positive_integer,
}

PLATFORM_COREDUMP_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PLATFORM_PROCESS_SIZE_MAX: _validate_process_size_max,
    constants.SERVICE_PARAM_NAME_PLATFORM_EXTERNAL_SIZE_MAX: _validate_external_size_max,
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_USE: _validate_max_use,
    constants.SERVICE_PARAM_NAME_PLATFORM_KEEP_FREE: _validate_keep_free,
}

PLATFORM_POSTGRESQL_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_POSTGRESQL_AUTOVACUUM_WORKERS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_WORKER_PROCESSES:
        _validate_zero_or_positive_integer,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS:
        _validate_zero_or_positive_integer,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_MAINTENANCE_WORKERS:
        _validate_zero_or_positive_integer,
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS_PER_GATHER:
        _validate_zero_or_positive_integer,
}

PLATFORM_FM_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_SIZE:
        _validate_postgres_pool_configuration,
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_TIMEOUT:
        _validate_postgres_pool_configuration,
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_OVERFLOW_SIZE:
        _validate_postgres_pool_configuration,
}

PLATFORM_DRBD_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_DRBD_HMAC:
        _validate_drbd_net_hmac,
    constants.SERVICE_PARAM_NAME_DRBD_SECRET:
        _validate_not_empty,
    constants.SERVICE_PARAM_NAME_DRBD_SECURE:
        _validate_boolean,
}

PLATFORM_KERNEL_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_PLATFORM_AUDITD:
        'platform::compute::grub::params::g_audit',
    constants.SERVICE_PARAM_PLATFORM_KSOFTIRQD_PRIO:
        'platform::params::ksoftirqd_priority',
    constants.SERVICE_PARAM_PLATFORM_IRQ_WORK_PRIO:
        'platform::params::irq_work_priority',
    constants.SERVICE_PARAM_PLATFORM_KTHREAD_PRIO:
        'platform::compute::grub::params::g_kthread_prio',
}

PLATFORM_KEYSTONE_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_UNIQUE_LAST_PASSWORD_COUNT:
        'keystone::security_compliance::unique_last_password_count',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX:
        'keystone::security_compliance::password_regex',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_REGEX_DESCRIPTION:
        'keystone::security_compliance::password_regex_description',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_DURATION:
        'openstack::keystone::params::lockout_period',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_LOCKOUT_FAILURE_ATTEMPTS:
        'openstack::keystone::params::lockout_retries',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_PASSWORD_EXPIRES_DAYS:
        'keystone::security_compliance::password_expires_days',
    constants.SERVICE_PARAM_NAME_SECURITY_COMPLIANCE_INACTIVE_SESSION_TERM_TIMEOUT:
        'openstack::horizon::params::session_timeout',
}

PLATFORM_COREDUMP_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_PLATFORM_PROCESS_SIZE_MAX:
        'platform::coredump::params::process_size_max',
    constants.SERVICE_PARAM_NAME_PLATFORM_EXTERNAL_SIZE_MAX:
        'platform::coredump::params::external_size_max',
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_USE:
        'platform::coredump::params::max_use',
    constants.SERVICE_PARAM_NAME_PLATFORM_KEEP_FREE:
        'platform::coredump::params::keep_free',
}

PLATFORM_POSTGRESQL_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_POSTGRESQL_AUTOVACUUM_WORKERS:
        'platform::postgresql::custom::params::autovacuum_max_workers',
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_WORKER_PROCESSES:
        'platform::postgresql::custom::params::max_worker_processes',
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS:
        'platform::postgresql::custom::params::max_parallel_workers',
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_MAINTENANCE_WORKERS:
        'platform::postgresql::custom::params::max_parallel_maintenance_workers',
    constants.SERVICE_PARAM_NAME_POSTGRESQL_MAX_PARALLEL_WORKERS_PER_GATHER:
        'platform::postgresql::custom::params::max_parallel_workers_per_gather',
}

PLATFORM_FM_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_SIZE:
        'platform::fm::custom::params::db_pool_size',
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_POOL_TIMEOUT:
        ('platform::fm::custom::params::db_idle_timeout'
         if cutils.get_debian_release_codename() == 'bullseye'
         else 'platform::fm::custom::params::db_connection_recycle_time'),
    constants.SERVICE_PARAM_NAME_FM_DATABASE_MAX_OVERFLOW_SIZE:
        'platform::fm::custom::params::db_over_size',
}

PLATFORM_DRBD_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DRBD_HMAC:
        'platform::drbd::params::hmac',
    constants.SERVICE_PARAM_NAME_DRBD_SECRET:
        'platform::drbd::params::secret',
    constants.SERVICE_PARAM_NAME_DRBD_SECURE:
        'platform::drbd::params::secure',
}

RADOSGW_CONFIG_PARAMETER_MANDATORY = [
    constants.SERVICE_PARAM_NAME_RADOSGW_SERVICE_ENABLED,
]

RADOSGW_CONFIG_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_RADOSGW_FS_SIZE_MB,
]

RADOSGW_CONFIG_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_RADOSGW_SERVICE_ENABLED: _validate_radosgw_enabled,
    constants.SERVICE_PARAM_NAME_RADOSGW_FS_SIZE_MB: _validate_integer,
}

RADOSGW_CONFIG_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_RADOSGW_SERVICE_ENABLED:
        'openstack::radosgw::params::service_enabled',
    constants.SERVICE_PARAM_NAME_RADOSGW_FS_SIZE_MB:
        'openstack::radosgw::params::fs_size_mb',
}

RADOSGW_CONFIG_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_RADOSGW_SERVICE_ENABLED: SERVICE_PARAMETER_DATA_FORMAT_BOOLEAN,
}

DOCKER_PROXY_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_DOCKER_HTTP_PROXY,
    constants.SERVICE_PARAM_NAME_DOCKER_HTTPS_PROXY,
    constants.SERVICE_PARAM_NAME_DOCKER_NO_PROXY,
]

DOCKER_PROXY_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_DOCKER_HTTP_PROXY: _validate_docker_proxy_address,
    constants.SERVICE_PARAM_NAME_DOCKER_HTTPS_PROXY: _validate_docker_proxy_address,
    constants.SERVICE_PARAM_NAME_DOCKER_NO_PROXY: _validate_docker_no_proxy_address,
}

DOCKER_PROXY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_HTTP_PROXY:
        'platform::docker::params::http_proxy',
    constants.SERVICE_PARAM_NAME_DOCKER_HTTPS_PROXY:
        'platform::docker::params::https_proxy',
    constants.SERVICE_PARAM_NAME_DOCKER_NO_PROXY:
        'platform::docker::params::no_proxy',
}

DOCKER_REGISTRIES_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_DOCKER_URL,
    constants.SERVICE_PARAM_NAME_DOCKER_AUTH_SECRET,
    constants.SERVICE_PARAM_NAME_DOCKER_TYPE,
    constants.SERVICE_PARAM_NAME_DOCKER_ADDITIONAL_OVERRIDES,
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY
]

DOCKER_REGISTRIES_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL: _validate_docker_registry_address,
    constants.SERVICE_PARAM_NAME_DOCKER_AUTH_SECRET: _validate_docker_registry_auth_secret,
    constants.SERVICE_PARAM_NAME_DOCKER_TYPE: _validate_docker_registry_type,
    constants.SERVICE_PARAM_NAME_DOCKER_ADDITIONAL_OVERRIDES: _validate_docker_registry_address,
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY: _validate_docker_insecure_registry_bool
}

DOCKER_DOCKER_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::docker_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::docker_registry_secure',
}

DOCKER_GCR_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::gcr_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::gcr_registry_secure',
}

DOCKER_K8S_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::k8s_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::k8s_registry_secure',
}

DOCKER_QUAY_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::quay_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::quay_registry_secure',
}

DOCKER_ELASTIC_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::elastic_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::elastic_registry_secure',
}

DOCKER_GHCR_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::ghcr_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::ghcr_registry_secure',
}

DOCKER_REGISTRYK8S_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::registryk8s_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::registryk8s_registry_secure',
}

DOCKER_ICR_REGISTRY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_DOCKER_URL:
        'platform::docker::params::icr_registry',
    constants.SERVICE_PARAM_NAME_DOCKER_SECURE_REGISTRY:
        'platform::docker::params::icr_registry_secure',
}

DOCKER_CONCURRENCY_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_UPLOADS,
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_DOWNLOADS,
    constants.SERVICE_PARAM_NAME_MAX_KUBE_APP_DOWNLOAD_THREADS,
]

DOCKER_CONCURRENCY_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_UPLOADS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_DOWNLOADS:
        _validate_positive_integer,
    constants.SERVICE_PARAM_NAME_MAX_KUBE_APP_DOWNLOAD_THREADS:
        _validate_positive_integer,
}

DOCKER_CONCURRENCY_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_DOWNLOADS:
        'platform::docker::params::max_concurrent_downloads',
    constants.SERVICE_PARAM_NAME_MAX_CONCURRENT_UPLOADS:
        'platform::docker::params::max_concurrent_uploads',
    constants.SERVICE_PARAM_NAME_MAX_KUBE_APP_DOWNLOAD_THREADS:
        'platform::docker::params::max_kube_app_download_threads',
}

KUBERNETES_CONFIG_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_KUBERNETES_POD_MAX_PIDS,
    constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR,
    constants.SERVICE_PARAM_NAME_KUBERNETES_AUTOMATIC_RECOVERY
]

KUBERNETES_CONFIG_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_KUBERNETES_POD_MAX_PIDS: _validate_pod_max_pids,
    constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR: _validate_boolean,
    constants.SERVICE_PARAM_NAME_KUBERNETES_AUTOMATIC_RECOVERY: _validate_boolean
}

KUBERNETES_CONFIG_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR:
        SERVICE_PARAMETER_DATA_FORMAT_BOOLEAN,
}

KUBERNETES_CONFIG_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_KUBERNETES_POD_MAX_PIDS:
        'platform::kubernetes::params::k8s_pod_max_pids',
    constants.SERVICE_PARAM_NAME_KUBERNETES_DEFER_TO_K8S_OPERATOR:
        'platform::kubernetes::params::defer_to_k8s_operator',
    constants.SERVICE_PARAM_NAME_KUBERNETES_AUTOMATIC_RECOVERY:
        'platform::kubernetes::config::params::automatic_recovery',
}

KUBERNETES_APISERVER_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_OIDC_ISSUER_URL,
    constants.SERVICE_PARAM_NAME_OIDC_CLIENT_ID,
    constants.SERVICE_PARAM_NAME_OIDC_USERNAME_CLAIM,
    constants.SERVICE_PARAM_NAME_OIDC_GROUPS_CLAIM,
    constants.SERVICE_PARAM_NAME_WILDCARD,
]

KUBERNETES_APISERVER_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_OIDC_ISSUER_URL: _validate_oidc_issuer_url,
    constants.SERVICE_PARAM_DEPRECATED_NAME_OIDC_ISSUER_URL: _deprecated_oidc_params,
    constants.SERVICE_PARAM_DEPRECATED_NAME_OIDC_CLIENT_ID: _deprecated_oidc_params,
    constants.SERVICE_PARAM_DEPRECATED_NAME_OIDC_USERNAME_CLAIM: _deprecated_oidc_params,
    constants.SERVICE_PARAM_DEPRECATED_NAME_OIDC_GROUPS_CLAIM: _deprecated_oidc_params,
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_APISERVER_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_apiserver::params',
}

KUBERNETES_CONTROLLER_MANAGER_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_OIDC_ISSUER_URL,
    constants.SERVICE_PARAM_NAME_OIDC_CLIENT_ID,
    constants.SERVICE_PARAM_NAME_OIDC_USERNAME_CLAIM,
    constants.SERVICE_PARAM_NAME_OIDC_GROUPS_CLAIM,
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_CONTROLLER_MANAGER_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_CONTROLLER_MANAGER_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_controller_manager::params',
}

KUBERNETES_SCHEDULER_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_SCHEDULER_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_SCHEDULER_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_scheduler::params',
}

KUBERNETES_KUBELET_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_KUBELET_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_KUBELET_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kubelet::params',
}

KUBERNETES_APISERVER_VOLUMES_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_APISERVER_VOLUMES_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_APISERVER_VOLUMES_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_apiserver_volumes::params',
}

KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_controller_manager_volumes::params',
}

KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD:
        'platform::kubernetes::kube_scheduler_volumes::params',
}

HTTPD_PORT_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_HTTP_PORT_HTTP,
    constants.SERVICE_PARAM_HTTP_PORT_HTTPS,
]

HTTPD_PORT_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_HTTP_PORT_HTTP: _validate_integer,
    constants.SERVICE_PARAM_HTTP_PORT_HTTPS: _validate_integer,
}

HTTPD_PORT_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_HTTP_PORT_HTTP:
        'openstack::horizon::params::http_port',
    constants.SERVICE_PARAM_HTTP_PORT_HTTPS:
        'openstack::horizon::params::https_port',
}

OPENSTACK_HELM_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_ENDPOINT_DOMAIN,
]
OPENSTACK_HELM_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_ENDPOINT_DOMAIN: _validate_domain,
}
OPENSTACK_HELM_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_ENDPOINT_DOMAIN:
        'openstack::helm::params::endpoint_domain',
}

PLATFORM_CRASHDUMP_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_CRASHDUMP_MAX_SIZE,
    constants.SERVICE_PARAM_CRASHDUMP_MAX_FILES,
    constants.SERVICE_PARAM_CRASHDUMP_MAX_USED,
    constants.SERVICE_PARAM_CRASHDUMP_MIN_AVAILABLE,
]
PLATFORM_CRASHDUMP_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_CRASHDUMP_MAX_SIZE:
        _validate_human_readable_or_unlimited,
    constants.SERVICE_PARAM_CRASHDUMP_MAX_FILES:
        _validate_positive_integer,
    constants.SERVICE_PARAM_CRASHDUMP_MAX_USED:
        _validate_human_readable_or_unlimited,
    constants.SERVICE_PARAM_CRASHDUMP_MIN_AVAILABLE:
        _validate_human_readable,
}
PLATFORM_CRASHDUMP_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_CRASHDUMP_MAX_SIZE:
        'platform::crashdump::params::max_size',
    constants.SERVICE_PARAM_CRASHDUMP_MAX_FILES:
        'platform::crashdump::params::max_files',
    constants.SERVICE_PARAM_CRASHDUMP_MAX_USED:
        'platform::crashdump::params::max_used',
    constants.SERVICE_PARAM_CRASHDUMP_MIN_AVAILABLE:
        'platform::crashdump::params::min_available',
}

COLLECTD_NETWORK_SERVERS_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_COLLECTD_NETWORK_SERVERS:
        SERVICE_PARAMETER_DATA_FORMAT_ARRAY,
}

COLLECTD_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_COLLECTD_NETWORK_SERVERS,
]

COLLECTD_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_COLLECTD_NETWORK_SERVERS:
        _validate_SAN_list,
}

COLLECTD_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_COLLECTD_NETWORK_SERVERS:
        'platform::collectd::params::network_servers',
}

PTP_GLOBAL_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

PTP_GLOBAL_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_not_empty
}

PTP_PHC2SYS_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PTP_UPDATE_RATE,
    constants.SERVICE_PARAM_NAME_PTP_SUMMARY_UPDATES
]

PTP_PHC2SYS_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PTP_UPDATE_RATE: _validate_float,
    # phc2sys summary-updates accepts a range of 0 to UNIT_MAX (ie 2^32 - 1)
    constants.SERVICE_PARAM_NAME_PTP_SUMMARY_UPDATES: lambda name, value: _validate_range(name, value, 0, 2 ** 32 - 1)
}

CEPH_MONITOR_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_CEPH_MONITOR_AUTH_ID_RECLAIM
]

CEPH_MONITOR_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_CEPH_MONITOR_AUTH_ID_RECLAIM: _validate_auth_id_reclaim_enabled,
}

CEPH_MONITOR_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_CEPH_MONITOR_AUTH_ID_RECLAIM:
        'platform::ceph::params::auth_id_reclaim',
}

CEPH_MONITOR_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_CEPH_MONITOR_AUTH_ID_RECLAIM: SERVICE_PARAMETER_DATA_FORMAT_BOOLEAN,
}

DNS_HOST_RECORD_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

DNS_HOST_RECORD_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_dns_host_record,
}

DNS_HOST_RECORD_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_DNS_HOST_RECORD_HOSTS: SERVICE_PARAMETER_DATA_FORMAT_ARRAY,
}

DNS_LOCAL_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

DNS_LOCAL_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_dns_local,
}

DNS_LOCAL_PARAMETER_DATA_FORMAT = {
    constants.SERVICE_PARAM_NAME_DNS_LOCAL_DOMAINS: SERVICE_PARAMETER_DATA_FORMAT_ARRAY,
}

PLATFORM_CLIENT_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_PLATFORM_CLI_CONFIRMATIONS
]

PLATFORM_CLIENT_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_PLATFORM_CLI_CONFIRMATIONS:
        _validate_cli_confirmations,
}

PLATFORM_CLIENT_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_PLATFORM_CLI_CONFIRMATIONS:
        'platform::params::cli_confirmations',
}

MODULE_I801_I2C_INTERRUPTS_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_MODULE_I801_I2C_INTERRUPTS
]

MODULE_I801_I2C_INTERRUPTS_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_MODULE_I801_I2C_INTERRUPTS:
        _validate_enabled_disabled,
}

MODULE_I801_I2C_INTERRUPTS_RESOURCE = {
    constants.SERVICE_PARAM_NAME_MODULE_I801_I2C_INTERRUPTS:
        'platform::module::i801::params::i2c_interrupts',
}

PLATFORM_SYSCTL_KERNEL_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_NAME_WILDCARD
]

PLATFORM_SYSCTL_KERNEL_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_NAME_WILDCARD: _validate_sysctl_kernel_parameter,
}

PLATFORM_SYSCTL_KERNEL_PARAMETER_RESOURCE = {
    constants.SERVICE_PARAM_NAME_WILDCARD: 'platform::sysctl::kernel::params',
}

# SNMP NodePort parameters
SNMP_CONFIG_PARAMETER_OPTIONAL = [
    constants.SERVICE_PARAM_SNMP_NODEPORT_SNMP,
    constants.SERVICE_PARAM_SNMP_NODEPORT_AGENTX,
    constants.SERVICE_PARAM_SNMP_NODEPORT_TRAP,
]


def _validate_snmp_nodeport(name, value):
    try:
        port = int(value)
    except ValueError:
        raise wsme.exc.ClientSideError(
            "Parameter '%s' must be an integer." % name)
    if port < 30000 or port > 31499:
        raise wsme.exc.ClientSideError(
            "Parameter '%s' must be in range 30000-31499." % name)


SNMP_CONFIG_PARAMETER_VALIDATOR = {
    constants.SERVICE_PARAM_SNMP_NODEPORT_SNMP: _validate_snmp_nodeport,
    constants.SERVICE_PARAM_SNMP_NODEPORT_AGENTX: _validate_snmp_nodeport,
    constants.SERVICE_PARAM_SNMP_NODEPORT_TRAP: _validate_snmp_nodeport,
}

SNMP_CONFIG_PARAMETER_RESOURCE = {}


# Service Parameter Schema
SERVICE_PARAM_MANDATORY = 'mandatory'
SERVICE_PARAM_OPTIONAL = 'optional'
SERVICE_PARAM_VALIDATOR = 'validator'
SERVICE_PARAM_RESOURCE = 'resource'
SERVICE_PARAM_DATA_FORMAT = 'format'
SERVICE_PARAM_READONLY = 'readonly'

SERVICE_PARAM_PROTECTED = 'protected'
SERVICE_VALUE_PROTECTION_MASK = "****"


SERVICE_PARAMETER_SCHEMA = {
    constants.SERVICE_TYPE_IDENTITY: {
        constants.SERVICE_PARAM_SECTION_IDENTITY_CONFIG: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_CONFIG_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_CONFIG_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_CONFIG_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_STX: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_STX_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_STX_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_STX_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_LDAP_DOMAIN1: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_LDAP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_LDAP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_LDAP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_LDAP_DOMAIN2: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_LDAP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_LDAP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_LDAP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_LDAP_DOMAIN3: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_LDAP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_LDAP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_LDAP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_SECURITY_COMPLIANCE: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_KEYSTONE_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_KEYSTONE_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_KEYSTONE_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_LOCAL_OPENLDAP: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_LOCAL_OPENLDAP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_LOCAL_OPENLDAP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_LOCAL_OPENLDAP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_IDENTITY_LDAP_LINUX: {
            SERVICE_PARAM_OPTIONAL: IDENTITY_LDAP_LOCKOUT_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: IDENTITY_LDAP_LOCKOUT_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: IDENTITY_LDAP_LOCKOUT_PARAMETER_RESOURCE,
        },
    },
    constants.SERVICE_TYPE_PLATFORM: {
        constants.SERVICE_PARAM_SECTION_PLATFORM_CONFIG: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_CONFIG_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_CONFIG_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_CONFIG_PARAMETER_RESOURCE,
            SERVICE_PARAM_READONLY: PLATFORM_CONFIG_PARAMETER_READONLY,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_MAINTENANCE: {
            SERVICE_PARAM_MANDATORY: PLATFORM_MTCE_PARAMETER_MANDATORY,
            SERVICE_PARAM_VALIDATOR: PLATFORM_MTCE_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_MTCE_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_SYSINV: {
            SERVICE_PARAM_PROTECTED: PLATFORM_SYSINV_PARAMETER_PROTECTED,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_CRI_RUNTIME_CLASS: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_CRI_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_CRI_PARAMETER_VALIDATOR,
            SERVICE_PARAM_DATA_FORMAT: PLATFORM_CRI_PARAMETER_DATA_FORMAT,
            SERVICE_PARAM_RESOURCE: PLATFORM_CRI_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_CRASHDUMP: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_CRASHDUMP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_CRASHDUMP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_CRASHDUMP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_COLLECTD: {
            SERVICE_PARAM_OPTIONAL: COLLECTD_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: COLLECTD_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: COLLECTD_PARAMETER_RESOURCE,
            SERVICE_PARAM_DATA_FORMAT: COLLECTD_NETWORK_SERVERS_PARAMETER_DATA_FORMAT,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_KERNEL: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_KERNEL_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_KERNEL_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_KERNEL_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_COREDUMP: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_COREDUMP_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_COREDUMP_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_COREDUMP_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_POSTGRESQL: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_POSTGRESQL_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_POSTGRESQL_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_POSTGRESQL_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_FM: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_FM_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_FM_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_FM_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_DRBD: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_DRBD_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_DRBD_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_DRBD_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_CLIENT: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_CLIENT_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_CLIENT_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_CLIENT_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_PLATFORM_SYSCTL: {
            SERVICE_PARAM_OPTIONAL: PLATFORM_SYSCTL_KERNEL_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PLATFORM_SYSCTL_KERNEL_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: PLATFORM_SYSCTL_KERNEL_PARAMETER_RESOURCE,
        }
    },
    constants.SERVICE_TYPE_RADOSGW: {
        constants.SERVICE_PARAM_SECTION_RADOSGW_CONFIG: {
            SERVICE_PARAM_MANDATORY: RADOSGW_CONFIG_PARAMETER_MANDATORY,
            SERVICE_PARAM_OPTIONAL: RADOSGW_CONFIG_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: RADOSGW_CONFIG_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: RADOSGW_CONFIG_PARAMETER_RESOURCE,
            SERVICE_PARAM_DATA_FORMAT: RADOSGW_CONFIG_PARAMETER_DATA_FORMAT,
        },
    },
    constants.SERVICE_TYPE_DOCKER: {
        constants.SERVICE_PARAM_SECTION_DOCKER_PROXY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_PROXY_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_PROXY_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_PROXY_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_DOCKER_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_DOCKER_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_GCR_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_GCR_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_K8S_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_K8S_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_QUAY_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_QUAY_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_ELASTIC_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_ELASTIC_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_GHCR_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_GHCR_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_REGISTRYK8S_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_REGISTRYK8S_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_ICR_REGISTRY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_REGISTRIES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_REGISTRIES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_ICR_REGISTRY_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_DOCKER_CONCURRENCY: {
            SERVICE_PARAM_OPTIONAL: DOCKER_CONCURRENCY_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DOCKER_CONCURRENCY_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: DOCKER_CONCURRENCY_PARAMETER_RESOURCE
        }
    },
    constants.SERVICE_TYPE_KUBERNETES: {
        constants.SERVICE_PARAM_SECTION_KUBERNETES_APISERVER: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_APISERVER_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_APISERVER_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_APISERVER_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_CONFIG: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_CONFIG_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_CONFIG_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_CONFIG_PARAMETER_RESOURCE,
            SERVICE_PARAM_DATA_FORMAT: KUBERNETES_CONFIG_PARAMETER_DATA_FORMAT,
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_CONTROLLER_MANAGER: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_CONTROLLER_MANAGER_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_CONTROLLER_MANAGER_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_CONTROLLER_MANAGER_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_SCHEDULER: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_SCHEDULER_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_SCHEDULER_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_SCHEDULER_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_KUBELET: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_KUBELET_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_KUBELET_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_KUBELET_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_APISERVER_VOLUMES: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_APISERVER_VOLUMES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_APISERVER_VOLUMES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_APISERVER_VOLUMES_PARAMETER_RESOURCE,
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_CONTROLLER_MANAGER_VOLUMES: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_CONTROLLER_MANAGER_VOLUMES_PARAMETER_RESOURCE
        },
        constants.SERVICE_PARAM_SECTION_KUBERNETES_SCHEDULER_VOLUMES: {
            SERVICE_PARAM_OPTIONAL: KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: KUBERNETES_SCHEDULER_VOLUMES_PARAMETER_RESOURCE,
        },
    },
    constants.SERVICE_TYPE_PTP: {
        constants.SERVICE_PARAM_SECTION_PTP_GLOBAL: {
            SERVICE_PARAM_OPTIONAL: PTP_GLOBAL_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PTP_GLOBAL_PARAMETER_VALIDATOR
        },
        constants.SERVICE_PARAM_SECTION_PTP_PHC2SYS: {
            SERVICE_PARAM_OPTIONAL: PTP_PHC2SYS_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: PTP_PHC2SYS_PARAMETER_VALIDATOR
        },
    },
    constants.SERVICE_TYPE_HTTP: {
        constants.SERVICE_PARAM_SECTION_HTTP_CONFIG: {
            SERVICE_PARAM_OPTIONAL: HTTPD_PORT_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: HTTPD_PORT_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: HTTPD_PORT_PARAMETER_RESOURCE,
        },
    },
    constants.SERVICE_TYPE_OPENSTACK: {
        constants.SERVICE_PARAM_SECTION_OPENSTACK_HELM: {
            SERVICE_PARAM_OPTIONAL: OPENSTACK_HELM_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: OPENSTACK_HELM_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: OPENSTACK_HELM_PARAMETER_RESOURCE,
        },
    },
    constants.SERVICE_TYPE_CEPH: {
        constants.SERVICE_PARAM_SECTION_CEPH_MONITOR: {
            SERVICE_PARAM_OPTIONAL: CEPH_MONITOR_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: CEPH_MONITOR_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: CEPH_MONITOR_PARAMETER_RESOURCE,
            SERVICE_PARAM_DATA_FORMAT: CEPH_MONITOR_PARAMETER_DATA_FORMAT,
        },
    },
    constants.SERVICE_TYPE_DNS: {
        constants.SERVICE_PARAM_SECTION_DNS_HOST_RECORD: {
            SERVICE_PARAM_OPTIONAL: DNS_HOST_RECORD_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DNS_HOST_RECORD_PARAMETER_VALIDATOR,
            SERVICE_PARAM_DATA_FORMAT: DNS_HOST_RECORD_PARAMETER_DATA_FORMAT,
        },
        constants.SERVICE_PARAM_SECTION_DNS_LOCAL: {
            SERVICE_PARAM_OPTIONAL: DNS_LOCAL_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: DNS_LOCAL_PARAMETER_VALIDATOR,
            SERVICE_PARAM_DATA_FORMAT: DNS_LOCAL_PARAMETER_DATA_FORMAT,
        },
    },
    constants.SERVICE_TYPE_MODULE: {
        constants.SERVICE_PARAM_SECTION_MODULE_I801: {
            SERVICE_PARAM_OPTIONAL: MODULE_I801_I2C_INTERRUPTS_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: MODULE_I801_I2C_INTERRUPTS_VALIDATOR,
            SERVICE_PARAM_RESOURCE: MODULE_I801_I2C_INTERRUPTS_RESOURCE,
        },
    },
    constants.SERVICE_TYPE_SNMP: {
        constants.SERVICE_PARAM_SECTION_SNMP_CONFIG: {
            SERVICE_PARAM_OPTIONAL: SNMP_CONFIG_PARAMETER_OPTIONAL,
            SERVICE_PARAM_VALIDATOR: SNMP_CONFIG_PARAMETER_VALIDATOR,
            SERVICE_PARAM_RESOURCE: SNMP_CONFIG_PARAMETER_RESOURCE,
        },
    },
}

SERVICE_PARAMETER_MAX_LENGTH = 4096

DB_ONLY_SERVICE_PARAMETERS = [
    constants.SERVICE_PARAM_NAME_PLATFORM_MAX_CPU_PERCENTAGE
]


MANAGED_RESOURCES_MAP = None


def map_resource(resource_query):
    global MANAGED_RESOURCES_MAP

    if MANAGED_RESOURCES_MAP is None:
        MANAGED_RESOURCES_MAP = {}
        # Populate the map once and cache it
        for service in SERVICE_PARAMETER_SCHEMA.keys():
            for section, schema in SERVICE_PARAMETER_SCHEMA[service].items():
                for name, resource in schema.get(SERVICE_PARAM_RESOURCE, {}).items():
                    if resource is not None:
                        MANAGED_RESOURCES_MAP[resource] = {
                            'service': service,
                            'section': section,
                            'name': name,
                        }

    return MANAGED_RESOURCES_MAP.get(resource_query)
