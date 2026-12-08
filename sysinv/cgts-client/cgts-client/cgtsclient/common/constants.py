#
# Copyright (c) 2013-2023, 2025-2026 Wind River Systems, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#

# vim: tabstop=4 shiftwidth=4 softtabstop=4
# coding=utf-8
#

# Upgrade states
UPGRADE_ACTIVATION_REQUESTED = 'activation-requested'
UPGRADE_ABORTING = 'aborting'

# system type
TS_STD = "Standard"
TS_AIO = "All-in-one"

# system mode
SYSTEM_MODE_DUPLEX = "duplex"
SYSTEM_MODE_DUPLEX_DIRECT = "duplex-direct"
SYSTEM_MODE_SIMPLEX = "simplex"
SYSTEM_MODE_MULTIPLEX = "multiplex"

# controller names, copy from sysinv.constants,
# refer to sysinv.constants when possible currently
# there is no dependency between cgtsclient and sysinv
CONTROLLER_HOSTNAME = 'controller'
CONTROLLER_0_HOSTNAME = '%s-0' % CONTROLLER_HOSTNAME
CONTROLLER_1_HOSTNAME = '%s-1' % CONTROLLER_HOSTNAME

# Storage backends supported
SB_TYPE_FILE = 'file'
SB_TYPE_LVM = 'lvm'
SB_TYPE_CEPH = 'ceph'
SB_TYPE_CEPH_EXTERNAL = 'ceph-external'
SB_TYPE_EXTERNAL = 'external'
SB_TYPE_CEPH_ROOK = 'ceph-rook'

SB_SUPPORTED = [SB_TYPE_FILE, SB_TYPE_LVM, SB_TYPE_CEPH, SB_TYPE_CEPH_EXTERNAL,
                SB_TYPE_EXTERNAL, SB_TYPE_CEPH_ROOK]
# Storage backend state
SB_STATE_CONFIGURED = 'configured'
SB_STATE_CONFIGURING = 'configuring'

# Storage backend tasks
SB_TASK_NONE = None
SB_TASK_PROVISION_STORAGE = 'provision-storage'
SB_TASK_RECONFIG_WORKER = 'reconfig-worker'
SB_TASK_RESIZE_CEPH_MON_LV = 'resize-ceph-mon-lv'
SB_TASK_ADD_OBJECT_GATEWAY = 'add-object-gateway'

# Board Management Region Info
REGION_PRIMARY = "Internal"
REGION_SECONDARY = "External"


# Disk Partitions: From sysinv constants
# User creatable disk partitions, system managed,  GUID partitions types
PARTITION_USER_MANAGED_GUID_PREFIX = "ba5eba11-0000-1111-2222-"
USER_PARTITION_PHYSICAL_VOLUME = (PARTITION_USER_MANAGED_GUID_PREFIX +
                                  "000000000001")

# Size conversion types
KiB = 1
MiB = 2
GiB = 3
TiB = 4
PiB = 5

# Partition is ready for being used.
PARTITION_READY_STATUS = 0
# Partition is used by a PV.
PARTITION_IN_USE_STATUS = 1
# An in-service request to create the partition has been sent.
PARTITION_CREATE_IN_SVC_STATUS = 2
# An unlock request to create the partition has been sent.
PARTITION_CREATE_ON_UNLOCK_STATUS = 3
# A request to delete the partition has been sent.
PARTITION_DELETING_STATUS = 4
# A request to modify the partition has been sent.
PARTITION_MODIFYING_STATUS = 5
# The partition has been deleted.
PARTITION_DELETED_STATUS = 6
# The creation of the partition has encounter a known error.
PARTITION_ERROR_STATUS = 10
# Partition creation failed due to an internal error, check packstack logs.
PARTITION_ERROR_STATUS_INTERNAL = 11
# Partition was not created because disk does not have a GPT.
PARTITION_ERROR_STATUS_GPT = 12

PARTITION_STATUS_MSG = {
    PARTITION_IN_USE_STATUS: "In-Use",
    PARTITION_CREATE_IN_SVC_STATUS: "Creating",
    PARTITION_CREATE_ON_UNLOCK_STATUS: "Creating (on unlock)",
    PARTITION_DELETING_STATUS: "Deleting",
    PARTITION_MODIFYING_STATUS: "Modifying",
    PARTITION_READY_STATUS: "Ready",
    PARTITION_DELETED_STATUS: "Deleted",
    PARTITION_ERROR_STATUS: "Error",
    PARTITION_ERROR_STATUS_INTERNAL: "Error: Internal script error",
    PARTITION_ERROR_STATUS_GPT: "Error: Missing GPT Table"
}

# Partition table types.
PARTITION_TABLE_GPT = "gpt"
PARTITION_TABLE_MSDOS = "msdos"

# Network definitions
NETWORK_TYPE_MGMT = 'mgmt'
NETWORK_TYPE_CLUSTER_HOST = 'cluster-host'

SB_SUPPORTED_NETWORKS = {
    SB_TYPE_CEPH: [NETWORK_TYPE_MGMT, NETWORK_TYPE_CLUSTER_HOST]
}

# PTP definitions
PTP_INSTANCE_TYPE_PTP4L = 'ptp4l'
PTP_INSTANCE_TYPE_CLOCK = 'clock'
PTP_INSTANCE_TYPE_GNSS_MONITOR = "gnss-monitor"
PTP_INSTANCE_TYPE_DPLL_MGR = "dpll-mgr"
PTP_INSTANCE_TYPE_DPLL_MGR_SUPPORTED_SECTIONS = [
    'global',
    'channels',
    'dpll',
    'dpll_policy',
    'ptp',
    'ptp_profiles',
    'ptp_primary_attributes',
    'ptp_secondary_defaults',
    'ptp_secondary_attributes',
    'synce',
    'ql_map',
    'inputs_ql',
    # Structured, defaults-driven interface (story 2011783). Mutually
    # exclusive with raw 'config_json'.
    'config',
]
# Flat name=value keys accepted under the dpll-mgr 'config' section (the
# structured, defaults-driven interface, story 2011783). Validated as a closed
# vocabulary by the cgts-client shell and the sysinv API.
PTP_INSTANCE_TYPE_DPLL_MGR_STRUCTURED_KEYS = [
    'phc_interface',
    'operation_mode',
    'ptp_domain_number',
    'channel_ptp_bh',
    'channel_ts2_0',
    'channel_ts2_1',
    'dpll0_pin_priority_map',
    'dpll1_pin_priority_map',
    'ho_0',
    'ho_1',
    'ho_2',
]
# dpll-mgr monitoring-section params consumed by collectd .
PTP_INSTANCE_TYPE_DPLL_MGR_MONITORING_PARAMETERS = [
    'clockclass_passthrough',
    'clockclass_extended_relay',
]
PTP_INSTANCE_TYPE_GNSS_MONITOR_SUPPORTED_PARAMETERS = [
    "devices", "satellite_count", "signal_quality_db",
    "cmdline_opts"
]

# Clock instance section=dpll supported parameters
PTP_INSTANCE_TYPE_CLOCK_DPLL_SUPPORTED_PARAMS = [
    # Pin priorities (0=highest, 14=lowest)
    "pin_priority_gnss",
    "pin_priority_synce",
    "pin_priority_ptp",
    "pin_priority_ext",
    # Pin states (GNSS state controlled via gnss_enabled interface param)
    "pin_state_synce",
    "pin_state_ptp",
    "pin_state_ext",
]
PTP_INSTANCE_TYPE_CLOCK_DPLL_VALID_STATES = [
    "selectable", "disconnected", "connected"
]

# PTP4L unicast_master_table supported parameters
PTP_INSTANCE_TYPE_PTP4L_UMT_SUPPORTED_PARAMETERS = [
    "table_id", "logQueryInterval", "peer_address",
    "L2", "UDPv4", "UDPv6"
]

EXPIRED = "--expired"
SOON_TO_EXPIRY = "--soon_to_expiry"
VALIDITY = "Validity"
NOT_BEFORE = "Not Before"
NOT_AFTER = "Not After"
RESIDUAL_TIME = "Residual Time"
NAMESPACE = "Namespace"
SECRET = "Secret"
RENEWAL = "Renewal"
SECRET_TYPE = "Secret Type"
FILEPATH = "File Path"
AUTOMATIC = "Automatic"
MANUAL = "Manual"
ISSUER = "Issuer"
SUBJECT = "Subject"

# sysinv-vim-mtce definitions
# Host Actions:
HOST_AUDIT_ACTION = 'host-audit'


# OS type
OS_DEBIAN_BULLSEYE = 'bullseye'
OS_DEBIAN_TRIXIE = 'trixie'
