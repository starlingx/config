#!/bin/bash
#
# SPDX-License-Identifier: Apache-2.0
#
# Copyright (C) 2019 Intel Corporation
# Copyright (c) 2021-2026 Wind River Systems, Inc.
#

. /usr/bin/tsconfig

#
# This script is to rotate kubernetes cluster certificates automatically
#

source /etc/platform/openrc

SCRIPT_NAME="kube-cert-rotation"

log_info() {
    logger -t "${SCRIPT_NAME}" -p user.info "$1"
}

log_warn() {
    logger -t "${SCRIPT_NAME}" -p user.warning "$1"
}

log_error() {
    logger -t "${SCRIPT_NAME}" -p user.err "$1"
}

# Check if a Kubernetes upgrade is in progress
# Returns 0 if safe to proceed, 1 if upgrade is in progress or status is unknown.
check_k8s_upgrade_status() {
    local kube_upgrade_status
    local rc
    local retries=3
    local retry_delay=10

    for ((i=1; i<=retries; i++)); do
        kube_upgrade_status=$(system kube-upgrade-show 2>&1)
        rc=$?
        if [ $rc -eq 0 ]; then
            break
        fi
        if [ $i -lt $retries ]; then
            log_warn "system kube-upgrade-show failed (attempt ${i}/${retries}), retrying in ${retry_delay}s..."
            sleep $retry_delay
        fi
    done

    if [ $rc -ne 0 ]; then
        # Cannot determine upgrade status. Err on the side of caution and
        # skip cert rotation — it will be retried by cron the next day.
        log_warn "system kube-upgrade-show failed after ${retries} attempts (rc=${rc})."
        log_warn "Cannot determine kube-upgrade status. Skipping cert rotation to avoid interference."
        return 1
    fi

    if echo "${kube_upgrade_status}" | grep -qi "upgrade is not in progress"; then
        log_info "No Kubernetes upgrade in progress. Proceeding with cert rotation."
        return 0
    fi

    log_info "Kubernetes upgrade is in progress. Certificate rotation will be deferred."
    return 1
}

# Check if the platform is upgraded in progress
# Returns 0 if safe to proceed, 1 if upgrade is in progress or status is unknown.
check_platform_upgrade_status() {
    local platform_upgrade_status
    local rc
    local retries=3
    local retry_delay=10

    for ((i=1; i<=retries; i++)); do
        platform_upgrade_status=$(software deploy show 2>&1)
        rc=$?
        if [ $rc -eq 0 ]; then
            break
        fi
        if [ $i -lt $retries ]; then
            log_warn "software deploy show failed (attempt ${i}/${retries}), retrying in ${retry_delay}s..."
            sleep $retry_delay
        fi
    done

    if [ $rc -ne 0 ]; then
        log_warn "software deploy show failed after ${retries} attempts (rc=${rc})."
        log_warn "Cannot determine platform upgrade status. Skipping cert rotation to avoid interference."
        return 1
    fi

    if echo "${platform_upgrade_status}" | grep -qi "No deploy in progress"; then
        log_info "No platform upgrade in progress. Proceeding with cert rotation."
        return 0
    fi

    log_info "Platform upgrade is in progress. Certificate rotation will be deferred."
    return 1
}

# Number of attempts to check upgrade status (outer loop)
MAX_ATTEMPTS=2
ATTEMPT=0
K8S_UPGRADE_WAITING_TIME=3600
PLATFORM_UPGRADE_WAITING_TIME=7200

# Check for K8S upgrade in progress and wait an hour and recheck.
while ! check_k8s_upgrade_status; do
    ATTEMPT=$((ATTEMPT + 1))
    if [ $ATTEMPT -ge $MAX_ATTEMPTS ]; then
        log_info "Kubernetes upgrade still in progress or status unknown after ${ATTEMPT} attempts. Exiting."
        echo "Kubernetes upgrade is still in progress after $ATTEMPT attempts. Exiting script."
        # Exit here is OK since this will be called via cron next day.
        exit 0
    fi
    log_info "Waiting ${K8S_UPGRADE_WAITING_TIME}s before rechecking kube-upgrade status (attempt ${ATTEMPT}/${MAX_ATTEMPTS})..."
    sleep $K8S_UPGRADE_WAITING_TIME
done

# Check for platform upgrade in progress and wait for two hours and recheck.
while ! check_platform_upgrade_status; do
    ATTEMPT=$((ATTEMPT + 1))
    if [ $ATTEMPT -ge $MAX_ATTEMPTS ]; then
        log_info "Platform upgrade still in progress or status unknown after ${ATTEMPT} attempts. Exiting."
        echo "Platform upgrade is still in progress after $ATTEMPT attempts. Exiting script."
        # Exit here is OK since this will be called via cron next day.
        exit 0
    fi
    log_info "Waiting ${PLATFORM_UPGRADE_WAITING_TIME}s before rechecking platform upgrade status (attempt ${ATTEMPT}/${MAX_ATTEMPTS})..."
    sleep $PLATFORM_UPGRADE_WAITING_TIME
done

# Renew certificates 15 days before expiration
declare -r CUTOFF_DAYS=15
declare -r CUTOFF_DAYS_S=$((${CUTOFF_DAYS}*24*3600))

# Per-member etcd certificate parameters. These must stay in agreement with
# the two other paths that issue a member certificate: the puppet membership
# exec in platform/manifests/etcd.pp and etcd_cert_sans.py. Key size is 4096
# (openssl genpkey below), validity is one year.
declare -r ETCD_MEMBER_KEY_USAGE="digitalSignature, keyEncipherment"
declare -r ETCD_MEMBER_EKU="TLS Web Server Authentication, TLS Web Client Authentication"

# Temporary working directory
TEMP_WORK_DIR="/tmp/kube_cert_rotation"

# Expiration date of k8s certs

# Tries ga command version, failing over to alpha command
kubeadm certs -h &> /dev/null
if [ $? -eq 0 ]; then
    CERT_CMD='certs'
else
    CERT_CMD='alpha certs'
fi

CERT_EXP_DATES=$(kubeadm $CERT_CMD check-expiration)
# After a long period offline all k8s certs may expire and kubeadm command will fail completely
# Here we save the return code so that it can be used later in the time_left_s function
RC_CERT_EXP_DATES=$?
if [ $RC_CERT_EXP_DATES -ne 0 ]; then
    log_warn "Failed to read certificates with 'kubeadm $CERT_CMD check-expiration'. Will assume certs are expired."
fi

# Check if k8s certificate exist. Return 0 for no and 1 for yes.
k8s_cert_exists() {
    echo "${CERT_EXP_DATES}" | grep "^$1 " 1>/dev/null
    return $?
}

# Time left in seconds for a cert
time_left_s() {
    local time_left_s=""
    local exp_date=""
    exp_date=$(echo "${CERT_EXP_DATES}" | grep "^$1 " | grep -oE '[a-zA-Z]{3} [0-3][0-9], [0-9]{4} ([0-1][0-9]|2[0-3]):[0-5][0-9] UTC')
    if [ "x${exp_date}" != "x" ]; then
        exp_date_s=$(date -d "${exp_date}" +%s)
        current_date_s=$(date +%s)
        time_left_s=$((${exp_date_s}-${current_date_s}))
    fi
    echo ${time_left_s}
}

# Retrieve a certificate's valid time by openssl
time_left_s_by_openssl() {
    local time_left_s=""
    local exp_date=""
    exp_date=$(openssl x509 -in "$1" -enddate -noout| awk -F"=" '{print $2}')
    if [ "x${exp_date}" != "x" ]; then
        exp_date_s=$(date -d "${exp_date}" +%s)
        current_date_s=$(date +%s)
        time_left_s=$((${exp_date_s}-${current_date_s}))
    fi
    echo ${time_left_s}
}

# Renew kubernetes certificates
# return value:
# 0: renewed successfully
# 255: no need to renew
# 1: renewal failed
renew_cert() {
    local ret=0
    local time_left_s=""
    local days_left=""

    # A bad return code from kubeadm means we can safely assume all k8s certs have expired
    if [ $RC_CERT_EXP_DATES -ne 0 ]; then
        log_info "Certificate '$1': assumed expired (kubeadm check-expiration failed). Attempting renewal."
        kubeadm $CERT_CMD renew $1
        if [ $? -ne 0 ]; then
            log_error "Certificate '$1': renewal failed."
            ret=1
        else
            log_info "Certificate '$1': renewed successfully."
        fi
        return ${ret}
    fi

    k8s_cert_exists "$1"
    if [ $? -ne 0 ]; then
        log_info "Certificate '$1': not found in 'kubeadm certs check-expiration'. Skipping."
        return ${ret}
    fi

    time_left_s=$(time_left_s "$1")
    if [ "x${time_left_s}" != "x" ]; then
        days_left=$((time_left_s / 86400))
        if [ ${time_left_s} -lt ${CUTOFF_DAYS_S} ]; then
            log_info "Certificate '$1': expires in ${days_left} days (< ${CUTOFF_DAYS} day threshold). Attempting renewal."
            kubeadm $CERT_CMD renew $1
            if [ $? -ne 0 ]; then
                log_error "Certificate '$1': renewal failed."
                ret=1
            else
                log_info "Certificate '$1': renewed successfully."
            fi
        else
            log_info "Certificate '$1': ${days_left} days remaining. No renewal needed."
            ret=255
        fi
    else
        log_error "Certificate '$1': unable to determine expiry date."
        ret=1
    fi
    return ${ret}
}

# Renew certificate using openssl
# return value:
# 0: renewed successfully
# 255: no need to renew
# 1: renewal failed
renew_cert_by_openssl() {
    local ret=0
    local time_left_s=""
    local days_left=""
    if [ ! -f "$1/$2.crt" ]; then
        log_info "Certificate '$2': file $1/$2.crt not found. Skipping."
        return 255
    fi
    time_left_s=$(time_left_s_by_openssl "$1/$2.crt")
    if [ "x${time_left_s}" != "x" ]; then
        days_left=$((time_left_s / 86400))
        if [ ${time_left_s} -lt ${CUTOFF_DAYS_S} ]; then
            log_info "Certificate '$2': expires in ${days_left} days (< ${CUTOFF_DAYS} day threshold). Attempting renewal."
            # Create csr config file
            echo "$3" > "${TEMP_WORK_DIR}/$2_csr.conf"
            if [ $? -ne 0 ]; then
                ret=1
            fi
            # generate private key
            if [ $ret -eq 0 ]; then
                openssl genpkey -out "${TEMP_WORK_DIR}/$2.key" -algorithm RSA -pkeyopt rsa_keygen_bits:4096
                if [ $? -ne 0 ]; then
                    ret=1
                fi
            fi
            # generate CSR
            if [ $ret -eq 0 ]; then
                openssl req -new -key "${TEMP_WORK_DIR}/$2.key" -out "${TEMP_WORK_DIR}/$2.csr" -config "${TEMP_WORK_DIR}/$2_csr.conf"
                if [ $? -ne 0 ]; then
                    ret=1
                fi
            fi
            # generate certificate
            if [ $ret -eq 0 ]; then
                openssl x509 -req -in "${TEMP_WORK_DIR}/$2.csr" -CA /etc/etcd/ca.crt -CAkey /etc/etcd/ca.key -CAcreateserial \
                -out "${TEMP_WORK_DIR}/$2.crt" -days 365 -extensions v3_req -extfile "${TEMP_WORK_DIR}/$2_csr.conf"
                if [ $? -ne 0 ]; then
                    ret=1
                fi
            fi
            # replace the existing cert file
            if [ $ret -eq 0 ]; then
                mv "${TEMP_WORK_DIR}/$2.crt" "$1/$2.crt"
                if [ $? -ne 0 ]; then
                    ret=1
                fi
            fi
            # replace the existing key file
            if [ $ret -eq 0 ]; then
                mv "${TEMP_WORK_DIR}/$2.key" "$1/$2.key"
                if [ $? -ne 0 ]; then
                    ret=1
                fi
            fi
            if [ $ret -eq 0 ]; then
                log_info "Certificate '$2': renewed successfully."
            else
                log_error "Certificate '$2': renewal failed."
            fi
        else
            log_info "Certificate '$2': ${days_left} days remaining. No renewal needed."
            ret=255
        fi
    else
        log_error "Certificate '$2': unable to determine expiry date."
        ret=1
    fi
    return ${ret}
}

get_cluster_host_floating_ip() {
    local floating_ip=""
    floating_ip=$(awk '$2 == "controller-cluster-host" {print $1}' /etc/hosts | head -1)
    if [ -z "${floating_ip}" ]; then
        log_error "not able to read cluster host IP address from /etc/hosts"
        return 1
    fi
    echo "${floating_ip}"
}

# Return a controller's cluster-host unit address by parsing /etc/hosts.
# Falls back to the supplied default if the entry is not found.
# This approach safely works on the standby controller where the DB is unavailable.
get_cluster_host_unit_ip() {
    local hostname=$1
    local fallback=$2
    local ip=""

    ip=$(awk -v host="${hostname}-cluster-host" '$2 == host {print $1}' /etc/hosts | head -1)

    if [ -z "${ip}" ] && [ -n "${fallback}" ]; then
        echo "WARNING: Using fallback IP ${fallback} for ${hostname} (not found in /etc/hosts)" >&2
        ip=${fallback}
    fi
    echo "${ip}"
}

# Stops execution when sourced from other scripts. Only proceeds when called directly.
(return 0 2>/dev/null) && sourced=1 || sourced=0
if [[ "$sourced" -eq "1" ]]; then
    return 0
fi

ERR=0
ERR_REASON=""
RESTART_APISERVER=0
RESTART_CONTROLLER_MANAGER=0
RESTART_SCHEDULER=0
RESTART_SYSINV=0
RESTART_CERT_MON=0
RESTART_DC_CERT_MON=0
RESTART_ETCD=0
RESTART_HAPROXY=0

# Fist check the validity of the Root CAs in /etc/kubernetes/pki/ca.crt and /etc/etcd/ca.crt
# If they are expired the process should not continue
for CA in /etc/kubernetes/pki/ca.crt /etc/etcd/ca.crt;
do
    sudo cat "${CA}" | openssl x509 -checkend 0 >/dev/null
    RC=$?
    if [ ${RC} -eq 1 ]; then
        ERR_REASON="${CA} Root CA is expired. Leaf certificates renewal will not be attempted."
        ERR=1
    fi

    START_DATE_TXT=$(sudo openssl x509 -in "${CA}" -noout -startdate | cut -d= -f2)
    if [ -n "${START_DATE_TXT}" ]; then
        START_DATE=$(date -d "${START_DATE_TXT}" +%s)
        CUR_DATE=$(date +%s)
        if [ -n "${START_DATE}" ] && [ "${CUR_DATE}" -lt "${START_DATE}" ]; then
            ERR_REASON="${CA} Root CA not yet valid. Leaf certificates renewal will not be attempted."
            ERR=1
        fi
    fi
done

# step 1, renew kubernetes certificates
# Renew apiserver certificate
if [ ${ERR} -eq 0 ]; then
    # The extra space in 'apiserver ' is to distinguish other names with apiserver in them.
    renew_cert 'apiserver '
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_APISERVER=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew apiserver certificate."
        ERR=1
    fi
fi
# Renew apiserver kubelet client certificate
if [ ${ERR} -eq 0 ]; then
    renew_cert 'apiserver-kubelet-client'
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_APISERVER=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew apiserver-kubelet-client certificate."
        ERR=1
    fi
fi
# Renew front proxy client certificate
if [ ${ERR} -eq 0 ]; then
    renew_cert 'front-proxy-client'
    if [ $? -eq 1 ]; then
        ERR_REASON="Failed to renew front-proxy-client certificate."
        ERR=1
    fi
fi
# Renew certs in admin.conf
if [ ${ERR} -eq 0 ]; then
    renew_cert 'admin.conf' &&
    python /usr/share/puppet/modules/platform/files/parse_k8s_admin_client_credentials.py --output_file /etc/kubernetes/pki/haproxy_client.pem
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_SYSINV=1
        RESTART_CERT_MON=1
        RESTART_HAPROXY=1
        # dccertmon is only provisioned in DC systems, so there
        # won't be any impacts if it is restarted in AIO as well.
        RESTART_DC_CERT_MON=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew admin.conf certificate."
        ERR=1
    fi
fi
# Renew cert super-admin.conf
if [ ${ERR} -eq 0 ]; then
    renew_cert 'super-admin.conf'
    result=$?
    if [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew super-admin.conf certificate."
        ERR=1
    fi
fi
# Renew certs in controller-manager.conf
if [ ${ERR} -eq 0 ]; then
    renew_cert 'controller-manager.conf'
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_CONTROLLER_MANAGER=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew controller-manager.conf certificate."
        ERR=1
    fi
fi
# Renew certs in scheduler.conf
if [ ${ERR} -eq 0 ]; then
    renew_cert 'scheduler.conf'
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_SCHEDULER=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew scheduler.conf certificate."
        ERR=1
    fi
fi

# Create temporary working directory
if [ ${ERR} -eq 0 ]; then
    mkdir -p ${TEMP_WORK_DIR}
    chmod 0600 ${TEMP_WORK_DIR}
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to create temporary working directory."
        ERR=1
    fi
fi

# Get cluster host floating IP address
if [ ${ERR} -eq 0 ]; then
    floating_ip=$(get_cluster_host_floating_ip)
    if [ $? -ne 0 ]; then
        ERR_REASON="Not able to read cluster host IP address from /etc/hosts."
        ERR=1
    fi
fi

# Resolve cluster-host unit addresses for etcd certificate SANs
if [ ${ERR} -eq 0 ]; then
    fallback_0=$(python3 -c "import ipaddress; \
        print(ipaddress.ip_address('${floating_ip}') + 1)" 2>/dev/null)
    fallback_1=$(python3 -c "import ipaddress; \
        print(ipaddress.ip_address('${floating_ip}') + 2)" 2>/dev/null)
    controller_0_ip=$(get_cluster_host_unit_ip "controller-0" "${fallback_0}")
    controller_1_ip=$(get_cluster_host_unit_ip "controller-1" "${fallback_1}")
    if [ "x${controller_0_ip}" == "x" ] || [ "x${controller_1_ip}" == "x" ]; then
        ERR_REASON="Failed to derive cluster host unit IP addresses for etcd SANs."
        ERR=1
    else
        echo "INFO: etcd cert SANs: floating=${floating_ip}, ctrl-0=${controller_0_ip}, ctrl-1=${controller_1_ip}, loopback=127.0.0.1/::1"
    fi
fi

# Renew apiserver-etcd-client certificate
if [ ${ERR} -eq 0 ]; then
    config="
    [req]
    prompt = no
    x509_extensions = v3_req
    distinguished_name = dn
    [dn]
    CN = apiserver-etcd-client
    [v3_req]
    keyUsage = critical, Digital Signature, Key Encipherment
    extendedKeyUsage = TLS Web Server Authentication, TLS Web Client Authentication
    subjectAltName = @alt_names
    [alt_names]
    IP.1 = ${floating_ip}
    IP.2 = ${controller_0_ip}
    IP.3 = ${controller_1_ip}
    IP.4 = 127.0.0.1
    IP.5 = ::1
    "
    renew_cert_by_openssl "/etc/kubernetes/pki" "apiserver-etcd-client" "${config}"
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_APISERVER=1
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew apiserver-etcd-client certificate."
        ERR=1
    fi
fi
# Renew etcd-server certificate
# Peers are checked against the IP SANs by source address, which is the
# floating or the unit address depending on the layout: name both.
if [ ${ERR} -eq 0 ]; then
    config="
    [req]
    prompt = no
    x509_extensions = v3_req
    distinguished_name = dn
    [dn]
    CN = controller
    [v3_req]
    keyUsage = critical, Digital Signature, Key Encipherment
    extendedKeyUsage = TLS Web Server Authentication, TLS Web Client Authentication
    subjectAltName = @alt_names
    [alt_names]
    IP.1 = ${floating_ip}
    IP.2 = ${controller_0_ip}
    IP.3 = ${controller_1_ip}
    IP.4 = 127.0.0.1
    IP.5 = ::1
    "
    renew_cert_by_openssl "/etc/etcd" "etcd-server" "${config}"
    result=$?
    if [ ${result} -eq 0 ]; then
        RESTART_ETCD=1
        # Update the cert and key shared with standby controller
        if [ -d ${CONFIG_PATH}/etcd ]; then
            cp "/etc/etcd/etcd-server.crt" ${CONFIG_PATH}/etcd
            cp "/etc/etcd/etcd-server.key" ${CONFIG_PATH}/etcd
        fi
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew etcd-server certificate."
        ERR=1
    fi
fi

# Renew this controller's own fixed etcd member certificate.
#
# Each host renews only its own member's material. Renewal already runs on
# whichever controller holds the alarm, and the fixed members are per-host, so
# there is nothing to renew for the peer -- it renews its own.
#
# Note the deliberate absence of a copy into ${CONFIG_PATH}/etcd. The floating
# certificate above is shared with the standby because the floating member can
# run on either controller; a fixed member's key must never leave the host it
# belongs to, which is the property that makes per-member certificates worth
# having in the first place.
if [ ${ERR} -eq 0 ]; then
    # The member is named after the controller's unit number, which is the
    # hostname suffix: controller-2 runs fixed-2 on multiplex.
    local_fixed_name="fixed-$(hostname | sed -n 's/^controller-\([0-9]\+\)$/\1/p')"
    if [ "${local_fixed_name}" == "fixed-" ]; then
        local_fixed_name="fixed-1"
    fi

    local_fixed_cert="/etc/etcd/etcd-${local_fixed_name}.crt"
    if [ -f "${local_fixed_cert}" ]; then
        # Without an /etc/hosts entry, use the peer address the member
        # advertises; the certificate's first SAN may be the floating address.
        local_fixed_ip=$(get_cluster_host_unit_ip "$(hostname)" "")
        if [ "x${local_fixed_ip}" == "x" ]; then
            local_fixed_ip=$(
                . /etc/default/etcd-fixed 2>/dev/null || exit 0
                url=${ETCD_INITIAL_ADVERTISE_PEER_URLS%%,*}
                url=${url#*://}
                url=${url%:*}
                url=${url#[}
                echo "${url%]}")
            log_info "No $(hostname)-cluster-host entry in /etc/hosts; renewing ${local_fixed_name} for ${local_fixed_ip} from /etc/default/etcd-fixed."
        fi
        if [ "x${local_fixed_ip}" == "x" ]; then
            ERR_REASON="Failed to find the cluster-host address for ${local_fixed_name}."
            ERR=1
        fi
    fi

    if [ ${ERR} -eq 0 ] && [ -f "${local_fixed_cert}" ]; then
        # The floating address is left out when it is the unit address, as
        # the puppet issuer does.
        if [ "${floating_ip}" == "${local_fixed_ip}" ]; then
            member_alt_names="IP.1 = ${local_fixed_ip}
        IP.2 = 127.0.0.1
        IP.3 = ::1"
        else
            member_alt_names="IP.1 = ${local_fixed_ip}
        IP.2 = ${floating_ip}
        IP.3 = 127.0.0.1
        IP.4 = ::1"
        fi
        config="
        [req]
        prompt = no
        x509_extensions = v3_req
        distinguished_name = dn
        [dn]
        CN = ${local_fixed_name}
        [v3_req]
        keyUsage = ${ETCD_MEMBER_KEY_USAGE}
        extendedKeyUsage = ${ETCD_MEMBER_EKU}
        subjectAltName = @alt_names
        [alt_names]
        ${member_alt_names}
        "
        renew_cert_by_openssl "/etc/etcd" "etcd-${local_fixed_name}" "${config}"
        result=$?
        if [ ${result} -eq 0 ]; then
            RESTART_ETCD=1
        elif [ ${result} -eq 1 ]; then
            ERR_REASON="Failed to renew etcd-${local_fixed_name} certificate."
            ERR=1
        fi
    else
        echo "INFO: no per-member certificate at /etc/etcd/etcd-${local_fixed_name}.crt, skipping"
    fi
fi
# Renew etcd-client certificate
if [ ${ERR} -eq 0 ]; then
    config="
    [req]
    prompt = no
    x509_extensions = v3_req
    distinguished_name = dn
    [dn]
    CN = root
    [v3_req]
    keyUsage = critical, Digital Signature, Key Encipherment
    extendedKeyUsage = TLS Web Server Authentication, TLS Web Client Authentication
    subjectAltName = @alt_names
    [alt_names]
    DNS.1 = root
    "
    renew_cert_by_openssl "/etc/etcd" "etcd-client" "${config}"
    result=$?
    if [ ${result} -eq 0 ]; then
        # Update the cert and key shared with standby controller
        if [ -d ${CONFIG_PATH}/etcd ]; then
            cp "/etc/etcd/etcd-client.crt" ${CONFIG_PATH}/etcd
            cp "/etc/etcd/etcd-client.key" ${CONFIG_PATH}/etcd
        fi
    elif [ ${result} -eq 1 ]; then
        ERR_REASON="Failed to renew etcd-client certificate."
        ERR=1
    fi
fi

# Remove temporary working directory
rm -rf ${TEMP_WORK_DIR}

# step 2, restart affected kubernetes components and system services
# Restart apiserver
if [ ${RESTART_APISERVER} -eq 1 ]; then
    crictl ps | awk '/kube-apiserver/{print$1}' | xargs -r crictl stop > /dev/null
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart kube-apiserver."
        ERR=2
    fi
fi
# Restart controller-manager
if [ ${RESTART_CONTROLLER_MANAGER} -eq 1 ]; then
    crictl ps | awk '/kube-controller-manager/{print$1}' | xargs -r crictl stop > /dev/null
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart kube-controller-manager."
        ERR=2
    fi
fi
# Restart scheduler
if [ ${RESTART_SCHEDULER} -eq 1 ]; then
    crictl ps | awk '/kube-scheduler/{print$1}' | xargs -r crictl stop > /dev/null
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart kube-scheduler."
        ERR=2
    fi
fi
# Restart sysinv services, both conductor and api, since both are using
# credentials from admin.conf. Command sm-restart-safe only restarts
# sysinv-conductor. Command sm-restart will restart sysinv-conductor
# and its dependencies, meaning all sysinv services.
if [ ${RESTART_SYSINV} -eq 1 ]; then
    sm-restart service sysinv-conductor
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart sysinv-conductor service."
        ERR=2
    fi
fi
# Restart cert-mon since it's using credentials from admin.conf
if [ ${RESTART_CERT_MON} -eq 1 ]; then
    sm-restart-safe service cert-mon
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart cert-mon service."
        ERR=2
    fi
fi
# Restart dccert-mon since it's using credentials from admin.conf
if [ ${RESTART_DC_CERT_MON} -eq 1 ]; then
    sm-restart-safe service dccertmon
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart dccertmon service."
        ERR=2
    fi
fi
# Restart etcd server
if [ ${RESTART_ETCD} -eq 1 ]; then
    sm-restart-safe service etcd
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart etcd service."
        ERR=2
    fi
fi
# Restart haproxy
if [ ${RESTART_HAPROXY} -eq 1 ]; then
    sm-restart-safe service haproxy
    if [ $? -ne 0 ]; then
        ERR_REASON="Failed to restart haproxy service."
        ERR=2
    fi
fi

if [ ${ERR} -eq 2 ]; then
    # Notify admin to lock and unlock this master node if restart k8s components failed
    log_error "Certificate rotation completed with service restart failures. Reason: ${ERR_REASON}"
    /usr/local/bin/fmClientCli -c "### ###250.003###set###host###host=${HOSTNAME}### ###major###Kubernetes certificates have been renewed but not all services have been updated.###operational-violation### ###Lock and unlock the host to update services with new certificates (Manually renew kubernetes certificates first if renewal failed). Reason: ${ERR_REASON}### ### ###"
elif [ ${ERR} -eq 1 ]; then
    # Notify admin to renew kube cert manually and restart services by lock/unlock if cert renew or config failed
    log_error "Certificate rotation failed. Reason: ${ERR_REASON}"
    /usr/local/bin/fmClientCli -c "### ###250.003###set###host###host=${HOSTNAME}### ###major###Kubernetes certificates renewal failed.###operational-violation### ###Lock and unlock the host to update services with new certificates (Manually renew kubernetes certificates first if renewal failed). Reason: ${ERR_REASON}### ### ###"
else
    # Clear the alarm if cert rotation completed
    # Check if alarm exist first before deleting. fmClientCli -A returns 0 when found and 255 when not found
    /usr/local/bin/fmClientCli -A "250.003" &> /dev/null
    if [ $? -eq 0 ]; then
        /usr/local/bin/fmClientCli -d "###250.003###host=${HOSTNAME}###"
    fi
    if [ ${RESTART_APISERVER} -eq 1 ] || [ ${RESTART_CONTROLLER_MANAGER} -eq 1 ] || \
       [ ${RESTART_SCHEDULER} -eq 1 ] || [ ${RESTART_SYSINV} -eq 1 ] || \
       [ ${RESTART_ETCD} -eq 1 ] || [ ${RESTART_HAPROXY} -eq 1 ]; then
        log_info "Certificate rotation completed successfully. Certificates were renewed and services restarted."
    else
        log_info "All certificates are up to date. No renewal required."
    fi
fi
