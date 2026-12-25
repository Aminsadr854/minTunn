#!/usr/bin/env bash
# mintunn-kernel: brings tunnel interfaces up and down from the env files written by
# `mintunn` (/etc/mintunn/tunnels/<name>.env). Called by the systemd units
# mintunn@<name>.service and mintunn-engine@<name>.service; not meant to be run by hand
# except for `optimize` and `doctor`.
set -euo pipefail

CT_DIR="${CT_DIR:-/etc/mintunn}"
CT_TUNNELS_DIR="${CT_DIR}/tunnels"
CT_TRAFFIC_DIR="${CT_TRAFFIC_DIR:-${CT_DIR}/traffic}"
CT_SYSFS="${CT_SYSFS:-/sys}"
CT_L4_DIR="${CT_L4_DIR:-/run/mintunn/l4}"
CT_BOOT_ID="${CT_BOOT_ID:-/proc/sys/kernel/random/boot_id}"
CT_SYSCTL="${CT_SYSCTL:-/etc/sysctl.d/99-mintunn.conf}"

log() { echo "mintunn-kernel: $*"; }
die() { echo "mintunn-kernel: error: $*" >&2; exit 1; }

CLEANUP_FILES=()
cleanup_tmp() {
    local f
    for f in ${CLEANUP_FILES[@]+"${CLEANUP_FILES[@]}"}; do
        rm -f -- "${f}" 2>/dev/null || true
    done
}
trap cleanup_tmp EXIT

# Parse an allowlisted KEY="value" tunnel env file literally without bash
# sourcing, parameter expansion, or command substitution.
parse_env_file() {
    local f="$1" line key val
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line%$'\r'}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        [[ "${line}" == *=* ]] || die "malformed line in ${f}"
        key="${line%%=*}"
        val="${line#*=}"
        if [[ "${val}" == \"*\" && "${#val}" -ge 2 ]]; then
            val="${val:1:${#val}-2}"
        elif [[ "${val}" == \'*\' && "${#val}" -ge 2 ]]; then
            val="${val:1:${#val}-2}"
        fi
        case "${key}" in
            NAME|INDEX|DEV|ROLE|KIND|LOCAL_IP|REMOTE_IP|MULTIPATH|\
            TUN_LOCAL4|TUN_REMOTE4|CARRIER_LOCAL6|CARRIER_REMOTE6|\
            PORT|MTU|SECRET|GRE_KEY|VNI|TUNNEL_ID|LANES|RATE_MBIT|PADDING|\
            REVERSE|CARRIER|DIRECT_L4|NO_INTERFACE|SEND_REAL_CLIENT_IP|\
            PROFILE|FORWARDS|FEC_MODE|SNI|\
            STREAM_TLS|STREAM_PIN|STREAM_PADDING|STREAM_JITTER_MS|STREAM_EDGE|\
            QUIC_OBFUSCATE|QUIC_CONGESTION|FAKETCP_HANDSHAKE|FAKETCP_RST_GUARD|\
            WG_PRIVATE|WG_PEER_PUBLIC|\
            IPSEC_SPI_OUT|IPSEC_KEY_OUT|IPSEC_SPI_IN|IPSEC_KEY_IN)
                printf -v "${key}" '%s' "${val}"
                ;;
            *)
                die "unknown key '${key}' in ${f}"
                ;;
        esac
    done < "${f}"
}

load_env() {
    local name="$1"
    [[ "${name}" =~ ^[a-z0-9][a-z0-9-]{0,9}$ ]] || die "invalid tunnel name '${name}'"
    local f="${CT_TUNNELS_DIR}/${name}.env"
    [[ -f "${f}" ]] || die "missing ${f}"
    NAME="" DEV="" KIND="" ROLE="" LOCAL_IP="" REMOTE_IP="" MTU=""
    TUN_LOCAL4="" TUN_REMOTE4="" CARRIER_LOCAL6="" CARRIER_REMOTE6=""
    INDEX="" PORT="" LANES="" GRE_KEY="" VNI="" TUNNEL_ID="" RATE_MBIT=""
    REVERSE="" CARRIER="" NO_INTERFACE="" PROFILE="" FORWARDS=""
    WG_PRIVATE="" WG_PEER_PUBLIC=""
    IPSEC_SPI_OUT="" IPSEC_KEY_OUT="" IPSEC_SPI_IN="" IPSEC_KEY_IN=""
    parse_env_file "${f}"
    : "${NAME:?}" "${DEV:?}" "${KIND:?}" "${ROLE:?}" "${LOCAL_IP:?}" "${REMOTE_IP:?}" "${MTU:?}"
    INDEX="${INDEX:-1}" PORT="${PORT:-0}" LANES="${LANES:-1}" GRE_KEY="${GRE_KEY:-0}" RATE_MBIT="${RATE_MBIT:-0}"
    VNI="${VNI:-0}" TUNNEL_ID="${TUNNEL_ID:-0}"
    REVERSE="${REVERSE:-0}" CARRIER="${CARRIER:-0}" NO_INTERFACE="${NO_INTERFACE:-0}" PROFILE="${PROFILE:-eco}" FORWARDS="${FORWARDS:-}"
    [[ "${INDEX}" =~ ^[0-9]+$ && "${PORT}" =~ ^[0-9]+$ && "${MTU}" =~ ^[0-9]+$ && "${LANES}" =~ ^[0-9]+$ && "${GRE_KEY}" =~ ^[0-9]+$ && "${RATE_MBIT}" =~ ^[0-9]+$ && "${VNI}" =~ ^[0-9]+$ && "${TUNNEL_ID}" =~ ^[0-9]+$ ]] \
        || die "invalid numeric field in ${f}"
}

# Compute inner carrier tunnel addresses and unique per-tunnel ports from INDEX.
# Called by BOTH cmd_up and cmd_down so IPsec XFRM states/policies, FOU ports,
# and UDP firewall rules always target the exact same inner endpoints/ports.
CARRIER_TUN=0
apply_carrier_overrides() {
    CARRIER_TUN=0
    [[ "${REVERSE}" == "1" || "${CARRIER}" == "1" ]] || return 0
    case "${KIND}" in
        6to4|6to4-gre|sit|ipip|gue-ipip|gre|xgre|xgre-ip|fou-gre|ecmp-lanes|xfrm-ipsec|gretap|vxlan|geneve|l2tpv3|bareudp)
            local rev_local="172.31.${INDEX}.1" rev_remote="172.31.${INDEX}.2"
            [[ "${ROLE}" == "kharej" ]] && { rev_local="172.31.${INDEX}.2"; rev_remote="172.31.${INDEX}.1"; }
            CARRIER_TUN=1
            LOCAL_IP="${rev_local}"
            REMOTE_IP="${rev_remote}"
            case "${KIND}" in
                vxlan)    PORT=$(( 4789 + INDEX )) ;;
                geneve)   PORT=$(( 6081 + INDEX )) ;;
                fou-gre)  PORT=$(( 5500 + INDEX )) ;;
                gue-ipip) PORT=$(( 5800 + INDEX )) ;;
                bareudp)  PORT=$(( 6600 + INDEX )) ;;
                *)        PORT=0 ;;
            esac
            ;;
    esac
}

profile_txq() {
    case "${PROFILE:-eco}" in
        eco)   echo 4000 ;;
        hyper) echo 20000 ;;
        *)     echo 10000 ;;
    esac
}

# Wait for the xtables lock rather than losing rules during concurrent updates.
iptables()  { command iptables -w 10 "$@"; }
ip6tables() { command ip6tables -w 10 "$@"; }

modload() { local m; for m in "$@"; do modprobe "${m}" 2>/dev/null || true; done; }

# Interfaces of this tunnel: the main device plus ECMP lanes.
lane_devs() {
    local i
    echo "${DEV}"
    for ((i = 1; i < LANES; i++)); do echo "${DEV}.${i}"; done
}

key_args() {
    if [[ "${GRE_KEY}" -gt 0 ]]; then echo "key $(( GRE_KEY + $1 ))"; fi
}

# FOU / GUE wrapping for kernel IPv4 tunnels when PORT > 0.
fou_args() {
    local ipproto="$1"
    [[ "${PORT}" -gt 0 ]] || return 0
    modload fou
    if [[ "${ipproto}" == "gue" ]]; then
        ip fou add port "${PORT}" gue 2>/dev/null || true
        echo "encap gue encap-sport auto encap-dport ${PORT}"
    else
        ip fou add port "${PORT}" ipproto "${ipproto}" 2>/dev/null || true
        echo "encap fou encap-sport auto encap-dport ${PORT}"
    fi
}

uses_fou() {
    case "${KIND}" in
        6to4|6to4-gre|sit|ipip|gre|xgre|xgre-ip|fou-gre|ecmp-lanes|xfrm-ipsec|gretap|gue-ipip) return 0 ;;
    esac
    return 1
}

# Layer-4 and zero-interface transports: mintunn-engine listens and forwards by
# itself, with no network interface, routes or firewall rules here.
is_l4() {
    [[ "${NO_INTERFACE:-0}" == "1" ]] && return 0
    case "${KIND}" in
        tcp|tcpmux|pck|ws|wsmux|wss|wssmux|udp|udpmux|game-kcp|quic-datagram) return 0 ;;
    esac
    return 1
}

fw_comment() { echo "mintunn:${NAME}"; }

# Restrict a kernel UDP encap port (vxlan, bareudp) to traffic from REMOTE_IP only.
restrict_udp_port() {
    local port="$1" label="$2"
    if [[ "${REMOTE_IP}" == *:* ]]; then
        if type -P ip6tables >/dev/null 2>&1; then
            ip6tables -I INPUT -p udp --dport "${port}" ! -s "${REMOTE_IP}/128" \
                -m comment --comment "$(fw_comment)" -j DROP ||
                die "failed to restrict ${label} port ${port} to ${REMOTE_IP}"
        else
            log "ip6tables not found: ${label} port ${port} accepts packets from any IPv6 address"
        fi
    else
        if type -P iptables >/dev/null 2>&1; then
            iptables -I INPUT -p udp --dport "${port}" ! -s "${REMOTE_IP}/32" \
                -m comment --comment "$(fw_comment)" -j DROP ||
                die "failed to restrict ${label} port ${port} to ${REMOTE_IP}"
        else
            log "iptables not found: ${label} port ${port} accepts packets from any address"
        fi
    fi
}

# Remove every iptables/ip6tables rule tagged with this tunnel's comment.
fw_clear() {
    local fw_tool table rule tag failed=0
    local -a rule_args=()
    tag="$(fw_comment)"
    for fw_tool in iptables ip6tables; do
        type -P "${fw_tool}" >/dev/null 2>&1 || continue
        for table in raw filter nat mangle; do
            while IFS= read -r rule; do
                [[ -n "${rule}" ]] || continue
                rule="${rule//\"/}" # newer iptables quotes comments; ours contain no spaces
                rule="${rule/#-A /-D }"
                IFS=' ' read -r -a rule_args <<< "${rule}"
                "${fw_tool}" -t "${table}" "${rule_args[@]}" 2>/dev/null || failed=1
            done < <("${fw_tool}" -t "${table}" -S 2>/dev/null | grep -E -- "--comment \"?${tag}\"?( |$)" || true)
        done
    done
    [[ "${failed}" -eq 0 ]] || die "failed to remove firewall rules for ${NAME}"
}

fw_apply() {
    local has_v4=0 has_v6=0
    type -P iptables  >/dev/null 2>&1 && has_v4=1
    type -P ip6tables >/dev/null 2>&1 && has_v6=1
    if [[ "${has_v4}" -eq 0 ]]; then
        [[ -z "${FORWARDS}" ]] || die "iptables is required to apply port forwards"
        log "iptables not found: skipping IPv4 MSS clamp"
    fi
    local tag d entry src dst p
    local -a fwd_list=()
    tag="$(fw_comment)"
    if [[ "${has_v4}" -eq 1 && "${LOCAL_IP}" != *:* && "${REMOTE_IP}" != *:* && "${REMOTE_IP}" != "0.0.0.0" ]]; then
        # Skip conntrack only for the raw tunnel protocols. Untracking every packet of the
        # peer would also untrack SSH, the TCP carrier and UDP replies, which a stateful
        # firewall (ufw, firewalld) then drops as not ESTABLISHED.
        for p in 4 41 47 50 97 115; do
            iptables -t raw -A PREROUTING -s "${REMOTE_IP}/32" -p "${p}" -m comment --comment "${tag}" -j CT --notrack 2>/dev/null || true
            iptables -t raw -A OUTPUT -d "${REMOTE_IP}/32" -p "${p}" -m comment --comment "${tag}" -j CT --notrack 2>/dev/null || true
        done
    fi
    while IFS= read -r d; do
        if [[ "${has_v4}" -eq 1 ]]; then
            iptables -t mangle -A FORWARD -o "${d}" -p tcp --tcp-flags SYN,RST SYN \
                -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu
            iptables -t mangle -A FORWARD -i "${d}" -p tcp --tcp-flags SYN,RST SYN \
                -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu
        fi
        if [[ "${has_v6}" -eq 1 ]]; then
            ip6tables -t mangle -A FORWARD -o "${d}" -p tcp --tcp-flags SYN,RST SYN \
                -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
            ip6tables -t mangle -A FORWARD -i "${d}" -p tcp --tcp-flags SYN,RST SYN \
                -m comment --comment "${tag}" -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
        fi
    done < <(lane_devs)

    [[ "${has_v4}" -eq 1 && "${ROLE}" == "iran" && -n "${FORWARDS}" && -n "${TUN_REMOTE4:-}" ]] || return 0
    sysctl -qw net.ipv4.ip_forward=1
    IFS=' ' read -r -a fwd_list <<< "${FORWARDS}"
    for entry in "${fwd_list[@]}"; do
        [[ -n "${entry}" ]] || continue
        src="${entry%%=*}"
        dst="${entry#*=}"
        for p in tcp udp; do
            iptables -t nat -A PREROUTING -p "${p}" --dport "${src}" -m addrtype --dst-type LOCAL \
                -m comment --comment "${tag}" -j DNAT --to-destination "${TUN_REMOTE4}:${dst}"
        done
    done
    iptables -t nat -A POSTROUTING -d "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j SNAT --to-source "${TUN_LOCAL4}"
    iptables -I FORWARD -d "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j ACCEPT
    iptables -I FORWARD -s "${TUN_REMOTE4}/32" -m comment --comment "${tag}" -j ACCEPT
}

tune_dev() {
    local d="$1" cpus mask q txq
    txq="$(profile_txq)"
    ip link set dev "${d}" mtu "${MTU}" txqueuelen "${txq}" up
    sysctl -qw "net.ipv4.conf.${d//./\/}.rp_filter=2" 2>/dev/null || true
    if [[ "${RATE_MBIT}" -gt 0 ]]; then
        local rate="${RATE_MBIT}" burst
        [[ "${LANES}" -gt 1 ]] && rate=$(( (RATE_MBIT + LANES - 1) / LANES ))
        burst=$(( rate > 64 ? rate * 16 : 1024 ))
        tc qdisc replace dev "${d}" root tbf rate "${rate}mbit" burst "${burst}kbit" latency 50ms
    else
        tc qdisc del dev "${d}" root 2>/dev/null || true
    fi
    # Spread decapsulated/encapsulated packets over CPUs (RPS/XPS); masks above 32 CPUs need comma groups, so cap it.
    cpus="$(nproc 2>/dev/null || echo 1)"
    [[ "${cpus}" -gt 32 ]] && cpus=32
    mask="$(printf '%x' $(( (1 << cpus) - 1 )))"
    for q in /sys/class/net/"${d}"/queues/rx-*/rps_cpus /sys/class/net/"${d}"/queues/tx-*/xps_cpus; do
        if [[ -w "${q}" ]]; then echo "${mask}" > "${q}" 2>/dev/null || true; fi
    done
    tune_underlay "${mask}"
}

# Kernel tunnels are decapsulated in the softirq of the network card that
# receives them. A VPS card often has one queue, so every tunnel packet lands on
# one CPU. RPS on that card spreads them; a card with its own RPS mask is left alone.
tune_underlay() {
    local mask="$1" u q
    [[ "${mask}" == "1" || "${REMOTE_IP}" == *:* || "${REMOTE_IP}" == "0.0.0.0" ]] && return 0
    u="$(ip -4 route get "${REMOTE_IP}" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1 || true)"
    [[ -n "${u}" && -d /sys/class/net/"${u}"/queues ]] || return 0
    for q in /sys/class/net/"${u}"/queues/rx-*/rps_cpus; do
        if [[ -w "${q}" ]] && [[ "$(tr -d '0,\n' < "${q}")" == "" ]]; then echo "${mask}" > "${q}" 2>/dev/null || true; fi
    done
}

addr4() { ip addr add "${TUN_LOCAL4}" peer "${TUN_REMOTE4}/32" dev "$1"; }

ipsec_up() {
    local reqid_out="${IPSEC_SPI_OUT}" reqid_in="${IPSEC_SPI_IN}" pfx=32
    [[ "${LOCAL_IP}" == *:* || "${REMOTE_IP}" == *:* ]] && pfx=128
    ipsec_down
    ip xfrm state add src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp spi "${IPSEC_SPI_OUT}" reqid "${reqid_out}" \
        mode transport aead 'rfc4106(gcm(aes))' "${IPSEC_KEY_OUT}" 128 replay-window 1024
    ip xfrm state add src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp spi "${IPSEC_SPI_IN}" reqid "${reqid_in}" \
        mode transport aead 'rfc4106(gcm(aes))' "${IPSEC_KEY_IN}" 128 replay-window 1024
    # Only GRE between the two servers is encrypted; SSH and everything else stay untouched.
    ip xfrm policy add src "${LOCAL_IP}/${pfx}" dst "${REMOTE_IP}/${pfx}" proto gre dir out \
        tmpl src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp reqid "${reqid_out}" mode transport
    ip xfrm policy add src "${REMOTE_IP}/${pfx}" dst "${LOCAL_IP}/${pfx}" proto gre dir in \
        tmpl src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp reqid "${reqid_in}" mode transport
}

ipsec_down() {
    [[ -n "${IPSEC_SPI_OUT:-}" ]] || return 0
    local pfx=32
    [[ "${LOCAL_IP}" == *:* || "${REMOTE_IP}" == *:* ]] && pfx=128
    ip xfrm policy delete src "${LOCAL_IP}/${pfx}" dst "${REMOTE_IP}/${pfx}" proto gre dir out 2>/dev/null || true
    ip xfrm policy delete src "${REMOTE_IP}/${pfx}" dst "${LOCAL_IP}/${pfx}" proto gre dir in 2>/dev/null || true
    ip xfrm state delete src "${LOCAL_IP}" dst "${REMOTE_IP}" proto esp spi "${IPSEC_SPI_OUT}" 2>/dev/null || true
    ip xfrm state delete src "${REMOTE_IP}" dst "${LOCAL_IP}" proto esp spi "${IPSEC_SPI_IN}" 2>/dev/null || true
}

links_down() {
    local i
    ip link del "${DEV}" 2>/dev/null || true
    ip link del "${DEV}-r" 2>/dev/null || true
    ip link del "${DEV}-x" 2>/dev/null || true
    for ((i = 1; i <= 16; i++)); do
        ip link del "${DEV}.${i}" 2>/dev/null || true
        ip link del "${DEV}-x.${i}" 2>/dev/null || true
    done
    ip link del "${DEV}-6" 2>/dev/null || true
    if [[ "${PORT:-0}" -gt 0 ]] && uses_fou; then
        ip fou del port "${PORT}" 2>/dev/null || true
    fi
    ip route del "${TUN_REMOTE4:-0.0.0.0}/32" proto 77 2>/dev/null || true
    if [[ "${KIND}" == "l2tpv3" ]]; then
        ip l2tp del session tunnel_id "${TUNNEL_ID}" session_id "${TUNNEL_ID}" 2>/dev/null || true
        ip l2tp del tunnel tunnel_id "${TUNNEL_ID}" 2>/dev/null || true
    fi
}

# GRE-family devices, with optional FOU and ECMP lanes.
gre_up() {
    local ktype="$1" fou="" i d nexthops=() extra=()
    [[ "${ktype}" == "gre" || "${ktype}" == "gretap" ]] && fou="$(fou_args 47)"
    if [[ "${KIND}" == "xgre" ]]; then
        extra=(ignore-df nopmtudisc)
    fi
    for ((i = 0; i < LANES; i++)); do
        d="${DEV}"
        [[ "${i}" -gt 0 ]] && d="${DEV}.${i}"
        # shellcheck disable=SC2046,SC2086
        ip link add name "${d}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 "${extra[@]}" $(key_args "${i}") ${fou} ||
            ip link add name "${d}" type "${ktype}" local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 $(key_args "${i}") ${fou}
        tune_dev "${d}"
        if [[ "${LANES}" -gt 1 ]]; then
            ip addr add "${TUN_LOCAL4}/32" dev "${d}"
            nexthops+=(nexthop dev "${d}" weight 1)
        else
            addr4 "${d}"
        fi
    done
    if [[ "${LANES}" -gt 1 ]]; then
        sysctl -qw net.ipv4.fib_multipath_hash_policy=1 || true
        ip route replace "${TUN_REMOTE4}/32" proto 77 src "${TUN_LOCAL4}" "${nexthops[@]}"
    fi
}

xgre_ip_up() {
    local fou="" i xd d nexthops=() x_local="172.30.${INDEX}.1" x_remote="172.30.${INDEX}.2"
    [[ "${ROLE}" == "kharej" ]] && { x_local="172.30.${INDEX}.2"; x_remote="172.30.${INDEX}.1"; }
    fou="$(fou_args 47)"
    for ((i = 0; i < LANES; i++)); do
        xd="${DEV}-x"
        [[ "${i}" -gt 0 ]] && xd="${DEV}-x.${i}"
        # shellcheck disable=SC2046,SC2086
        ip link add name "${xd}" type gre local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ignore-df nopmtudisc $(key_args "${i}") ${fou} ||
            ip link add name "${xd}" type gre local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 $(key_args "${i}") ${fou}
        ip link set dev "${xd}" mtu $(( MTU + 20 )) txqueuelen "$(profile_txq)" up
        if [[ "${LANES}" -gt 1 ]]; then
            ip addr add "${x_local}/32" dev "${xd}"
            nexthops+=(nexthop dev "${xd}" weight 1)
        else
            ip addr add "${x_local}" peer "${x_remote}/32" dev "${xd}"
        fi
    done
    if [[ "${LANES}" -gt 1 ]]; then
        sysctl -qw net.ipv4.fib_multipath_hash_policy=1 || true
        ip route replace "${x_remote}/32" proto 77 src "${x_local}" "${nexthops[@]}"
    fi
    ip link add name "${DEV}" type ipip local "${x_local}" remote "${x_remote}" ttl 255
    tune_dev "${DEV}"
    addr4 "${DEV}"
}

cmd_up() {
    load_env "$1"
    if is_l4; then
        links_down
        fw_clear
        log "${NAME} (${KIND}) is served by mintunn-engine on port ${PORT}"
        return 0
    fi
    # Fail before deleting a working interface or its firewall rules.
    if [[ "$KIND" == wireguard ]]; then
        command -v wg >/dev/null 2>&1 || die "wireguard-tools is not installed; run: apt-get update && apt-get install -y wireguard-tools"
    fi
    apply_carrier_overrides
    links_down
    ipsec_down
    fw_clear
    modload ip_gre ip6_gre ipip sit ip6_tunnel tun
    if [[ "${CARRIER_TUN}" == "1" ]]; then
        ip tuntap add dev "${DEV}-r" mode tun multi_queue 2>/dev/null || ip tuntap add dev "${DEV}-r" mode tun
        ip link set dev "${DEV}-r" mtu 9000 txqueuelen "$(profile_txq)" up
        ip addr add "${LOCAL_IP}" peer "${REMOTE_IP}/32" dev "${DEV}-r"
    fi
    local fou
    case "${KIND}" in
        6to4|6to4-gre)
            fou="$(fou_args 41)"
            # shellcheck disable=SC2086
            ip link add name "${DEV}-6" type sit local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            ip link set "${DEV}-6" mtu $(( MTU + 40 )) up
            ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}-6"
            if [[ "${KIND}" == "6to4" ]]; then
                ip -6 tunnel add "${DEV}" mode ipip6 local "${CARRIER_LOCAL6}" remote "${CARRIER_REMOTE6}" dev "${DEV}-6" encaplimit none
            else
                ip link add name "${DEV}" type ip6gre local "${CARRIER_LOCAL6}" remote "${CARRIER_REMOTE6}"
            fi
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        sit)
            fou="$(fou_args 41)"
            # shellcheck disable=SC2086
            ip link add name "${DEV}" type sit local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            tune_dev "${DEV}"; ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}"
            ;;
        ipip|gue-ipip)
            if [[ "${KIND}" == "gue-ipip" ]]; then fou="$(fou_args gue)"; else fou="$(fou_args 4)"; fi
            # shellcheck disable=SC2086
            ip link add name "${DEV}" type ipip local "${LOCAL_IP}" remote "${REMOTE_IP}" ttl 255 ${fou}
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        gre|xgre|fou-gre|ecmp-lanes|xfrm-ipsec) gre_up gre ;;
        xgre-ip) xgre_ip_up ;;
        gretap) gre_up gretap ;;
        ip6gre) gre_up ip6gre ;;
        ip6gretap) gre_up ip6gretap ;;
        ipip6)
            ip -6 tunnel add "${DEV}" mode ipip6 local "${LOCAL_IP}" remote "${REMOTE_IP}" encaplimit none
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        ip6ip6)
            ip -6 tunnel add "${DEV}" mode ip6ip6 local "${LOCAL_IP}" remote "${REMOTE_IP}" encaplimit none
            tune_dev "${DEV}"; ip -6 addr add "${CARRIER_LOCAL6}/64" dev "${DEV}"
            ;;
        vxlan)
            modload vxlan
            ip link add "${DEV}" type vxlan id "${VNI}" local "${LOCAL_IP}" remote "${REMOTE_IP}" dstport "${PORT}" nolearning
            tune_dev "${DEV}"; addr4 "${DEV}"
            restrict_udp_port "${PORT}" "vxlan"
            ;;
        bareudp)
            modload bareudp
            ip link add "${DEV}" type bareudp dstport "${PORT}" ethertype ipv4 ||
                die "bareudp is not available in this kernel (needs Linux 5.7+ with the bareudp module)"
            tune_dev "${DEV}"; addr4 "${DEV}"
            # bareudp has no peer of its own: the route to the far tunnel address
            # names the outer destination (lightweight tunnel encap).
            local encap_fam="ip"
            [[ "${REMOTE_IP}" == *:* ]] && encap_fam="ip6"
            ip route replace "${TUN_REMOTE4}/32" dev "${DEV}" proto 77 src "${TUN_LOCAL4}" \
                encap "${encap_fam}" id 0 dst "${REMOTE_IP}" src "${LOCAL_IP}" ttl 64
            # Unlike GRE, bareudp takes UDP from any address and hands what is inside
            # to the stack. Only the peer may feed it, or anyone could inject packets.
            restrict_udp_port "${PORT}" "bareudp"
            ;;
        geneve)
            modload geneve
            ip link add "${DEV}" type geneve id "${VNI}" remote "${REMOTE_IP}" dstport "${PORT}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        l2tpv3)
            modload l2tp_core l2tp_netlink l2tp_eth l2tp_ip l2tp_udp
            if [[ "${PORT}" -gt 0 ]]; then
                ip l2tp add tunnel tunnel_id "${TUNNEL_ID}" peer_tunnel_id "${TUNNEL_ID}" encap udp \
                    local "${LOCAL_IP}" remote "${REMOTE_IP}" udp_sport "${PORT}" udp_dport "${PORT}"
            else
                ip l2tp add tunnel tunnel_id "${TUNNEL_ID}" peer_tunnel_id "${TUNNEL_ID}" encap ip \
                    local "${LOCAL_IP}" remote "${REMOTE_IP}"
            fi
            ip l2tp add session name "${DEV}" tunnel_id "${TUNNEL_ID}" session_id "${TUNNEL_ID}" peer_session_id "${TUNNEL_ID}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        wireguard)
            command -v wg >/dev/null 2>&1 || die "wireguard-tools is not installed (apt install wireguard-tools)"
            modload wireguard
            ip link add dev "${DEV}" type wireguard
            local keyfile wg_remote
            keyfile="$(umask 077; mktemp)"
            CLEANUP_FILES+=("${keyfile}")
            printf '%s\n' "${WG_PRIVATE}" > "${keyfile}"
            local endpoint_args=()
            if [[ "${REVERSE}" != "1" || "${ROLE}" != "iran" ]]; then
                wg_remote="${REMOTE_IP}"
                [[ "${wg_remote}" == *:* ]] && wg_remote="[${wg_remote}]"
                endpoint_args=(endpoint "${wg_remote}:${PORT}" persistent-keepalive 15)
            fi
            if ! wg set "${DEV}" listen-port "${PORT}" private-key "${keyfile}" \
                peer "${WG_PEER_PUBLIC}" allowed-ips 0.0.0.0/0 "${endpoint_args[@]}"; then
                rm -f "${keyfile}"
                die "failed to configure WireGuard interface ${DEV}"
            fi
            rm -f "${keyfile}"
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        eoip|etherip)
            ip tuntap add dev "${DEV}" mode tap multi_queue 2>/dev/null || ip tuntap add dev "${DEV}" mode tap
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        game-dtls|dtls-1.3|quic-v1|srtp-direct|wg-stealth|rudp-fec|dnscrypt-udp|ntp-direct|openvpn-dco|stun-turn|gtp-u|esp-udp|faketcp|icmp|stealth-tcp|stealth-ws|game-udp|game-fec|game-dup)
            ip tuntap add dev "${DEV}" mode tun multi_queue 2>/dev/null || ip tuntap add dev "${DEV}" mode tun
            tune_dev "${DEV}"; addr4 "${DEV}"
            ;;
        *) die "unknown KIND ${KIND}" ;;
    esac
    [[ "${KIND}" == "xfrm-ipsec" ]] && ipsec_up
    fw_apply
    if [[ "${REVERSE}" == "1" && "${ROLE}" == "kharej" && -n "${TUN_REMOTE4:-}" ]]; then
        (exec 9>&-; ping -c 3 -W 1 -I "${DEV}" "${TUN_REMOTE4}" >/dev/null 2>&1 || true) &
    fi
    log "${NAME} (${KIND}) up on ${DEV}: ${TUN_LOCAL4:-} -> ${TUN_REMOTE4:-}, MTU ${MTU}"
}

# Fold the interface counters into the tunnel's saved total before the
# interface is deleted, so traffic survives restarts, edits and reboots. Same
# file format as pkg/tunnel/traffic.go: "baseRx baseTx bootid:ifindex seenRx seenTx".
traffic_checkpoint() {
    local dir="${CT_SYSFS}/class/net/${DEV}" f="${CT_TRAFFIC_DIR}/${NAME}"
    local key rx tx brx=0 btx=0 skey="" srx=0 stx=0 tmp
    # A layer-4 tunnel's engine keeps the same files under CT_L4_DIR.
    [[ -r "${dir}/ifindex" ]] || dir="${CT_L4_DIR}/${DEV}"
    [[ -r "${dir}/ifindex" ]] || return 0
    key="$(tr -d '[:space:]' < "${CT_BOOT_ID}" 2>/dev/null || true):$(tr -d '[:space:]' < "${dir}/ifindex")"
    rx="$(tr -d '[:space:]' < "${dir}/statistics/rx_bytes" 2>/dev/null || true)"
    tx="$(tr -d '[:space:]' < "${dir}/statistics/tx_bytes" 2>/dev/null || true)"
    [[ "${rx}" =~ ^[0-9]+$ && "${tx}" =~ ^[0-9]+$ ]] || return 0
    if [[ -f "${f}" ]]; then read -r brx btx skey srx stx < "${f}" || true; fi
    [[ "${brx}${btx}${srx}${stx}" =~ ^[0-9]+$ ]] || { brx=0 btx=0 skey="" srx=0 stx=0; }
    if [[ "${skey}" == "${key}" ]]; then
        (( rx > srx )) && brx=$(( brx + rx - srx ))
        (( tx > stx )) && btx=$(( btx + tx - stx ))
    else
        brx=$(( brx + rx )); btx=$(( btx + tx ))
    fi
    mkdir -p "${CT_TRAFFIC_DIR}" && chmod 700 "${CT_TRAFFIC_DIR}"
    tmp="$(mktemp "${f}.XXXXXX")"
    CLEANUP_FILES+=("${tmp}")
    printf '%s %s %s %s %s\n' "${brx}" "${btx}" "${key}" "${rx}" "${tx}" > "${tmp}"
    mv -f "${tmp}" "${f}"
}

cmd_down() {
    load_env "$1"
    apply_carrier_overrides
    traffic_checkpoint || log "warning: could not save the traffic total of ${NAME}"
    fw_clear
    ipsec_down
    links_down
    log "${NAME} down"
}

cmd_optimize() {
    modload tcp_bbr sch_fq
    local congestion available tmp key value errors=0
    congestion="$(sysctl -n net.ipv4.tcp_congestion_control)"
    available="$(sysctl -n net.ipv4.tcp_available_congestion_control)"
    if [[ " $available " == *" bbr "* ]]; then congestion=bbr; fi
    tmp="$(mktemp "${CT_SYSCTL}.XXXXXX")"
    CLEANUP_FILES+=("${tmp}" "${tmp}.supported")
    # Maximums permit large BDP flows; defaults do not reserve 16 MiB per socket.
    cat > "$tmp" << EOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = ${congestion}
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.fib_multipath_hash_policy = 1
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 212992
net.core.wmem_default = 212992
net.core.netdev_max_backlog = 16384
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000
net.core.somaxconn = 16384
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
EOF
    # Persist only keys this kernel provides (IPv6 may be disabled).
    while IFS='=' read -r key value; do
        key="${key// /}"
        [[ -n "$key" ]] || continue
        if ! sysctl -n "$key" >/dev/null 2>&1; then
            log "unsupported key skipped: $key"
            continue
        fi
        printf '%s =%s\n' "$key" "$value"
    done < "$tmp" > "${tmp}.supported"
    chmod 0644 "${tmp}.supported"
    if [[ -f "$CT_SYSCTL" ]]; then cp -p "$CT_SYSCTL" "${CT_SYSCTL}.bak"; fi
    mv -f "${tmp}.supported" "$CT_SYSCTL"
    rm -f "$tmp"
    # Report permission/module failures; never apply unrelated administrator files.
    sysctl -q -p "$CT_SYSCTL" || errors=1
    [[ "$errors" -eq 0 ]] || die "some sysctl settings failed; inspect ${CT_SYSCTL}"
    log "applied ${CT_SYSCTL} (${congestion}; socket maximum 64 MiB, conservative defaults)"
}

cmd_doctor() {
    local m t
    for m in sit ipip ip_gre ip6_gre ip6_tunnel fou vxlan geneve l2tp_eth wireguard tun xfrm_user tcp_bbr; do
        if modprobe -n "${m}" >/dev/null 2>&1; then echo "ok    module ${m}"; else echo "miss  module ${m}"; fi
    done
    for t in ip iptables tc wg systemctl; do
        if command -v "${t}" >/dev/null 2>&1; then echo "ok    tool ${t}"; else echo "miss  tool ${t}"; fi
    done
    echo "info  ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)"
    echo "info  congestion=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo ?)"
}

case "${1:-}" in
    up|down)
        [[ "${2:-}" =~ ^[a-z0-9][a-z0-9-]{0,9}$ ]] || die "invalid tunnel name"
        lock_file="/run/mintunn-${2}.lock"
        if [[ ! -w /run && -d /run/mintunn && -w /run/mintunn ]]; then
            lock_file="/run/mintunn/mintunn-${2}.lock"
        fi
        exec 9>"${lock_file}"
        flock -w 30 9 || die "tunnel operation already running"
        ;;
    optimize)
        exec 9>/run/mintunn-optimize.lock
        flock -w 30 9 || die "optimization already running"
        ;;
esac

case "${1:-}" in
    up)       cmd_up "${2:?tunnel name required}" ;;
    down)     cmd_down "${2:?tunnel name required}" ;;
    optimize) cmd_optimize ;;
    doctor)   cmd_doctor ;;
    *) echo "usage: mintunn-kernel up|down <name> | optimize | doctor" >&2; exit 2 ;;
esac
