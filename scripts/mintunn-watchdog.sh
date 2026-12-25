#!/usr/bin/env bash
# Opt-in end-to-end probe. No traffic counters: an idle tunnel is healthy.
set -euo pipefail
export LC_ALL=C
umask 077
name="${1:?watchdog name required}"
[[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || exit 2
config_dir="${CT_WATCHDOG_CONFIG_DIR:-/etc/mintunn/watchdog}"
state_dir="${CT_WATCHDOG_STATE_DIR:-/run/mintunn-watchdog}"
env_file="$config_dir/$name.env"
[[ -f "$env_file" ]] || exit 2

# Parse allowlisted KEY=VALUE lines literally without bash sourcing/expansion.
WATCH_UNIT="" TUNNEL_URL="" ORIGIN_URL="" EXPECTED_BODY=""
while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || exit 2
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "$val" == \"*\" && "${#val}" -ge 2 ]]; then
        val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && "${#val}" -ge 2 ]]; then
        val="${val:1:${#val}-2}"
    fi
    case "$key" in
        WATCH_UNIT|TUNNEL_URL|ORIGIN_URL|EXPECTED_BODY)
            printf -v "$key" '%s' "$val"
            ;;
        *)
            exit 2
            ;;
    esac
done < "$env_file"

: "${WATCH_UNIT:?}" "${TUNNEL_URL:?}" "${ORIGIN_URL:?}" "${EXPECTED_BODY:?}"
[[ "$WATCH_UNIT" =~ ^(mintunn-engine@[a-z0-9-]+|mintunn@[a-z0-9-]+|frpc|frps)\.service$ ]] || exit 2
for url in "$TUNNEL_URL" "$ORIGIN_URL"; do
    [[ "$url" == http://* || "$url" == https://* ]] || exit 2
done
mkdir -p "$state_dir"
exec 9>"$state_dir/$name.lock"
flock -n 9 || exit 0
state="$state_dir/$name.state"
failures=0 last_restart=0 armed=0
if [[ -r "$state" && -s "$state" ]]; then
    if ! read -r failures last_restart armed < "$state"; then
        failures=0 last_restart=0 armed=0
    fi
    [[ "$failures $last_restart $armed" =~ ^[0-9]+\ [0-9]+\ [01]$ ]] || exit 2
fi
save() { printf '%s %s %s\n' "$failures" "$last_restart" "$armed" > "$state.tmp"; mv -f "$state.tmp" "$state"; }
probe() {
    local body
    # Do not inherit an HTTP proxy and disable curl URL globbing.
    body="$(curl --globoff --noproxy '*' --proto '=http,https' --fail --silent --show-error \
        --connect-timeout 3 --max-time 8 --max-filesize 4096 -- "$1" 2>/dev/null | head -c 4097)" || return 1
    [[ "${#body}" -le 4096 && "$body" == "$EXPECTED_BODY" ]]
}
# A deliberately stopped service must stay stopped.
if ! systemctl is-active --quiet "$WATCH_UNIT"; then failures=0; save; exit 0; fi
if probe "$TUNNEL_URL"; then failures=0; armed=1; save; exit 0; fi
# A never-working configuration or an unhealthy origin must not cause restart loops.
if [[ "$armed" -eq 0 ]] || ! probe "$ORIGIN_URL"; then failures=0; save; exit 0; fi
failures=$((failures + 1))
read -r uptime _ < /proc/uptime
now="${uptime%%.*}"
if (( failures >= 3 && (last_restart == 0 || now - last_restart >= 300) )); then
    # Reserve cooldown before invoking systemctl, including on restart failure.
    failures=0 last_restart="$now"
    save
    echo "watchdog $name: tunnel probe failed three times; origin healthy; restarting $WATCH_UNIT"
    systemctl --no-block restart "$WATCH_UNIT"
else
    save
fi
