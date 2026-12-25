#!/usr/bin/env bash
# Interactive configuration avoids shipping fake addresses or authentication tokens.
set -euo pipefail
[[ "$EUID" -eq 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
for tool in curl flock systemctl install; do command -v "$tool" >/dev/null || { echo "Missing: $tool" >&2; exit 1; }; done
IFS= read -r -p 'Watchdog name (lowercase letters, digits, hyphens): ' name
[[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || { echo 'Invalid name' >&2; exit 2; }
IFS= read -r -p 'Service unit to restart (including .service): ' unit
[[ "$unit" =~ ^(mintunn-engine@[a-z0-9-]+|mintunn@[a-z0-9-]+|frpc|frps)\.service$ ]] || { echo 'Unsupported unit' >&2; exit 2; }
IFS= read -r -p 'HTTP(S) health URL reached THROUGH the tunnel: ' tunnel_url
IFS= read -r -p 'HTTP(S) health URL for the SAME origin over an INDEPENDENT path: ' origin_url
[[ "$tunnel_url" != "$origin_url" ]] || { echo 'The control probe must use an independent path' >&2; exit 2; }
for url in "$tunnel_url" "$origin_url"; do
    [[ "$url" == http://* || "$url" == https://* ]] || { echo 'Invalid HTTP(S) URL' >&2; exit 2; }
    [[ "$url" != *$'\n'* && "$url" != *$'\r'* ]] || { echo 'Invalid newline in URL' >&2; exit 2; }
done
IFS= read -r -p 'Expected response body (one nonempty line, no trailing newline): ' expected
[[ -n "$expected" && "$expected" != *$'\n'* && "$expected" != *$'\r'* ]] || exit 2
src="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
install -d -m 0700 /etc/mintunn/watchdog
install -d -m 0755 /usr/local/lib/mintunn
umask 077
tmp="$(mktemp /etc/mintunn/watchdog/.config.XXXXXX)"
trap 'rm -f "$tmp"' EXIT
printf 'WATCH_UNIT=%s\nTUNNEL_URL=%s\nORIGIN_URL=%s\nEXPECTED_BODY=%s\n' "$unit" "$tunnel_url" "$origin_url" "$expected" > "$tmp"
mv -f "$tmp" "/etc/mintunn/watchdog/$name.env"
install -m 0755 "$src/scripts/mintunn-watchdog.sh" /usr/local/lib/mintunn/mintunn-watchdog
install -m 0644 "$src/systemd/mintunn-watchdog@.service" "$src/systemd/mintunn-watchdog@.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "mintunn-watchdog@$name.timer"
echo 'Installed. Automatic restart arms only after the first successful tunnel probe.'
