#!/usr/bin/env bash
# Runner-only private-access preflight. Do not print configuration or raw logs.
set -euo pipefail
mode="${1:?Use up or down}"
private_dir="${RUNNER_TEMP:?GitHub runner temp directory is required}/sandboxkit-private"
mkdir -p "$private_dir"
chmod 700 "$private_dir"
if [[ "$mode" == down ]]; then
  if sudo wg show kit >/dev/null 2>&1; then
    sudo wg-quick down kit >"$private_dir/wireguard-down.log" 2>&1
  fi
  sudo rm -f /etc/wireguard/kit.conf
  exit 0
fi
[[ "$mode" == up ]] || { echo 'Use up or down'; exit 2; }
[[ "${GITHUB_ACTIONS:-}" == true ]] || { echo 'WireGuard preflight requires a GitHub runner'; exit 2; }
[[ -n "${KIT_WIREGUARD_CONFIG:-}" && -n "${KIT_PRIVATE_PROBE_IP:-}" ]] || {
  echo 'Private-access configuration is missing; no WireGuard acceptance result.'
  exit 1
}
python3 -c 'import ipaddress,os; a=ipaddress.ip_address(os.environ["KIT_PRIVATE_PROBE_IP"]); assert a.is_private and not (a.is_loopback or a.is_link_local or a.is_unspecified or a.is_reserved), "A private unicast probe address is required"'
umask 077
config="$private_dir/kit.conf"
printf '%s\n' "$KIT_WIREGUARD_CONFIG" >"$config"
unset KIT_WIREGUARD_CONFIG
sudo install -m 600 "$config" /etc/wireguard/kit.conf
rm -f "$config"
if ! sudo wg-quick up kit >"$private_dir/wireguard-up.log" 2>&1; then
  echo 'WireGuard setup failed; raw logs remain private on the runner.'
  exit 1
fi
if ! ip route get "$KIT_PRIVATE_PROBE_IP" | awk '{for (i=1; i<NF; i++) if ($i=="dev" && $(i+1)=="kit") found=1} END {exit !found}'; then
  echo 'Private probe does not route through the WireGuard interface.'
  exit 1
fi
for attempt in {1..10}; do
  if ping -c 1 -W 2 "$KIT_PRIVATE_PROBE_IP" >"$private_dir/probe.log" 2>&1 &&
    sudo wg show kit latest-handshakes | awk '{if ($2 > 0) found=1} END {exit !found}'; then
    mkdir -p backend-check-results
    printf '%s\n' '{"wireguard_handshake":true,"private_route":true,"private_probe":true}' >backend-check-results/private-access.json
    echo 'WireGuard handshake and private probe passed.'
    exit 0
  fi
done
echo 'Private-access check failed; deployment remains gated.'
exit 1
