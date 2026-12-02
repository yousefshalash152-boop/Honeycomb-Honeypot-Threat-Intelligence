#!/usr/bin/env bash
# Install (or remove) the firewall rule that makes a blocked IP actually get
# dropped on the protected port, and create the ipset the rule matches against.
#
#   sudo scripts/setup_block_rule.sh            # install the rule + ipset
#   sudo scripts/setup_block_rule.sh --remove   # take the rule down
#
# Why the raw table and not DOCKER-USER:
#   A port published to a specific host IP (e.g. a Tailscale address,
#   `100.x.y.z:2222:2222`) is served through docker-proxy. That path does NOT
#   pass through the DOCKER-USER (filter/FORWARD) chain, so a DROP rule there
#   never sees the traffic and the block silently does nothing. The raw table
#   is traversed before conntrack, DNAT and docker-proxy:
#     - raw PREROUTING catches a real external attacker,
#     - raw OUTPUT catches traffic from this host itself (lab testing, or when
#       the attacker reaches us over an interface whose address is local, such
#       as Tailscale).
#   scripts/block_ip.sh only adds/removes ipset entries, so it keeps working
#   unchanged: this script just puts the matching rule in a place that works.
set -euo pipefail

SET="${HONEYCOMB_SET:-honeycomb-block}"
PORT="${HONEYCOMB_PROTECTED_PORT:-2222}"
TIMEOUT="${HONEYCOMB_BLOCK_TIMEOUT:-604800}"   # 7 days; lower it if you want blocks to expire sooner

[ "$(id -u)" -eq 0 ] || { echo "ERROR: run with sudo" >&2; exit 1; }
command -v ipset >/dev/null   || { echo "ERROR: ipset is not installed" >&2; exit 1; }
command -v iptables >/dev/null || { echo "ERROR: iptables is not installed" >&2; exit 1; }

RULE=(-p tcp --dport "$PORT" -m set --match-set "$SET" src -j DROP)

remove() {
  for chain in PREROUTING OUTPUT; do
    while iptables -t raw -C "$chain" "${RULE[@]}" 2>/dev/null; do
      iptables -t raw -D "$chain" "${RULE[@]}"
    done
  done
  echo "BLOCK_RULE_REMOVED (ipset $SET kept; destroy it yourself if you want)"
}

install() {
  ipset create "$SET" hash:ip timeout "$TIMEOUT" counters -exist
  for chain in PREROUTING OUTPUT; do
    iptables -t raw -C "$chain" "${RULE[@]}" 2>/dev/null \
      || iptables -t raw -I "$chain" 1 "${RULE[@]}"
  done
  echo "BLOCK_RULE_OK (set=$SET port=$PORT timeout=${TIMEOUT}s, raw PREROUTING + OUTPUT)"
}

case "${1:-}" in
  --remove|remove) remove ;;
  ""|--install|install) install ;;
  *) echo "usage: $0 [--install|--remove]" >&2; exit 2 ;;
esac
