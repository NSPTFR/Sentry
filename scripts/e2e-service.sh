#!/usr/bin/env bash
# Starts the installed sentryd.service (scripts/install.sh --no-start) and
# checks that it runs in its sandbox with the installed configuration, then
# stops it (needs root and systemd):
#   sudo scripts/e2e-service.sh
# For the test, a drop-in (removed after) gives the service a network
# namespace of its own: the machine's traffic is not intercepted.
# Checks that the service stays up, that the daemon writes its log (the
# configuration's Server.LogFile), readable by root only when the daemon
# created it, that neither the log nor the journal has a permission error,
# that its nftables rules are in its namespace (with the configuration's
# "Firewall": "nftables"), and that it stops cleanly.
set -euo pipefail
[[ -f /etc/systemd/system/sentryd.service ]] || { echo "e2e-service: sentryd.service is not installed"; exit 1; }
if systemctl is-active --quiet sentryd; then
    echo "e2e-service: sentryd is running, not touching it"
    exit 1
fi
CONFIG=/etc/opensnitchd/default-config.json
LOG=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("Server", {}).get("LogFile") or "")' "$CONFIG")
FIREWALL=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("Firewall") or "")' "$CONFIG")
DROPIN=/etc/systemd/system/sentryd.service.d/e2e-service.conf
cleanup() {
    systemctl stop sentryd 2> /dev/null || true
    rm -f "$DROPIN"
    rmdir "$(dirname "$DROPIN")" 2> /dev/null || true
    systemctl daemon-reload
    systemctl reset-failed sentryd 2> /dev/null || true
}
trap cleanup EXIT
mkdir -p "$(dirname "$DROPIN")"
printf '[Service]\nPrivateNetwork=yes\nRestart=no\n' > "$DROPIN"
systemctl daemon-reload

NEW_LOG=false
[[ -z $LOG || -e $LOG ]] || NEW_LOG=true
FAILED=()
START=$(date '+%Y-%m-%d %H:%M:%S')
systemctl start sentryd || FAILED+=("systemctl start sentryd failed")
sleep 3
PID=$(systemctl show -P MainPID sentryd)
STATE=$(systemctl is-active sentryd || true)
echo "sentryd.service: $STATE, pid $PID, capabilities $(awk '/^CapBnd:/ {print $2}' "/proc/$PID/status" 2> /dev/null)"
[[ $STATE == active ]] || FAILED+=("sentryd.service is $STATE")
if [[ $FIREWALL == nftables && $STATE == active ]]; then
    nsenter -t "$PID" -n nft list table inet opensnitch > /dev/null || FAILED+=("no opensnitch table in the service's network namespace")
fi
systemctl stop sentryd
RESULT=$(systemctl show -P Result sentryd)
[[ $RESULT == success ]] || FAILED+=("sentryd.service stopped with $RESULT")
# (what the daemon says before it opens its log file goes to the journal)
if [[ -n $LOG ]]; then
    echo "$LOG: $(stat -c '%a %U' "$LOG" 2>&1)"
    grep -q 'Got signal: terminated' "$LOG" 2> /dev/null || FAILED+=("the daemon wrote nothing in $LOG")
    ! $NEW_LOG || [[ $(stat -c %a "$LOG") == 600 ]] || FAILED+=("$LOG is not root's only: $(stat -c %a "$LOG")")
fi
denied=$({ journalctl -u sentryd --since "$START" --no-pager -o cat; [[ -z $LOG ]] || cat "$LOG"; } 2>&1 \
    | grep -E 'Permission denied|Operation not permitted|Read-only file system' || true)
[[ -z $denied ]] || FAILED+=("the daemon ran into its sandbox: $denied")
if [[ ${#FAILED[@]} -eq 0 ]]; then
    echo "e2e-service: OK"
else
    printf 'e2e-service: FAILED (%s)\n' "${FAILED[@]}"
    journalctl -u sentryd --no-pager -n 30 || true
    [[ -z $LOG ]] || tail -30 "$LOG" || true
    exit 1
fi
