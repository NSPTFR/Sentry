#!/usr/bin/env bash
# End-to-end check of the packet path against the real kernel, run inside a
# throw-away network namespace (needs root):
#   cargo build && sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd [none|iptables]
# A rule denies python -> udp/9998; udp/9997 gets the default action (allow).
# With "none" the NFQUEUE rule is added by this script; with "iptables" the
# daemon installs (and on exit removes) its own interception rules.
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <path to sentryd> [none|iptables]}")
FW=${2:-none}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/rules"
cat > "$WORK/config.json" <<JSON
{"Server":{"Address":"unix://$WORK/no-gui.sock"},"DefaultAction":"allow","DefaultDuration":"once",
 "ProcMonitorMethod":"proc","LogLevel":0,"Firewall":"$FW","Rules":{"Path":"$WORK/rules"},
 "FwOptions":{"ConfigPath":"$WORK/system-fw.json","MonitorInterval":"1s","QueueNum":0,"QueueBypass":true}}
JSON
cat > "$WORK/rules/001-deny-9998.json" <<'JSON'
{"name":"001-deny-9998","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"regexp","operand":"process.path","data":"python","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"9998","sensitive":false}]}}
JSON
echo '{}' > "$WORK/aliases.json"
echo '{"Enabled":true,"Version":1,"SystemRules":[]}' > "$WORK/system-fw.json"

python3 "$HERE/lo_up.py"
if [[ "$FW" == none ]]; then
    iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0
fi
"$BIN" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug &
DAEMON=$!
sleep 1.5
R1=$(python3 "$HERE/udp_test.py" 9997)
R2=$(python3 "$HERE/udp_test.py" 9998)
INSTALLED=$(iptables-save | grep -c opensnitch-key || true)
kill -TERM $DAEMON; wait $DAEMON || true
LEFT=$(iptables-save | grep -c opensnitch-key || true)
echo "$R1"; echo "$R2"
echo "daemon rules while running: $INSTALLED, after exit: $LEFT"
OK=true
[[ "$R1" == *DELIVERED* && "$R2" == *BLOCKED* ]] || OK=false
if [[ "$FW" == iptables ]]; then
    [[ "$INSTALLED" -ge 2 && "$LEFT" -eq 0 ]] || OK=false
fi
if $OK; then
    echo "e2e: OK"
else
    echo "e2e: FAILED"; cat "$WORK/daemon.log"; exit 1
fi
