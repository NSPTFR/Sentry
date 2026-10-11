#!/usr/bin/env bash
# End-to-end check of the packet path against the real kernel, run inside a
# throw-away network namespace (needs root):
#   cargo build && sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd
# A rule denies python -> udp/9998; udp/9997 gets the default action (allow).
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <path to sentryd>}")
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/rules"
cat > "$WORK/config.json" <<JSON
{"Server":{"Address":"unix://$WORK/no-gui.sock"},"DefaultAction":"allow","DefaultDuration":"once",
 "ProcMonitorMethod":"proc","LogLevel":0,"Firewall":"none","Rules":{"Path":"$WORK/rules"}}
JSON
cat > "$WORK/rules/001-deny-9998.json" <<'JSON'
{"name":"001-deny-9998","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"regexp","operand":"process.path","data":"python","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"9998","sensitive":false}]}}
JSON
echo '{}' > "$WORK/aliases.json"

python3 "$HERE/lo_up.py"
iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0
"$BIN" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug &
DAEMON=$!
sleep 1.5
R1=$(python3 "$HERE/udp_test.py" 9997)
R2=$(python3 "$HERE/udp_test.py" 9998)
kill -TERM $DAEMON; wait $DAEMON || true
echo "$R1"; echo "$R2"
if [[ "$R1" == *DELIVERED* && "$R2" == *BLOCKED* ]]; then
    echo "e2e: OK"
else
    echo "e2e: FAILED"; cat "$WORK/daemon.log"; exit 1
fi
