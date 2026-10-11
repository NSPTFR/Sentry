#!/usr/bin/env bash
# End-to-end test of the daemon and the GUI protocol against the real kernel,
# inside a throw-away network namespace (needs root):
#   cargo build -p sentryd -p sentry-ui-core --examples
#   sudo unshare --net --fork scripts/e2e-gui.sh target/debug
# sentryd intercepts UDP to ports 9990-9999 and asks the GUI core (headless,
# auto-answering). The GUI denies port 9998 "always" and allows the rest
# once. Checks that the answers are enforced and the rule is saved by the
# daemon.
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <target dir with sentryd and examples/headless_gui>}")
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'kill $GUI $DAEMON 2>/dev/null || true; rm -rf "$WORK"' EXIT
mkdir "$WORK/rules"
SOCK="unix://$WORK/osui.sock"
cat > "$WORK/config.json" <<JSON
{"Server":{"Address":"$SOCK"},"DefaultAction":"allow","DefaultDuration":"once",
 "ProcMonitorMethod":"proc","LogLevel":0,"Firewall":"none","Rules":{"Path":"$WORK/rules"}}
JSON
echo '{}' > "$WORK/aliases.json"

python3 "$HERE/lo_up.py"
iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0

"$BIN/examples/headless_gui" "$SOCK" 9998 > "$WORK/gui.log" 2>&1 & GUI=$!
sleep 0.5
"$BIN/sentryd" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug &
DAEMON=$!
# wait for the daemon to subscribe
for _ in $(seq 50); do grep -q "^NODE" "$WORK/gui.log" && break; sleep 0.1; done

R1=$(python3 "$HERE/udp_test.py" 9997)
R2=$(python3 "$HERE/udp_test.py" 9998)
sleep 1.5   # let the daemon ping its events
R3=$(python3 "$HERE/udp_test.py" 9998)   # now matched by the saved rule, no question
kill -TERM $DAEMON; wait $DAEMON || true
kill $GUI || true

echo "$R1"; echo "$R2"; echo "$R3"
echo "--- gui"; cat "$WORK/gui.log"
OK=true
[[ "$R1" == *DELIVERED* && "$R2" == *BLOCKED* && "$R3" == *BLOCKED* ]] || OK=false
grep -q "^ANSWER deny-always-list-usr-bin-python" "$WORK/gui.log" || OK=false
ls "$WORK/rules"/deny-always-list-*.json >/dev/null 2>&1 || OK=false
if $OK; then
    echo "e2e-gui: OK"
else
    echo "e2e-gui: FAILED"; tail -50 "$WORK/daemon.log"; exit 1
fi
