#!/usr/bin/env bash
# End-to-end test of the daemon and the GUI protocol against the real kernel,
# inside a throw-away network namespace (needs root):
#   cargo build -p sentryd -p sentry-ui-core --examples
#   sudo unshare --net --fork scripts/e2e-gui.sh target/debug
# sentryd intercepts UDP to ports 9990-9999 and asks the GUI core (headless,
# auto-answering). The GUI denies port 9998 "always" and allows the rest
# once. Checks that the answers are enforced and the rule is saved by the
# daemon.
# With SENTRYD_UNIT=data/init/sentryd.service (root and systemd), the daemon
# runs as a service made from that unit, in its sandbox (see e2e-daemon.sh),
# and the GUI and the clients as nobody, as a GUI of another user than root:
# its socket is nobody's, mode 0600.
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <target dir with sentryd and examples/headless_gui>}")
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
source "$HERE/e2e-daemon.sh"
GUI=
trap '[[ -z "$GUI" ]] || kill $GUI 2>/dev/null || true; cleanup_daemon; rm -rf "$WORK"' EXIT
mkdir "$WORK/rules" "$WORK/gui"
GUI_BIN=$BIN/examples/headless_gui
ALLOWED=""
if [[ -n "$SENTRYD_UNIT" ]]; then
    # the GUI, its directory and its socket are nobody's
    chmod 711 "$WORK"
    cp "$GUI_BIN" "$WORK/gui/"
    GUI_BIN=$WORK/gui/headless_gui
    chown -R 65534:65534 "$WORK/gui"
    ALLOWED=',"AllowedUIDs":[65534]'
fi
SOCK="unix://$WORK/gui/sentry-ui.sock"
cat > "$WORK/config.json" <<JSON
{"Server":{"Address":"$SOCK"$ALLOWED},"DefaultAction":"allow","DefaultDuration":"once",
 "ProcMonitorMethod":"proc","LogLevel":0,"Firewall":"none","Rules":{"Path":"$WORK/rules"}}
JSON
echo '{}' > "$WORK/aliases.json"

python3 "$HERE/lo_up.py"
iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0

as_user env HOME="$WORK/gui" "$GUI_BIN" "$SOCK" 9998 > "$WORK/gui.log" 2>&1 & GUI=$!
sleep 0.5
start_daemon "$BIN/sentryd" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug
# wait for the daemon to subscribe
for _ in $(seq 50); do grep -q "^NODE" "$WORK/gui.log" && break; sleep 0.1; done

R1=$(as_user python3 -I - 9997 < "$HERE/udp_test.py")
R2=$(as_user python3 -I - 9998 < "$HERE/udp_test.py")
sleep 1.5   # let the daemon ping its events
R3=$(as_user python3 -I - 9998 < "$HERE/udp_test.py")   # now matched by the saved rule, no question
stop_daemon
kill $GUI || true

echo "$R1"; echo "$R2"; echo "$R3"
echo "--- gui"; cat "$WORK/gui.log"
OK=true
[[ "$R1" == *DELIVERED* && "$R2" == *BLOCKED* && "$R3" == *BLOCKED* ]] || OK=false
grep -q "^ANSWER deny-always-list-usr-bin-python" "$WORK/gui.log" || OK=false
ls "$WORK/rules"/deny-always-list-*.json >/dev/null 2>&1 || OK=false
if [[ ${#DAEMON_PROBLEMS[@]} -ne 0 ]]; then
    printf 'problem: %s\n' "${DAEMON_PROBLEMS[@]}"
    OK=false
fi
if $OK; then
    echo "e2e-gui: OK"
else
    echo "e2e-gui: FAILED"; tail -50 "$WORK/daemon.log"; exit 1
fi
