#!/usr/bin/env bash
# End-to-end check of the packet path against the real kernel, run inside a
# throw-away network namespace (needs root there):
#   cargo build && sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd [none|iptables|nftables] [proc|ebpf]
#   (without root, in a user namespace: unshare -Urn scripts/e2e-nfqueue.sh ...;
#   the ebpf process monitor needs real root: its probes are the kernel's)
#   With SENTRYD_UNIT=data/init/sentryd.service (root and systemd), the daemon
#   runs as a service made from that unit, in its sandbox (see e2e-daemon.sh).
# A rule denies python -> udp/9998; udp/9997 gets the default action (allow).
# With "none" the NFQUEUE rule is added by this script; with "iptables" or
# "nftables" the daemon installs (and on exit removes) its own interception
# rules. The script also checks that:
#  - a datagram whose sender can't be found (sent from a raw socket) gets
#    the default action, and the daemon warns about it;
#  - (ebpf) the processes were found by the eBPF probes, which track execs,
#    and the rule applies to a sender that exits or execs right after sending;
#  - (iptables, nftables) what the firewall drops is dropped whatever its
#    source port (the daemon queues what comes from port 53, to learn names
#    from the DNS answers);
#  - (iptables, nftables) a DNS answer is delivered, and a rule on the name
#    it gave then applies;
#  - (iptables, nftables) rejecting a connection leaves another one with the
#    same ports alone;
#  - (nftables) a chain someone else added to a table the daemon created is
#    still there after the daemon exits.
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <path to sentryd> [none|iptables|nftables] [proc|ebpf]}")
FW=${2:-none}
METHOD=${3:-proc}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
source "$HERE/e2e-daemon.sh"
trap 'cleanup_daemon; rm -rf "$WORK"' EXIT
mkdir "$WORK/rules"
cat > "$WORK/config.json" <<JSON
{"Server":{"Address":"unix://$WORK/no-gui.sock"},"DefaultAction":"allow","DefaultDuration":"once",
 "ProcMonitorMethod":"$METHOD","LogLevel":0,"Firewall":"$FW","Rules":{"Path":"$WORK/rules"},
 "FwOptions":{"ConfigPath":"$WORK/system-fw.json","MonitorInterval":"1s","QueueNum":0,"QueueBypass":true}}
JSON
cat > "$WORK/rules/001-deny-9998.json" <<'JSON'
{"name":"001-deny-9998","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"regexp","operand":"process.path","data":"python","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"9998","sensitive":false}]}}
JSON
cat > "$WORK/rules/002-deny-blocked-host.json" <<'JSON'
{"name":"002-deny-blocked-host","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"simple","operand":"dest.host","data":"blocked.test","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"9997","sensitive":false}]}}
JSON
cat > "$WORK/rules/003-reject-127.0.0.3.json" <<'JSON'
{"name":"003-reject-127.0.0.3","enabled":true,"action":"reject","duration":"always",
 "operator":{"type":"simple","operand":"dest.ip","data":"127.0.0.3","sensitive":false}}
JSON
echo '{}' > "$WORK/aliases.json"
if [[ "$FW" == nftables ]]; then
    # The user's firewall: udp/9996 is closed (in the chain of the daemon's
    # own table), and a chain in a table of another name.
    cat > "$WORK/system-fw.json" <<'JSON'
{"Enabled":true,"Version":1,"SystemRules":[{"Chains":[
 {"Name":"filter_input","Table":"opensnitch","Family":"inet","Priority":"","Type":"filter","Hook":"input","Policy":"accept","Rules":[
   {"Enabled":true,"Description":"closed port","Expressions":[{"Statement":{"Op":"","Name":"udp","Values":[{"Key":"dport","Value":"9996"}]}}],"Target":"drop","TargetParameters":""}]},
 {"Name":"input","Table":"filter","Family":"inet","Priority":"","Type":"filter","Hook":"input","Policy":"accept","Rules":[
   {"Enabled":true,"Description":"ssh","Expressions":[{"Statement":{"Op":"","Name":"tcp","Values":[{"Key":"dport","Value":"22"}]}}],"Target":"accept","TargetParameters":""}]}
]}]}
JSON
else
    echo '{"Enabled":true,"Version":1,"SystemRules":[]}' > "$WORK/system-fw.json"
fi

# lo, with two addresses a name can resolve to (those of 127.0.0.0/8 are not
# recorded by the daemon)
python3 "$HERE/lo_up.py" 10.99.0.8 10.99.0.9
case "$FW" in
    none) iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0 ;;
    iptables) iptables -A INPUT -p udp --dport 9996 -j DROP ;;
esac
daemon_rules() {
    if [[ "$FW" == nftables ]]; then
        nft list ruleset | grep -c opensnitch-key || true
    else
        iptables-save | grep -c opensnitch-key || true
    fi
}
FAILED=()
# expect <output of a check> <what it must hold>
expect() {
    echo "$1"
    [[ "$1" == *"$2"* ]] || FAILED+=("expected $2, got: $1")
}

start_daemon "$BIN" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug
sleep 1.5
# (the client runs as nobody with a unit: as_user)
expect "$(as_user python3 -I - 9997 < "$HERE/udp_test.py")" DELIVERED
expect "$(as_user python3 -I - 9998 < "$HERE/udp_test.py")" BLOCKED
# no process sent it: the rule on python can't apply
expect "$(python3 "$HERE/udp_test.py" 9998 127.0.0.1 0 raw)" DELIVERED
if [[ "$FW" != none ]]; then
    expect "$(python3 "$HERE/udp_test.py" 9996 127.0.0.1 54)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9996 127.0.0.1 53)" BLOCKED
    expect "$(python3 "$HERE/dns_test.py" blocked.test 10.99.0.9)" DELIVERED
    expect "$(python3 "$HERE/udp_test.py" 9997 10.99.0.9)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9997 10.99.0.8)" DELIVERED
    expect "$(python3 "$HERE/tcp_reject_test.py")" "reject: OK"
fi
if [[ "$FW" == nftables ]]; then
    nft add chain inet filter admin_input '{ type filter hook input priority 10; policy accept; }'
    nft add rule inet filter admin_input tcp dport 8443 drop
    # another tool removes the daemon's table: it is back within a second,
    # without the admin's chain being touched
    nft delete table inet opensnitch
    sleep 3
    expect "$(python3 "$HERE/udp_test.py" 9998)" BLOCKED
fi
if [[ "$METHOD" == ebpf ]]; then
    # (by then /proc shows nothing, or /bin/true: the probes saw the sender)
    expect "$(as_user python3 -I - 9998 127.0.0.1 0 exits < "$HERE/udp_test.py")" BLOCKED
    expect "$(as_user python3 -I - 9998 127.0.0.1 0 execs < "$HERE/udp_test.py")" BLOCKED
    grep -q '\[ebpf\] process monitor started' "$WORK/daemon.log" || FAILED+=("the eBPF process monitor did not start")
    grep -q '\[ebpf\] .* probes attached, execs tracked' "$WORK/daemon.log" || FAILED+=("execs are not tracked")
    FOUND=$(grep -c '\[ebpf\] PID found' "$WORK/daemon.log" || true)
    echo "processes found by the eBPF probes: $FOUND"
    [[ "$FOUND" -ge 2 ]] || FAILED+=("the eBPF probes found $FOUND processes")
fi
INSTALLED=$(daemon_rules)
stop_daemon
FAILED+=("${DAEMON_PROBLEMS[@]}")
grep -q 'Connection of an unknown process, udp 127.0.0.1:9998 from port 40999 .*default action: allow' "$WORK/daemon.log" ||
    FAILED+=("no warning about the connection of an unknown process")
LEFT=$(daemon_rules)
echo "daemon rules while running: $INSTALLED, after exit: $LEFT"
if [[ "$FW" != none ]]; then
    [[ "$INSTALLED" -ge 2 && "$LEFT" -eq 0 ]] || FAILED+=("daemon rules while running: $INSTALLED, after exit: $LEFT")
fi
if [[ "$FW" == nftables ]]; then
    AFTER=$(nft list ruleset)
    [[ "$AFTER" == *"tcp dport 8443 drop"* ]] || FAILED+=("the chain added to 'inet filter' was removed with the daemon's")
    [[ "$AFTER" != *"table inet opensnitch"* ]] || FAILED+=("the daemon's table was left behind")
fi
if [[ ${#FAILED[@]} -eq 0 ]]; then
    echo "e2e: OK"
else
    printf 'e2e: FAILED (%s)\n' "${FAILED[@]}"; cat "$WORK/daemon.log"; exit 1
fi
