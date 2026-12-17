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
#  - a datagram from port 53 that looks like a DNS answer is a connection
#    like any other on its way out;
#  - (as real root) a datagram sent from a UDP port another user's program
#    also holds (SO_REUSEADDR, as avahi-daemon on 5353) is its sender's, not
#    that program's;
#  - (as real root, with nss-systemd) a rule on the name of a user the
#    system knows through NSS only (a userdb record in /run, as LDAP, sssd or
#    systemd-homed users are) applies;
#  - (ebpf) the processes were found by the eBPF probes, which track execs,
#    and the rule applies to a sender that exits or execs right after sending;
#  - (iptables, nftables) what the firewall drops is dropped whatever its
#    source port (the daemon queues what comes from port 53, to learn names
#    from the DNS answers);
#  - (iptables, nftables) a DNS answer of the system's resolver (the first
#    IPv4 nameserver of /etc/resolv.conf, played by dns_test.py) is delivered,
#    and a rule on the name it gave then applies; not one that was not asked
#    for, nor one from another server, nor one the input firewall drops; a
#    query is named after its question only toward the resolver; a query
#    redirected to the resolver after the daemon (DNAT) is judged on the
#    address it was sent to, and its answer still names the address; the
#    answer of a name the resolver blocks (0.0.0.0, as NextDNS gives) is
#    delivered, and the daemon reports the name (an event, in its log);
#  - (iptables, nftables, with a systemd-resolve user) with DNS.Redirect, a
#    query to another server goes to systemd-resolved's stub (dns_test.py
#    on 127.0.0.53), whose answer names the address, unless a rule denies
#    it; DNS over TLS or QUIC (port 853), and a query over IPv6 (the daemon
#    does not run systemd-resolved here), are refused; the daemon writes
#    both in its log; those to an address of this host go their way;
#  - (iptables, nftables) rejecting a connection leaves another one with the
#    same ports alone;
#  - (iptables, nftables) FwOptions.QueueNum changed while the daemon runs
#    does not move the rules off the queue it listens on;
#  - (nftables) a chain someone else added to a table the daemon created is
#    still there after the daemon exits;
#  - (nftables) a system rule whose counter nft refuses (named "icmp") is
#    left out alone: interception and the other rules stay;
#  - (nftables) a system rule rejecting "with tcp reset" rejects the UDP it
#    matches too, and one rejecting "with icmp" the IPv6 traffic;
#  - (nftables, as real root) after a crash, the daemon started next removes
#    on exit the chain the crashed one created.
set -euo pipefail
BIN=$(realpath "${1:?usage: $0 <path to sentryd> [none|iptables|nftables] [proc|ebpf]}")
FW=${2:-none}
METHOD=${3:-proc}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
source "$HERE/e2e-daemon.sh"
# a user known through NSS only (see add_nss_user)
NSS_USER=sentry-e2e-nss NSS_UID=61999 USERDB=
remove_nss_user() {
    [[ -n "$USERDB" ]] || return 0
    rm -f "/run/userdb/$NSS_USER.user" "/run/userdb/$NSS_UID.user"
    if [[ "$USERDB" == created ]]; then
        rmdir /run/userdb 2> /dev/null || true
    fi
    USERDB=
}
trap 'cleanup_daemon; remove_nss_user; rm -rf "$WORK"' EXIT
# add_nss_user: a userdb record in /run, which nss-systemd reads, as the
# system knows LDAP, sssd or systemd-homed users: not in /etc/passwd. Real
# root only, with nss-systemd; fails otherwise.
add_nss_user() {
    [[ -w /run ]] && grep -qE '^passwd:.*\bsystemd\b' /etc/nsswitch.conf || return 1
    ! getent passwd "$NSS_USER" > /dev/null || return 1
    USERDB=files
    if [[ ! -d /run/userdb ]]; then
        mkdir /run/userdb
        USERDB=created
    fi
    printf '{"userName":"%s","uid":%d,"gid":%d}\n' "$NSS_USER" "$NSS_UID" "$NSS_UID" > "/run/userdb/$NSS_USER.user"
    ln -s "$NSS_USER.user" "/run/userdb/$NSS_UID.user"
    getent passwd "$NSS_USER" > /dev/null || { remove_nss_user; return 1; }
}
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
cat > "$WORK/rules/004-deny-named-test.json" <<'JSON'
{"name":"004-deny-named-test","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"simple","operand":"dest.host","data":"named.test","sensitive":false}}
JSON
cat > "$WORK/rules/005-deny-10.99.0.21-53.json" <<'JSON'
{"name":"005-deny-10.99.0.21-53","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"simple","operand":"dest.ip","data":"10.99.0.21","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"53","sensitive":false}]}}
JSON
cat > "$WORK/rules/007-deny-10.98.0.21-53.json" <<'JSON'
{"name":"007-deny-10.98.0.21-53","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"list","operand":"list","data":"","sensitive":false,"list":[
   {"type":"simple","operand":"dest.ip","data":"10.98.0.21","sensitive":false},
   {"type":"simple","operand":"dest.port","data":"53","sensitive":false}]}}
JSON
if add_nss_user; then
    cat > "$WORK/rules/006-deny-nss-user.json" <<JSON
{"name":"006-deny-nss-user","enabled":true,"action":"deny","duration":"always",
 "operator":{"type":"simple","operand":"user.name","data":"$NSS_USER","sensitive":false}}
JSON
else
    echo "no user can be added through NSS (real root and nss-systemd): that check is skipped"
fi
echo '{}' > "$WORK/aliases.json"
if [[ "$FW" == nftables ]]; then
    # The user's firewall: udp/9996 is closed (in the chain of the daemon's
    # own table), and a chain in a table of another name.
    cat > "$WORK/system-fw.json" <<'JSON'
{"Enabled":true,"Version":1,"SystemRules":[{"Chains":[
 {"Name":"filter_input","Table":"sentry","Family":"inet","Priority":"","Type":"filter","Hook":"input","Policy":"accept","Rules":[
   {"Enabled":true,"Description":"closed port","Expressions":[{"Statement":{"Op":"","Name":"udp","Values":[{"Key":"dport","Value":"9996"}]}}],"Target":"drop","TargetParameters":""},
   {"Enabled":true,"Description":"rejected address","Expressions":[{"Statement":{"Op":"","Name":"ip","Values":[{"Key":"daddr","Value":"127.0.0.5"}]}}],"Target":"reject","TargetParameters":"with tcp reset"},
   {"Enabled":true,"Description":"rejected port","Expressions":[{"Statement":{"Op":"","Name":"udp","Values":[{"Key":"dport","Value":"9993"}]}}],"Target":"reject","TargetParameters":"with icmp type host-unreachable"}]},
 {"Name":"input","Table":"filter","Family":"inet","Priority":"","Type":"filter","Hook":"input","Policy":"accept","Rules":[
   {"Enabled":true,"Description":"ssh","Expressions":[{"Statement":{"Op":"","Name":"tcp","Values":[{"Key":"dport","Value":"22"}]}}],"Target":"accept","TargetParameters":""}]}
]}]}
JSON
else
    echo '{"Enabled":true,"Version":1,"SystemRules":[]}' > "$WORK/system-fw.json"
fi

# The system's resolver as the daemon reads it, which dns_test.py plays: on
# lo, where it is free in this namespace.
RESOLVER=$(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ { print $2; exit }' /etc/resolv.conf)
LO_ADDRESSES=()
if [[ -z "$RESOLVER" ]]; then
    echo "no IPv4 nameserver in /etc/resolv.conf: the DNS checks are skipped"
elif [[ "$RESOLVER" != 127.* ]]; then
    LO_ADDRESSES+=("$RESOLVER")
fi
# lo, with addresses names can resolve to (those of 127.0.0.0/8 are not
# recorded by the daemon), and two that are redirected to the resolver
python3 "$HERE/lo_up.py" "${LO_ADDRESSES[@]}" 10.99.0.{8..21}
case "$FW" in
    none) iptables -A OUTPUT -p udp --dport 9990:9999 -j NFQUEUE --queue-num 0 ;;
    iptables) iptables -A INPUT -p udp --dport 9996 -j DROP ;;
esac
daemon_rules() {
    if [[ "$FW" == nftables ]]; then
        nft list ruleset | grep -c sentry-key || true
    else
        iptables-save | grep -c sentry-key || true
    fi
}
FAILED=()
# expect <output of a check> <what it must hold>
expect() {
    echo "$1"
    [[ "$1" == *"$2"* ]] || FAILED+=("expected $2, got: $1")
}

# learned <dns_test.py arguments>: the answer, then whether a connection to
# its address, port 9997, is blocked (rule 002 denies blocked.test there):
# whether the daemon learned the name
learned() {
    echo "$(python3 "$HERE/dns_test.py" "$@"); then $(python3 "$HERE/udp_test.py" 9997 "$2")"
}
dns_checks() {
    # the input firewall drops the answers to port 5300 (before the daemon's
    # chain, as firewalld's would); 10.99.0.20 and .21 are redirected to the
    # resolver after the daemon's verdict
    if [[ "$FW" == nftables ]]; then
        nft add table inet e2e
        nft add chain inet e2e input '{ type filter hook input priority 10; policy accept; }'
        nft add rule inet e2e input udp sport 53 udp dport 5300 drop
        nft add table ip e2e_nat
        nft add chain ip e2e_nat output '{ type nat hook output priority dstnat; policy accept; }'
        nft add rule ip e2e_nat output ip daddr '{ 10.99.0.20, 10.99.0.21 }' udp dport 53 dnat to "$RESOLVER"
    else
        iptables -I INPUT -p udp --sport 53 --dport 5300 -j DROP
        iptables -t nat -A OUTPUT -p udp -d 10.99.0.20,10.99.0.21 --dport 53 -j DNAT --to-destination "$RESOLVER"
    fi
    expect "$(learned blocked.test 10.99.0.9)" "DELIVERED; then 10.99.0.9 port 9997: BLOCKED"
    expect "$(learned blocked.test 10.99.0.10 --unsolicited)" "then 10.99.0.10 port 9997: DELIVERED"
    expect "$(learned blocked.test 10.99.0.11 --server 10.99.0.8)" "DELIVERED; then 10.99.0.11 port 9997: DELIVERED"
    expect "$(learned blocked.test 10.99.0.12 --client-port 5300)" "BLOCKED; then 10.99.0.12 port 9997: DELIVERED"
    expect "$(learned blocked.test 10.99.0.15 --ask 10.99.0.20)" "DELIVERED; then 10.99.0.15 port 9997: BLOCKED"
    # rule 004 denies named.test: a query is named after its question only
    # toward the resolver; rule 005 denies 10.99.0.21 port 53, redirected
    expect "$(python3 "$HERE/dns_test.py" named.test 10.99.0.13 --server 10.99.0.8)" DELIVERED
    expect "$(python3 "$HERE/dns_test.py" named.test 10.99.0.14)" BLOCKED
    expect "$(python3 "$HERE/dns_test.py" other.test 10.99.0.16 --ask 10.99.0.21)" BLOCKED
    # a name the resolver blocks: its answer goes on (the log, below)
    expect "$(python3 "$HERE/dns_test.py" ads.e2e.test 0.0.0.0)" DELIVERED
}

# refused <address> <port>: a TCP connection there (DNS over TLS, or a
# query over TCP); REFUSED if it is rejected, by the daemon (it destroys the
# socket: ECONNABORTED) or by the firewall (a reset: ECONNREFUSED), BLOCKED
# if nothing answers
refused() {
    python3 -I - "$1" "$2" <<'PY'
import socket, sys
a, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect((a, port))
    fate = "CONNECTED"
except (ConnectionRefusedError, ConnectionAbortedError):
    fate = "REFUSED"
except socket.timeout:
    fate = "BLOCKED"
except OSError as e:
    fate = str(e)
print(f"{a} port {port}: {fate}")
PY
}

# DNS.Redirect: the queries to another server go to systemd-resolved's stub,
# played by dns_test.py (the daemon believes it while redirecting); those
# that cannot go there are refused. The other servers are on 10.98.0.0/24
# and fd98::/64, routed through lo but not this host's: the queries to them
# are sent from an address of lo (10.99.0.8, fd99::8), as from that of an
# interface. Those of lo are this host's: their queries go their way.
redirect_checks() {
    ip route add 10.98.0.0/24 dev lo
    local ipv6=
    if ip -6 addr add fd99::8/128 dev lo nodad 2> /dev/null && ip -6 route add fd98::/64 dev lo; then
        ipv6=yes
    fi
    python3 -I - "$WORK/config.json" <<'PY'
import json, os, sys
cfg = json.load(open(sys.argv[1]))
cfg["DNS"] = {"Redirect": True}
# (compact, as written above: a later check edits it with sed)
json.dump(cfg, open(sys.argv[1] + ".new", "w"), separators=(",", ":"))
os.replace(sys.argv[1] + ".new", sys.argv[1])
PY
    sleep 2
    # (sent from the address of an interface: the stub answers it, as it is
    # given 127.0.0.1 as its source)
    expect "$(learned blocked.test 10.99.0.17 --server 127.0.0.53 --ask 10.98.0.8 --client 0.0.0.0)" \
        "DELIVERED; then 10.99.0.17 port 9997: BLOCKED"
    # rule 007 denies 10.98.0.21 port 53: still
    expect "$(python3 "$HERE/dns_test.py" other.test 10.99.0.18 --server 127.0.0.53 --ask 10.98.0.21 --client 0.0.0.0)" BLOCKED
    # a DNS server of this host: not redirected, and not the system's resolver
    expect "$(learned blocked.test 10.99.0.19 --server 10.99.0.8)" "DELIVERED; then 10.99.0.19 port 9997: DELIVERED"
    expect "$(python3 "$HERE/udp_test.py" 853 10.99.0.8)" DELIVERED
    expect "$(python3 "$HERE/udp_test.py" 9997 10.99.0.8)" DELIVERED
    expect "$(refused 10.98.0.8 853)" REFUSED
    if [[ -n "$ipv6" ]]; then
        expect "$(python3 "$HERE/udp_test.py" 53 fd99::8)" DELIVERED
        expect "$(refused fd98::8 53)" REFUSED
    fi
    grep -q 'blocked.test (10.98.0.8):53: DNS query redirected to systemd-resolved' "$WORK/daemon.log" ||
        FAILED+=("the redirected query is not in the daemon's log")
    grep -q '10.98.0.8:853: DNS query refused' "$WORK/daemon.log" ||
        FAILED+=("the refused query is not in the daemon's log")
    if [[ -n "$ipv6" ]] && ! grep -q 'fd98::8:53: DNS query refused' "$WORK/daemon.log"; then
        FAILED+=("the refused query over IPv6 is not in the daemon's log")
    fi
    if grep -qE '10\.99\.0\.8\)?:(53|853): DNS query|fd99::8\)?:53: DNS query' "$WORK/daemon.log"; then
        FAILED+=("a query to this host was redirected or refused")
    fi
}

DAEMON_ARGS=("$BIN" --config-file "$WORK/config.json" --aliases-file "$WORK/aliases.json" --log-file "$WORK/daemon.log" --debug)
start_daemon "${DAEMON_ARGS[@]}"
sleep 1.5
# (the client runs as nobody with a unit: as_user)
expect "$(as_user python3 -I - 9997 < "$HERE/udp_test.py")" DELIVERED
expect "$(as_user python3 -I - 9998 < "$HERE/udp_test.py")" BLOCKED
# (it would be accepted unseen, were it taken for an answer to learn from)
expect "$(python3 "$HERE/udp_test.py" 9998 127.0.0.1 53 dnsanswer)" BLOCKED
# no process sent it: the rule on python can't apply
expect "$(python3 "$HERE/udp_test.py" 9998 127.0.0.1 0 raw)" DELIVERED
# perl, as nobody, holds the port python sends from: the datagram is
# python's (rule 001), not perl's (users have no uid 65534 in a user
# namespace)
if setpriv --reuid=65534 --regid=65534 --clear-groups true 2> /dev/null; then
    setpriv --reuid=65534 --regid=65534 --clear-groups perl -MIO::Socket::INET -e '
        my $s = IO::Socket::INET->new(LocalAddr => "0.0.0.0", LocalPort => 5353, Proto => "udp", ReuseAddr => 1)
            or die "binding 5353: $!";
        sleep 30' &
    HOLDER=$!
    sleep 0.5
    expect "$(python3 "$HERE/udp_test.py" 9998 127.0.0.1 5353 shared)" BLOCKED
    kill "$HOLDER" 2> /dev/null || true
fi
if [[ -n "$USERDB" ]]; then
    # what nobody sends there is delivered: rule 006 denies this user
    echo "as $NSS_USER, known through NSS only:"
    expect "$(setpriv --reuid=$NSS_UID --regid=$NSS_UID --clear-groups python3 -I - 9997 < "$HERE/udp_test.py")" BLOCKED
fi
if [[ "$FW" != none ]]; then
    expect "$(python3 "$HERE/udp_test.py" 9996 127.0.0.1 54)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9996 127.0.0.1 53)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9997 10.99.0.8)" DELIVERED
    if [[ -n "$RESOLVER" ]]; then
        dns_checks
    fi
    if getent passwd systemd-resolve > /dev/null; then
        redirect_checks
    else
        echo "no systemd-resolve user: the DNS.Redirect checks are skipped"
    fi
    expect "$(python3 "$HERE/tcp_reject_test.py")" "reject: OK"
    # nobody reads queue 1: with QueueBypass, all would pass
    sed -i 's/"QueueNum":0/"QueueNum":1/' "$WORK/config.json"
    sleep 2
    expect "$(python3 "$HERE/udp_test.py" 9998)" BLOCKED
    grep -q 'FwOptions.QueueNum is now 1: the daemon listens on queue 0' "$WORK/daemon.log" ||
        FAILED+=("no warning about the changed QueueNum")
fi
if [[ "$FW" == nftables ]]; then
    # rejected "with tcp reset": nft adds "meta l4proto tcp" to that rule;
    # "with icmp": "meta nfproto ipv4". The rest is rejected too
    expect "$(python3 "$HERE/udp_test.py" 9997 127.0.0.5)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9993)" BLOCKED
    if python3 -c 'import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::1", 0))' 2> /dev/null; then
        expect "$(python3 "$HERE/udp_test.py" 9993 ::1)" BLOCKED
    fi
    nft add chain inet filter admin_input '{ type filter hook input priority 10; policy accept; }'
    nft add rule inet filter admin_input tcp dport 8443 drop
    # another tool removes the daemon's table: it is back within a second,
    # without the admin's chain being touched
    nft delete table inet sentry
    sleep 3
    expect "$(python3 "$HERE/udp_test.py" 9998)" BLOCKED
    # the daemon crashes, and starts again (as systemd restarts it). (What
    # it added is kept in /run/sentryd: not in a user namespace, where /run
    # is not root's)
    if [[ -w /run ]]; then
        crash_daemon
        start_daemon "${DAEMON_ARGS[@]}"
        sleep 1.5
        expect "$(python3 "$HERE/udp_test.py" 9998)" BLOCKED
    fi
    # a counter named like an nft keyword: that rule fails, alone (it is
    # reported under the id the daemon gives it)
    python3 -I - "$WORK/system-fw.json" <<'PY'
import json, os, sys
cfg = json.load(open(sys.argv[1]))
cfg["SystemRules"][0]["Chains"][0]["Rules"].append({
    "Enabled": True, "Description": "a counter named icmp", "Target": "drop", "TargetParameters": "",
    "Expressions": [{"Statement": {"Op": "", "Name": "counter", "Values": [{"Key": "name", "Value": "icmp"}]}},
                    {"Statement": {"Op": "", "Name": "udp", "Values": [{"Key": "dport", "Value": "9995"}]}}]})
json.dump(cfg, open(sys.argv[1] + ".new", "w"))
os.replace(sys.argv[1] + ".new", sys.argv[1])
PY
    sleep 3
    expect "$(python3 "$HERE/udp_test.py" 9998)" BLOCKED
    expect "$(python3 "$HERE/udp_test.py" 9996 127.0.0.1 54)" BLOCKED
    grep -qE 'WAR .*unexpected icmp.* \([0-9a-f-]{36}\)$' "$WORK/daemon.log" ||
        FAILED+=("the rule with a counter named icmp was not reported")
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
if [[ "$FW" != none && -n "$RESOLVER" ]]; then
    # the answer to the query redirected to the resolver shows the address
    # asked as its source: the daemon knew from conntrack who sent it
    grep -q "DNS answer showing 10.99.0.20 as its source, sent by $RESOLVER (NAT)" "$WORK/daemon.log" ||
        FAILED+=("the daemon did not know who really sent the answer to the redirected query")
    grep -qE 'ads\.e2e\.test.*: blocked by the DNS server \(0\.0\.0\.0\)' "$WORK/daemon.log" ||
        FAILED+=("the daemon did not report the name the resolver blocked")
fi
LEFT=$(daemon_rules)
echo "daemon rules while running: $INSTALLED, after exit: $LEFT"
if [[ "$FW" != none ]]; then
    [[ "$INSTALLED" -ge 2 && "$LEFT" -eq 0 ]] || FAILED+=("daemon rules while running: $INSTALLED, after exit: $LEFT")
fi
if [[ "$FW" == nftables ]]; then
    AFTER=$(nft list ruleset)
    [[ "$AFTER" == *"tcp dport 8443 drop"* ]] || FAILED+=("the chain added to 'inet filter' was removed with the daemon's")
    [[ "$AFTER" != *"table inet sentry"* ]] || FAILED+=("the daemon's table was left behind")
    # (created by the daemon that crashed, from system-fw.json)
    if nft list chain inet filter input > /dev/null 2>&1; then
        FAILED+=("the chain the crashed daemon created was left behind")
    fi
fi
if [[ ${#FAILED[@]} -eq 0 ]]; then
    echo "e2e: OK"
else
    printf 'e2e: FAILED (%s)\n' "${FAILED[@]}"; cat "$WORK/daemon.log"; exit 1
fi
