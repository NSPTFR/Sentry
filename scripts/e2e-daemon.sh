# Sourced by the e2e scripts, after they set WORK: starts and stops the
# daemon they test, which logs to $WORK/daemon.log.
#   start_daemon <sentryd command line>   sets DAEMON (its pid)
#   stop_daemon
#   crash_daemon                          kills it (SIGKILL): no clean stop
#   cleanup_daemon                        in the script's EXIT trap
#   as_user <command>                     runs a test client
# Problems found are added to DAEMON_PROBLEMS.
#
# By default the daemon is a child of the script. With SENTRYD_UNIT=<unit
# file> (as root, with systemd running), it is a service made from that unit
# instead, to test its sandbox: only ExecStart changes, Restart is off, the
# service joins the script's network namespace, and $WORK is writable for
# it. Then:
#  - the clients run as nobody: the daemon must see another user's processes;
#  - the service must have fewer capabilities than root, be able to write
#    the configuration directory, /var/log, /run/sentryd and $WORK, and not
#    /usr, /etc or the homes;
#  - it must still be running when it is stopped, and its log must have no
#    permission error.
# The unit's ConfigurationDirectory is created if it is not there (and then
# removed, if still empty).

DAEMON=
DAEMON_UNIT=
DAEMON_PROBLEMS=()
CONFIG_DIR_CREATED=false
SENTRYD_UNIT=${SENTRYD_UNIT:+$(realpath "$SENTRYD_UNIT")}

start_daemon() {
    if [[ -z "$SENTRYD_UNIT" ]]; then
        "$@" &
        DAEMON=$!
        return
    fi
    local arg
    for arg in "$@"; do
        # (ExecStart has its own quoting and expansions)
        [[ "$arg" =~ ^[[:alnum:]/._:,=+-]+$ ]] || { echo "e2e: '$arg' cannot be put in ExecStart" >&2; exit 1; }
    done
    [[ -e /etc/opensnitchd ]] || CONFIG_DIR_CREATED=true
    DAEMON_UNIT=sentryd-e2e-$$.service
    local units=/run/systemd/system
    cp "$SENTRYD_UNIT" "$units/$DAEMON_UNIT"
    mkdir -p "$units/$DAEMON_UNIT.d"
    cat > "$units/$DAEMON_UNIT.d/e2e.conf" <<EOF
[Service]
ExecStart=
ExecStart=$*
Restart=no
NetworkNamespacePath=/proc/$$/ns/net
ReadWritePaths=$WORK
EOF
    systemctl daemon-reload
    systemctl start "$DAEMON_UNIT" || true
    DAEMON=$(systemctl show -P MainPID "$DAEMON_UNIT")
    if [[ "$DAEMON" == 0 ]]; then
        DAEMON_PROBLEMS+=("the service did not start")
        journalctl -u "$DAEMON_UNIT" --no-pager -n 30 || true
        return
    fi
    # (with Type=simple, the process is still systemd's until it runs the
    # daemon, in its sandbox)
    local bounding mine path i
    for i in $(seq 50); do
        [[ "$(readlink "/proc/$DAEMON/exe" 2> /dev/null)" != "$1" ]] || break
        sleep 0.1
    done
    bounding=$(awk '/^CapBnd:/ {print $2}' "/proc/$DAEMON/status" || true)
    mine=$(awk '/^CapBnd:/ {print $2}' /proc/self/status)
    echo "the service's capabilities: $bounding (root's: $mine)"
    [[ "$bounding" != "$mine" ]] || DAEMON_PROBLEMS+=("the service has all of root's capabilities")
    for path in /etc/opensnitchd /etc/opensnitchd/rules /var/log /run/sentryd "$WORK"; do
        [[ "$(mount_of "$path")" == rw ]] || DAEMON_PROBLEMS+=("the service cannot write $path ($(mount_of "$path"))")
    done
    for path in /usr /etc /home /root; do
        [[ "$(mount_of "$path")" == ro ]] || DAEMON_PROBLEMS+=("the service can write $path ($(mount_of "$path"))")
    done
}

# ro or rw: the mount <path> is on, as the service sees it. (Not test -w:
# for root, it says writable on a read-only mount.)
mount_of() {
    nsenter -t "$DAEMON" -m findmnt -no OPTIONS -T "$1" 2>&1 | cut -d, -f1
}

stop_daemon() {
    if [[ -z "$DAEMON_UNIT" ]]; then
        kill -TERM "$DAEMON"
        wait "$DAEMON" || true
        return
    fi
    local state denied
    state=$(systemctl show -P ActiveState "$DAEMON_UNIT")
    [[ "$state" == active ]] || DAEMON_PROBLEMS+=("the service was $state ($(systemctl show -P Result "$DAEMON_UNIT")) before it was stopped")
    systemctl stop "$DAEMON_UNIT"
    denied=$(grep -E 'Permission denied|Operation not permitted|Read-only file system|os error (1|13|30)\)' "$WORK/daemon.log" || true)
    [[ -z "$denied" ]] || DAEMON_PROBLEMS+=("the daemon ran into its sandbox: $denied")
    if [[ ${#DAEMON_PROBLEMS[@]} -ne 0 ]]; then
        journalctl -u "$DAEMON_UNIT" --no-pager -n 30 || true
    fi
}

crash_daemon() {
    if [[ -z "$DAEMON_UNIT" ]]; then
        kill -KILL "$DAEMON"
        wait "$DAEMON" 2> /dev/null || true
        return
    fi
    systemctl kill -s KILL "$DAEMON_UNIT"
    local i
    for i in $(seq 50); do
        [[ "$(systemctl show -P ActiveState "$DAEMON_UNIT")" == active ]] || break
        sleep 0.1
    done
    systemctl reset-failed "$DAEMON_UNIT" 2> /dev/null || true
}

cleanup_daemon() {
    if [[ -z "$DAEMON_UNIT" ]]; then
        [[ -z "$DAEMON" ]] || kill "$DAEMON" 2> /dev/null || true
        return
    fi
    systemctl stop "$DAEMON_UNIT" 2> /dev/null || true
    systemctl reset-failed "$DAEMON_UNIT" 2> /dev/null || true
    rm -rf "/run/systemd/system/$DAEMON_UNIT" "/run/systemd/system/$DAEMON_UNIT.d"
    systemctl daemon-reload
    if $CONFIG_DIR_CREATED; then
        rmdir /etc/opensnitchd/rules /etc/opensnitchd 2> /dev/null || true
    fi
}

as_user() {
    if [[ -n "$SENTRYD_UNIT" ]]; then
        setpriv --reuid=65534 --regid=65534 --clear-groups -- "$@"
    else
        "$@"
    fi
}
