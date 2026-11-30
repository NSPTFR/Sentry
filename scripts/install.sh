#!/usr/bin/env bash
# Builds and installs Sentry on this machine: the daemon (sentryd) with its
# configuration and systemd service, and the GUI (sentry-ui) with its launcher
# entry and icon. Run it as yourself: it builds with your Rust toolchain, then
# calls sudo for the installation itself.
#
#   scripts/install.sh              build and install the daemon and the GUI
#   scripts/install.sh --no-gui     the daemon alone (no Qt needed)
#   scripts/install.sh --no-daemon  the GUI alone
#   scripts/install.sh uninstall    remove what this script installed
#                                   (with --no-gui or --no-daemon: one of them)
#
# Options:
#   --no-build     install what is already built in target/release
#   --bin-dir DIR  install the programs found in DIR (nothing is built)
#   --no-start     do not enable or (re)start the service
#
# The programs go to /usr/local, the configuration to /etc/opensnitchd (the
# directory of OpenSnitch, whose setups the daemon runs as they are) and the
# unit to /etc/systemd/system.
#  - A configuration file that is already there is never replaced, and the
#    default rules are only given to a machine without a rules directory.
#  - The daemon of a new configuration trusts the GUI of the user who runs
#    this script (Server.AllowedUIDs), besides root.
#  - Uninstalling keeps the configuration and the rules.
#  - While the OpenSnitch daemon is running or enabled, sentryd is installed
#    but not started: the two cannot share the packet queue.
#
# DESTDIR=DIR installs under DIR instead of / (packaging, or a look at what
# would be installed): no root is needed and the service is left alone.
set -euo pipefail
# (the directories made on the way must be readable by everyone)
umask 022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SELF=$ROOT/scripts/install.sh
APP=io.github.nsptfr.sentry-ui

die() {
    echo "error: $*" >&2
    exit 1
}
warn() { echo "warning: $*" >&2; }

ACTION=install DAEMON=1 GUI=1 BUILD=1 START=1 BIN_DIR=
while (($#)); do
    case $1 in
        install | uninstall) ACTION=$1 ;;
        --no-gui) GUI=0 ;;
        --no-daemon) DAEMON=0 ;;
        --no-build) BUILD=0 ;;
        --no-start) START=0 ;;
        --bin-dir)
            [[ -d ${2:-} ]] || die "--bin-dir takes a directory"
            BIN_DIR=$(cd "$2" && pwd) BUILD=0
            shift
            ;;
        -h | --help)
            sed -n '2,/^set -euo/{/^#/!d;s/^# \{0,1\}//;p}' "$SELF"
            exit 0
            ;;
        *) die "unknown argument: $1 (see $0 --help)" ;;
    esac
    shift
done
((DAEMON || GUI)) || die "--no-daemon and --no-gui together leave nothing to do"

DESTDIR=${DESTDIR:-}
if [[ -n $DESTDIR ]]; then
    mkdir -p "$DESTDIR"
    DESTDIR=$(cd "$DESTDIR" && pwd)
fi
BIN=$DESTDIR/usr/local/bin
SHARE=$DESTDIR/usr/local/share
ETC=$DESTDIR/etc/opensnitchd
UNIT=$DESTDIR/etc/systemd/system/sentryd.service
cd "$ROOT"

# ---- build (as the user) ---------------------------------------------------

build() {
    # (through sudo, cargo would be root's: usually none, and target/ would
    # end up owned by root)
    [[ $EUID -ne 0 || -z ${SUDO_USER:-} ]] \
        || die "run this script without sudo: it builds as you, then calls sudo itself (or build first and pass --no-build)"
    command -v cargo > /dev/null || die "cargo not found: install Rust 1.89 or newer (https://rustup.rs)"
    local packages=()
    if ((DAEMON)); then packages+=(-p sentryd); fi
    if ((GUI)); then
        # The Qt to build against: the one QMAKE names, else the system's.
        if [[ -z ${QMAKE:-} ]]; then
            QMAKE=$(command -v qmake6 || command -v qmake-qt6 || true)
            [[ -n $QMAKE ]] || die "Qt 6 not found (no qmake6): install Qt 6.8+ and Kirigami 6 (the packages are" \
                "listed in scripts/setup-qt6-env.sh), or pass --no-gui to install the daemon alone"
            export QMAKE
        fi
        local qt
        qt=$("$QMAKE" -query QT_INSTALL_PREFIX 2> /dev/null || true)
        if [[ $qt != /usr ]]; then
            warn "the GUI is built against the Qt in ${qt:-an unknown place} ($QMAKE). Unless that Qt is installed" \
                "system-wide, the installed sentry-ui only starts with its environment loaded (see README.md)."
        fi
        packages+=(-p sentry-ui)
    fi
    echo "==> Building: cargo build --release --locked ${packages[*]}"
    cargo build --release --locked "${packages[@]}"
}

if [[ $ACTION == install ]]; then
    if ((BUILD)); then build; fi
    [[ -n $BIN_DIR ]] || BIN_DIR=$(cd "${CARGO_TARGET_DIR:-target}/release" 2> /dev/null && pwd) \
        || die "nothing is built yet (no target/release): run this script without --no-build"
    if ((DAEMON)); then
        [[ -x $BIN_DIR/sentryd ]] || die "$BIN_DIR/sentryd is missing: build it (no --no-build) or pass --no-daemon"
    fi
    if ((GUI)); then
        [[ -x $BIN_DIR/sentry-ui ]] || die "$BIN_DIR/sentry-ui is missing: build it (no --no-build) or pass --no-gui"
    fi
fi

# ---- from here on: root, unless the files are staged under DESTDIR ---------

if [[ $EUID -ne 0 && -z $DESTDIR ]]; then
    args=("$ACTION")
    ((DAEMON)) || args+=(--no-daemon)
    ((GUI)) || args+=(--no-gui)
    ((START)) || args+=(--no-start)
    [[ $ACTION != install ]] || args+=(--bin-dir "$BIN_DIR")
    command -v sudo > /dev/null || die "root is needed from here on. As root, run: $SELF ${args[*]}"
    echo "==> Root is needed for /usr/local, /etc and the service: calling sudo"
    exec sudo -- "$BASH" "$SELF" "${args[@]}"
fi

# Whether systemd runs this machine (and it is this machine we install on).
systemd() { [[ -z $DESTDIR && -d /run/systemd/system ]]; }

# put MODE FILE DESTINATION: installs a file, replacing the one of an earlier
# version.
PUT=()
put() {
    install -Dm"$1" "$2" "$3"
    PUT+=("$3")
    echo "    $3"
}

# relabel: with SELinux (Fedora), a file's label decides what may use it:
# systemd does not start a program labelled as a user's file. The files put
# since the last call get the label the policy gives their place. (GNU
# install already does; this covers the others.) Nothing to do without
# SELinux, or for a package: its own tools label what it installs.
relabel() {
    local files=("${PUT[@]}")
    PUT=()
    ((${#files[@]})) && [[ -z $DESTDIR ]] || return 0
    command -v selinuxenabled > /dev/null && selinuxenabled || return 0
    if command -v restorecon > /dev/null; then
        restorecon "${files[@]}"
        echo "    (SELinux: labelled as the policy says)"
    else
        warn "SELinux is enabled but restorecon is missing (policycoreutils): the installed files keep the" \
            "labels they were given, which may keep systemd from starting sentryd"
    fi
}

# The unit of an OpenSnitch daemon that is running or starts at boot, if any.
opensnitch_unit() {
    local unit
    for unit in opensnitch opensnitchd; do
        if systemctl is-active --quiet "$unit" 2> /dev/null || systemctl is-enabled --quiet "$unit" 2> /dev/null; then
            echo "$unit"
            return
        fi
    done
}

STATUS=0

# The default configuration, whose daemon trusts the GUI of the user who
# called sudo (and root): not another local user that would listen on the
# GUI's address. Run as root or for a package (DESTDIR), there is no such
# user: the daemon then trusts the user accounts.
install_config() {
    local uid=${SUDO_UID:-0}
    if [[ -n $DESTDIR || $uid == 0 ]]; then
        put 644 data/default-config.json "$ETC/default-config.json"
        return
    fi
    local conf
    conf=$(mktemp)
    sed "s|^\( *\"Address\":.*,\)\$|\1\n        \"AllowedUIDs\": [$uid],|" data/default-config.json > "$conf"
    grep -q "\"AllowedUIDs\": \[$uid\]" "$conf" || { rm -f "$conf"; die "unable to set Server.AllowedUIDs in the configuration"; }
    put 644 "$conf" "$ETC/default-config.json"
    rm -f "$conf"
    echo "    (the daemon trusts the GUI of uid $uid, and root: Server.AllowedUIDs)"
}

install_daemon() {
    echo "==> Installing the daemon"
    put 755 "$BIN_DIR/sentryd" "$BIN/sentryd"

    # The configuration is the user's from the first run on: what is there
    # stays as it is. (Default rules given again would allow what the user
    # stopped allowing.)
    local file had_rules=0
    if [[ -d $ETC/rules ]]; then had_rules=1; fi
    install -d "$ETC/rules"
    for file in default-config.json system-fw.json network_aliases.json; do
        if [[ -e $ETC/$file || -L $ETC/$file ]]; then
            echo "    $ETC/$file (kept: already there)"
        elif [[ $file == default-config.json ]]; then
            install_config
        else
            put 644 "data/$file" "$ETC/$file"
        fi
    done
    if ((had_rules)); then
        echo "    $ETC/rules (kept: already there)"
    else
        for file in data/rules/*.json; do
            put 644 "$file" "$ETC/rules/${file##*/}"
        done
    fi

    put 644 data/init/sentryd.service "$UNIT"
    relabel
    if [[ -n $DESTDIR ]]; then
        return
    elif ! systemd; then
        warn "systemd does not run this machine: have your init system start $BIN/sentryd (as root)"
        return
    fi
    command -v nft > /dev/null || command -v iptables > /dev/null \
        || warn "neither nft nor iptables is installed: the daemon needs one of them to intercept connections"
    systemctl daemon-reload
    local other
    other=$(opensnitch_unit)
    if [[ -n $other ]]; then
        warn "the OpenSnitch daemon ($other.service) is running or enabled, and two daemons cannot share the" \
            "packet queue: sentryd is installed but not started. To switch to it:"
        echo "    sudo systemctl disable --now $other && sudo systemctl enable --now sentryd" >&2
    elif ((!START)); then
        if systemctl is-active --quiet sentryd; then
            echo "    sentryd.service keeps running the previous version; to switch: sudo systemctl restart sentryd"
        else
            echo "    sentryd.service is not started (--no-start); to do it: sudo systemctl enable --now sentryd"
        fi
    else
        systemctl enable --quiet sentryd
        systemctl restart sentryd
        # (a daemon that cannot run gives up within a moment)
        sleep 2
        if systemctl is-active --quiet sentryd; then
            echo "    sentryd.service is enabled and running"
        else
            warn "sentryd.service did not stay up: see journalctl -u sentryd and /var/log/opensnitchd.log"
            STATUS=1
        fi
    fi
}

install_gui() {
    echo "==> Installing the GUI"
    put 755 "$BIN_DIR/sentry-ui" "$BIN/sentry-ui"
    put 644 "data/desktop/$APP.desktop" "$SHARE/applications/$APP.desktop"
    put 644 "data/desktop/$APP.metainfo.xml" "$SHARE/metainfo/$APP.metainfo.xml"
    put 644 "data/desktop/$APP.svg" "$SHARE/icons/hicolor/scalable/apps/$APP.svg"
    relabel
    # (icon caches are compared with the date of the theme's directory)
    touch "$SHARE/icons/hicolor"
}

# drop FILE...: removes the files of the list that exist.
DROPPED=0
drop() {
    local file
    for file; do
        if [[ -e $file || -L $file ]]; then
            rm -f -- "$file"
            echo "    removed $file"
            DROPPED=1
        fi
    done
}

uninstall_daemon() {
    echo "==> Removing the daemon"
    DROPPED=0
    if systemd && [[ -e $UNIT ]]; then
        # (the daemon removes its firewall rules as it stops)
        if systemctl disable --quiet --now sentryd; then
            echo "    stopped and disabled sentryd.service"
        else
            warn "sentryd.service could not be stopped"
            STATUS=1
        fi
    fi
    drop "$UNIT" "$BIN/sentryd"
    if systemd; then systemctl daemon-reload; fi
    ((DROPPED)) || echo "    nothing to remove"
    if [[ -d $ETC ]]; then
        echo "    kept $ETC (your configuration and rules, and OpenSnitch's); to delete it: sudo rm -r $ETC"
    fi
}

uninstall_gui() {
    echo "==> Removing the GUI"
    DROPPED=0
    drop "$BIN/sentry-ui" "$SHARE/applications/$APP.desktop" "$SHARE/metainfo/$APP.metainfo.xml" \
        "$SHARE/icons/hicolor/scalable/apps/$APP.svg"
    if ((DROPPED)); then
        touch "$SHARE/icons/hicolor"
        echo "    each user's settings (~/.config/sentry-ui) and autostart entry" \
            "(~/.config/autostart/$APP.desktop) are theirs to remove"
    else
        echo "    nothing to remove"
    fi
}

if [[ $ACTION == install ]]; then
    if ((DAEMON)); then install_daemon; fi
    if ((GUI)); then install_gui; fi
    if ((STATUS)); then
        echo "==> Installed, but the service is not running (see the warning above)"
    else
        echo "==> Done"
    fi
    if ((GUI)); then
        echo "    The daemon asks its questions to the GUI: start \"Sentry\" from the application menu, or run sentry-ui."
    else
        echo "    The daemon asks its questions to a GUI: sentry-ui (this script without --no-gui) or opensnitch-ui."
    fi
    echo "    To remove what was installed: scripts/install.sh uninstall"
else
    if ((DAEMON)); then uninstall_daemon; fi
    if ((GUI)); then uninstall_gui; fi
fi
exit "$STATUS"
