# Sentry

Sentry is an interactive application firewall for Linux, written in Rust: a
daemon, `sentryd`, and a GUI for KDE Plasma, `sentry-ui`. The daemon
intercepts every new outgoing connection, finds the process behind it, and
allows or denies it according to your rules. Connections no rule covers are
sent to the GUI so you can decide what to do. The two talk over gRPC
(`proto/ui.proto`).

![The GUI's Nodes page: the local daemon, its state and its statistics](1.png)

## Features

| Area | Status |
| --- | --- |
| NFQUEUE packet interception | Pure Rust nfnetlink client, no `libnetfilter_queue` C dependency. Verdicts are sent by packet id, so a packet held while the user decides doesn't block the queue. |
| Process lookup | Two methods. `proc`: `NETLINK_INET_DIAG` (sock_diag) socket lookup, with `/proc/net/*` as fallback, then a scan of `/proc/<pid>/fd`. `ebpf`: kprobes on `tcp_connect`, `udp_sendmsg` and `udpv6_sendmsg` record the process of each connection before its first packet leaves, so finding it is one map lookup, also for processes that close their socket at once; what they did not see falls back to `proc`. With Linux 5.8, other probes track execs and forks, and the daemon reads each program as it starts: a connection is given to the program that sent it even when its process exits or runs another program right after (see `ProcMonitorMethod` in [Configuration](#configuration)). The probes are assembled by the daemon and fitted to the running kernel with its BTF: no BPF compiler or object files. A datagram sent from a UDP port that several sockets share (`SO_REUSEADDR`, which any user may set, as avahi-daemon does on 5353) is given to the socket of the user the kernel says sent it; if that user has several, its process is unknown, rather than the program of the oldest one. Path, args, cwd, env, uid, process tree and MD5/SHA1 checksums. Processes are cached and checked on every lookup against their start time and their program (an `exec` keeps the PID and the start time), so neither a reused PID nor a process that became another program is mistaken for the old one. |
| Rules | All operator types (`simple`, `regexp`, `network`, `list`, `lists`, `range`) and all operands: `process.*`, `user.*` (a `user.name` is resolved as the system does, through NSS: users of LDAP, sssd or systemd-homed too), `dest.*`, `source.*`, `protocol`, `iface.*`, `process.env.*`, hashes, lists. Rule precedence, temporary rules (`5m`, `1h`, …), `once` (an answer to the GUI's question, for that connection only: a GUI's rule change to `once` is refused) / `until restart` / `always`, live reload of the rules directory, network aliases (`LAN`, `MULTICAST`). |
| Blocklists | Domain (hosts format, `*.wildcard`, globs), regexp, IP, network and MD5 lists, reloaded when the files change. |
| DNS | Learns from DNS answers (A/AAAA, through CNAME chains) which name each address was given for, to match connections by hostname. Only the system's resolvers are believed (the nameservers of `/etc/resolv.conf`, and when that is systemd-resolved's stub, `127.0.0.53` or `127.0.0.54`, the servers it forwards to, from `/run/systemd/resolve/resolv.conf`), answering this host's queries: the firewall queues only the replies of connections this host started, after its input filter chains, and the daemon asks conntrack which host really answered, whatever NAT did to the packet. Of an answer, only the addresses its question resolved to are kept, under the question's name. A DNS query is named after its question only when it goes to the system's resolver. systemd-resolved (252 or later) also tells the daemon what it resolves, on its monitor (`resolvectl monitor`'s): the names that programs get from it without a DNS packet, through nss-resolve (glibc's module on Arch and Fedora: varlink) or over DNS over TLS, are learned too. A connection to an address without a name waits at most 20 ms for what systemd-resolved has already sent to be read: it can answer a program before the daemon has read the monitor. A server that filters names (NextDNS, among others) answers 0.0.0.0 (A) and :: (AAAA) for a name it blocks: those addresses name nothing (a program that connects anyway goes to this host), and the name is an event of the built-in rule `dns-blocked-by-server` (denied), once a minute at most for each name, named after the program the answer went to when the daemon read it on its way there, after systemd-resolved when it read it from its monitor (which does not say who asked). The GUI lists the names answered, resolved or blocked (task `dns-monitor`: the last 1000, with how many times and when). |
| DNS through systemd-resolved | `DNS.Redirect`: the firewall sends this host's DNS queries to another server to systemd-resolved instead (port 53: to its stub over IPv4, and over IPv6 to [::1]:53, where it listens too when the daemon runs it), and refuses those it cannot send there (port 53 over IPv6 otherwise, DNS over TLS or QUIC on port 853); systemd-resolved's own queries, and those to this host's addresses, go their way. The daemon writes each one in its log, and the events name the rule that let it through (`dns-redirected-to-systemd-resolved`) or refused it (`dns-only-through-systemd-resolved`). `DNS.Resolved`: the daemon runs systemd-resolved as the system's resolver, with every setting of resolved.conf (servers, DNS over TLS, DNSSEC, domains, LLMNR, Multicast DNS, cache, stub listener...) from its configuration (the GUI's Node Configuration), and puts back what it changed when told to stop. The GUI shows the state of systemd-resolved, as `resolvectl status`, `show-server-state` and `statistics` do: its settings, global and per interface, its servers, its statistics, and whether the daemon sends the queries to it and follows it. |
| Built-in rules | What the daemon allows by itself when no rule of yours matches, instead of asking or applying the default action. `libvirt-dnsmasq`: the dnsmasq that libvirt runs for each virtual network (the system's `dnsmasq` with `--conf-file=/var/lib/libvirt/dnsmasq/<network>.conf`) answers its virtual machines' DHCP and DHCPv6 requests and forwards their DNS queries: with a `deny` default action, the virtual machines got no address otherwise (its ping of an address before offering it, from a raw socket whose process is not found, still gets the default action: denied, it delays the offer by 3 seconds). A rule of yours that matches comes first, one denying dnsmasq too. The events name the rule. |
| GUI protocol | Ping with statistics, AskRule, Subscribe, PostAlert (gzip) and the bidirectional Notifications stream: rule changes, config changes, interception on/off, firewall reload, tasks. Unix, abstract unix and TCP sockets, with optional TLS (`tls-simple`, `tls-mutual`). |
| System firewall | nftables (applied atomically via `nft -f`) or iptables interception rules, plus the user chains and rules from `system-fw.json`: tcp/udp/sctp/dccp ports, ip/ip6 addresses, interfaces, meta, ct, icmp, log, limit, quota, counters, notrack, ether, and verdicts including NAT, redirect, tproxy, jump and queue. A `reject with tcp reset`, to which nft adds a match for TCP only, is followed by a plain `reject` of the rest of what the rule matches, and in inet, bridge and netdev tables a `reject with icmp` (IPv4 only) or `icmpv6` (IPv6 only) by the closest `icmpx` one, so the rule takes every packet it matches. What the daemon cannot translate as written is an error, not rewritten: an unknown chain hook or type, and a definition of the interception chains (`mangle_output`, `dns_input` of `inet sentry`) that would move them. Rules a tool flushes are re-applied by a periodic checker. Only the daemon's own table (`inet sentry`) is replaced as a whole; in any other table, the daemon adds and deletes only its own chains and rules, so what someone else put there stays. It never flushes the ruleset. |
| Tasks | pid-monitor, sockets-monitor, node-monitor, resolved-monitor and dns-monitor started from the GUI, plus the tasks file (`Tasks.ConfigPath`) with live reload. |
| Event loggers | syslog, remote and remote_syslog (TCP/UDP, IPv4 or IPv6), in CSV, JSON, RFC5424 or RFC3164 format. An event is always one line: separators, quotes and control characters in a value (a command line, a path) are quoted or escaped. |
| Socket kill / conntrack flush | `SOCK_DESTROY` of the rejected connection's socket (matched by addresses and ports) for `reject` verdicts, and conntrack flush (`FlushConnsOnStart`). |

### Limitations and details

- **Process monitor:** `proc` or `ebpf`. Any other `ProcMonitorMethod`
  gives a warning and `proc`, and so does `ebpf` when the probes cannot be
  loaded (see the requirements in [Installing](#installing)).
- **eBPF probes:** they track execs and forks, not exits, and don't see
  ICMP, SCTP and raw sockets, whose processes are looked up in `/proc`.
- **DNS** is learned from intercepted DNS answers (of the system's
  resolvers) and from systemd-resolved's monitor: see DNS in
  [Features](#features).
- **Tasks:** the downloader and IOC-scanner tasks of a tasks file are
  skipped with a warning. A pid-monitor task ends with an error when the
  process exits.
- **System firewall:**
  - The `Position` of system firewall rules is kept in the file but not
    used: rules are applied in file order.
  - With iptables, only the legacy `Rule` entries of `system-fw.json` are
    applied, directly in the named chain, and they honour `Enabled`.
  - `nft` can't express the `stop` verdict: rules using it are reported as
    errors.
  - Queue rules use `queue num N bypass`, which old `nft` releases (0.9.x)
    also accept.
- **Which DNS answers name addresses:** only the system's resolvers,
  answering this host (see DNS in [Features](#features)). Hence:
  - a program that asks another DNS server than the system's (`dig
    @9.9.9.9 ...`) does not name the addresses it gets for the others;
  - a query to another server is matched as a connection to that server,
    not to the name it asks (in a datagram to any address, a question
    names nothing): a rule made from a prompt about such a query sees the
    address;
  - a datagram from port 53 on its way out is matched like any connection.

## The GUI: `sentry-ui`

The GUI is designed for KDE Plasma and built on Qt 6 and Kirigami. It
speaks English, Dutch, French, German, Italian, Portuguese and Spanish,
in the system's language (`LANGUAGE`, else `LC_ALL`, `LC_MESSAGES` or `LANG`): the
catalogues are built into the program (see [Translations](docs/gui-architecture.md#translations)). The
messages of the daemons and of the GUI's core (errors, alerts) stay in
English.

- **Connection prompt:** asks what to do with new connections. Its targets
  are the executable, command line, host, `*.domain`, IP/network, port,
  user and PID. Advanced conditions, durations and a
  countdown with a default answer complete it.
- **Events:** a live view of connections, with statistics by host,
  application, address, port, user and protocol, each opening the matching
  events. The names the DNS server blocks are there too, denied by the
  rule `dns-blocked-by-server` (protocol DNS, address 0.0.0.0 or ::).
- **Rules:** manage rules on every node; create, edit, duplicate,
  enable/disable, apply to other nodes, import and export as JSON files.
- **Nodes:** per-daemon status, configuration, interception pause/resume,
  live system monitor, sockets view, systemd-resolved's state, the DNS
  names answered (resolved or blocked by the server, filtered by state)
  and process details.
- **System firewall:** the nftables configuration of each node (policies,
  chains, rules). Denying inbound connections still lets in local and
  established ones, and the DHCP, DHCPv6 and DNS requests of libvirt's
  virtual machines (from the `virbr*` bridges, to the dnsmasq of their
  network): in nftables, an accept in another table, such as libvirt's
  own, cannot undo the drop of Sentry's chain. Denying inbound or outbound
  connections still lets through IPv6's neighbour and router discovery
  and its multicast listener messages, which conntrack does not track:
  without them, IPv6 stops working.
- **Desktop integration:** Plasma system tray (StatusNotifierItem), desktop
  notifications, autostart, single instance, and the Plasma style when
  running on KDE.

![Editing a rule: its action, its duration and its conditions](2.png)

```sh
source /opt/qt6/env.sh                 # see scripts/setup-qt6-env.sh if your distribution lacks Qt 6.8+/Kirigami 6
cargo build --release -p sentry-ui
./target/release/sentry-ui             # listens on unix:///tmp/sentry-ui.sock by default
```

On Plasma, the GUI uses the Plasma style when `qqc2-desktop-style` (KF6) is
installed, and Kirigami's own style otherwise. The `/opt/qt6` prefix made by
`scripts/setup-qt6-env.sh` doesn't see your distribution's copy, so a build
run from it always uses Kirigami's style.

To install the GUI with its launcher entry, icon and AppStream metadata (build
it against your distribution's Qt: a binary built in the `/opt/qt6`
environment only runs with that environment loaded), run
`scripts/install.sh --no-daemon` (see [Installing](#installing)), or by hand:

```sh
sudo install -Dm755 target/release/sentry-ui /usr/local/bin/sentry-ui
sudo install -Dm644 data/desktop/io.github.nsptfr.sentry-ui.desktop /usr/local/share/applications/io.github.nsptfr.sentry-ui.desktop
sudo install -Dm644 data/desktop/io.github.nsptfr.sentry-ui.metainfo.xml /usr/local/share/metainfo/io.github.nsptfr.sentry-ui.metainfo.xml
sudo install -Dm644 data/desktop/io.github.nsptfr.sentry-ui.svg /usr/local/share/icons/hicolor/scalable/apps/io.github.nsptfr.sentry-ui.svg
```

The desktop file gives the window its icon in the task manager and lets you
configure Sentry's notifications in System Settings. "Start automatically"
(in the tray menu or the settings) then starts the installed `sentry-ui` at
login.

Only root (the daemons) and your user can connect to the GUI's unix socket.
`--socket ADDRESS` listens elsewhere for one run, without changing the
settings. The GUI keeps its settings in `~/.config/sentry-ui/settings.json`. Its
architecture and internal API are described in
[`docs/gui-architecture.md`](docs/gui-architecture.md).

## Layout

```
proto/ui.proto              gRPC protocol between the daemon and the GUI
crates/sentry-proto         generated tonic/prost bindings (protoc is vendored)
crates/sentryd              the daemon (library + `sentryd` binary)
  src/netfilter             NFQUEUE over raw nfnetlink
  src/netlink               sock_diag lookups, SOCK_DESTROY, conntrack flush
  src/netstat.rs            /proc/net parser (fallback of the socket lookups)
  src/packet.rs, dns.rs     IPv4/IPv6/TCP/UDP/... decoding, DNS parsing & tracking
    dns/resolved.rs         names from systemd-resolved's monitor (varlink)
    dns/status.rs           systemd-resolved's settings, servers and statistics (varlink)
  src/procmon               /proc inspection, inode -> pid lookup, process cache
    ebpf/                   eBPF monitor: BPF assembler, kernel BTF reader, probes, exec tracking, bpf(2) calls
  src/conman.rs             connection = packet + process
  src/rule                  operators, lists, aliases, loader (live reload)
  src/firewall              nftables / iptables management, system-fw.json
  src/ui                    gRPC client to the GUI: ping, ask, alerts, notifications
  src/tasks                 GUI-driven monitor tasks
  src/statistics.rs, loggers.rs, config.rs, core.rs, log.rs
crates/sentry-ui-core       GUI core without Qt: gRPC server for daemons, prompts, rules, storage
crates/sentry-ui            GUI: Qt 6 / Kirigami app (cxx-qt bridge + QML)
  src/main.rs               entry point: arguments, settings, single instance, core start
  qml/                      pages, dialogs and components (Kirigami)
  src/bridge                QML <-> core bridge: Api backend, list models
  src/integration.rs        tray icon, desktop notifications, autostart, single instance, signals
  cpp/app.cpp               the Qt application (called from main.rs): QApplication, style, QML engine
data/                       default config, system firewall config, aliases, rules, systemd unit
scripts/e2e-nfqueue.sh      end-to-end test against the real kernel in a network namespace
scripts/e2e-gui.sh          end-to-end test of the daemon and the GUI protocol (headless GUI core)
scripts/e2e-daemon.sh       how both run the daemon: directly, or as a service in the unit's sandbox
scripts/e2e-service.sh      checks that the installed service runs in its sandbox
scripts/install.sh          builds and installs the daemon and the GUI, or removes them
packaging/arch/             Arch Linux packages (PKGBUILD)
```

## Building

```sh
cargo build --release
# binary: target/release/sentryd
```

You need Rust 1.89 or newer (the `rust-version` of `Cargo.toml`, which the
dependencies of `Cargo.lock` need). `protoc` comes vendored through `protoc-bin-vendored`,
so no system packages are required to build.

## Installing

```sh
scripts/install.sh              # builds the daemon and the GUI, then installs them (calls sudo)
scripts/install.sh --no-gui     # the daemon alone: no Qt needed
scripts/install.sh uninstall    # removes them; the configuration and the rules stay
```

Run it as yourself. The programs go to `/usr/local`, the configuration to
`/etc/sentryd`, and the `sentryd` service is enabled and started. The
script never replaces a configuration file that is already there, and gives
the default rules only to a machine without a rules directory. A new
configuration gets your uid in `Server.AllowedUIDs`: the daemon then
connects to your GUI only (and to root's). The service runs the daemon in a sandbox (see
[The service's sandbox](#the-services-sandbox)). With SELinux (Fedora), the
installed files get the labels the policy sets for their place
(`restorecon`). `scripts/install.sh --help` lists the options.

The same by hand, for the daemon (these `cp` replace an existing
configuration):

```sh
sudo install -m 755 target/release/sentryd /usr/local/bin/
sudo mkdir -p /etc/sentryd/rules
sudo cp data/default-config.json data/system-fw.json data/network_aliases.json /etc/sentryd/
sudo cp data/rules/*.json /etc/sentryd/rules/
sudo cp data/init/sentryd.service /etc/systemd/system/
# with SELinux (a file cp replaces keeps its label, and systemd does not
# start a program labelled as a user's file)
sudo restorecon -R /usr/local/bin/sentryd /etc/sentryd /etc/systemd/system/sentryd.service
sudo systemctl enable --now sentryd
```

Then start the GUI: `sentry-ui` (see [The GUI](#the-gui-sentry-ui)). By
default it listens on `unix:///tmp/sentry-ui.sock`, which is the address in
`default-config.json`.

Requirements: Linux with `CONFIG_NETFILTER_NETLINK_QUEUE`, `CONFIG_INET_DIAG`
(plus `CONFIG_INET_DIAG_DESTROY` for `reject`), and `nft` or `iptables`
installed. Run `sentryd --check-requirements` to check your kernel.

The `ebpf` process monitor also needs Linux 5.4 or newer with kernel BTF
(`/sys/kernel/btf/vmlinux`, `CONFIG_DEBUG_INFO_BTF`), kprobes
(`CONFIG_KPROBES`, `CONFIG_BPF_EVENTS`), an x86_64 or 64-bit Arm (little
endian) machine, a kernel not locked down in `confidentiality` mode, and a
daemon running as root (`CAP_BPF` and `CAP_PERFMON`, or `CAP_SYS_ADMIN`).
Its tracking of execs needs Linux 5.8 (BPF ring buffers); without it, the
monitor works without tracking, and the daemon logs why.
Distribution kernels have had BTF since about 2020. The service gives the
daemon `CAP_BPF` and `CAP_PERFMON`, which Linux has had since 5.8. Before
5.8, the probes need `CAP_SYS_ADMIN`, which the service doesn't give (see
[The service's sandbox](#the-services-sandbox)). Without it, the daemon
logs that `ebpf` is not available and uses `/proc`.

### Arch Linux packages

`packaging/arch/PKGBUILD` builds two packages from the last commit of this
repository: `sentryd` (the daemon and its service) and `sentry-ui` (the
GUI).

```sh
cd packaging/arch
makepkg -si                       # builds, tests, then installs both
sudo systemctl enable --now sentryd
```

The programs go to `/usr/bin`, the service to `/usr/lib/systemd/system`.
The package owns the three configuration files of `/etc/sentryd` (pacman
keeps your changes, and puts a new version beside them as `.pacnew`), but
not the rules: a machine without `/etc/sentryd/rules` gets the default
rules once, at the first installation. The package's configuration has no
`Server.AllowedUIDs`: the daemon connects to the GUI of any user account.
On a machine shared with others, add your uid.

To switch from `scripts/install.sh`: run `scripts/install.sh uninstall`,
then remove the configuration files it left, which pacman refuses to
replace (the rules stay):

```sh
sudo rm /etc/sentryd/default-config.json /etc/sentryd/system-fw.json /etc/sentryd/network_aliases.json
```

## Usage

```
sentryd [--config-file /etc/sentryd/default-config.json] [--rules-path DIR]
        [--ui-socket unix:///tmp/sentry-ui.sock] [--queue-num N] [--workers 16]
        [--fw-config-file FILE] [--aliases-file FILE] [--no-live-reload]
        [--log-file FILE] [--log-utc true|false] [--log-micro]
        [--debug | --warning | --important | --error] [--check-requirements]
```

The single-dash spelling (`-debug`, `-rules-path`) is also accepted.

### The GUI's address

The daemon is the client of the GUI: it connects to `Server.Address`, every
second while it isn't connected. The default address, `/tmp/sentry-ui.sock`, is
in a directory every user can write to, and so is an abstract socket or a
port of `127.0.0.1`: while your GUI isn't running, another local user can
listen there. Whoever answers the daemon sees every connection of the
machine, decides which are allowed, and can change the daemon's rules and
configuration, which it applies as root.

So on a local address, the daemon checks which user listens (the socket's
credentials, or for TCP the owner of the server's socket) and connects only
to root, its own user, and the users of `Server.AllowedUIDs` (or, without
that list, the user accounts, not the system accounts of services, `nobody`
or systemd's dynamic users). A refused GUI is logged once, with the uid to
add if it is yours:

```
not connecting to the GUI on unix:///tmp/sentry-ui.sock: uid 1001 listens there, and only root and Server.AllowedUIDs (1000) are trusted. If that GUI is yours, add 1001 to "AllowedUIDs" in the "Server" section of the configuration
```

On a machine where other people have accounts, list yours in
`Server.AllowedUIDs`, or give the GUI an address in a directory only you can
write to (e.g. `unix:///run/user/1000/sentry-ui.sock`, which the GUI offers
in its settings when the directory exists). A GUI on another machine
can't be checked that way: use TLS (`tls-simple` or `tls-mutual`).

A GUI the daemon no longer trusts (the configuration changes its address,
its authentication or `Server.AllowedUIDs`) is disconnected at once: what
it sends afterwards, an answer to a prompt included, is ignored.

Even a trusted GUI doesn't choose where the daemon writes as root: it can't
change `Rules.Path` or `FwOptions.ConfigPath`, and sends the log
(`Server.LogFile`) only to `/dev/stdout` or a `.log` file of `/var/log`.
Those are set in the configuration file.

### The service's sandbox

The daemon runs as root and reads what the network and every process send
it, so `sentryd.service` limits what a flaw in it could do:

- **Capabilities:** only the ones the daemon uses:
  - `CAP_NET_ADMIN` for the packet queue, the firewall rules, conntrack, and
    closing sockets;
  - `CAP_NET_RAW` for iptables-legacy;
  - `CAP_SYS_PTRACE` and `CAP_DAC_OVERRIDE` to read the `/proc` of other
    users' processes and to connect to the GUI's socket;
  - `CAP_BPF` and `CAP_PERFMON` for the `ebpf` process monitor.

  The system calls that would use `CAP_SYS_PTRACE` beyond `/proc`, such as
  `ptrace` or `process_vm_readv`, are refused.
- **Files:** the system is read-only, except `/etc/sentryd` (created if
  needed), `/var/log` and `/run/sentryd`. Homes are read-only and devices
  hidden. The files the daemon creates, its log among them, are readable by
  root only.
- **The rest:** kernel tunables are read-only. The daemon can't load
  kernel modules, read the kernel log or set the clock. It gets no new
  privileges, and no sockets other than unix, IP and netlink.

So `Rules.Path`, `Server.LogFile` and the firewall configuration have to stay
in `/etc/sentryd` or `/var/log`. Elsewhere, the daemon can't write them.
What `DNS.Resolved` changes in `/etc` is done by `sentryd-dns.service`, a
unit the daemon starts, which can write `/etc` but has no capabilities and
no network.
`/tmp` is the system's, for the GUI's default address
(`unix:///tmp/sentry-ui.sock`).

Stopping the service signals the daemon alone (`KillMode=mixed`): the `nft`
or `iptables` commands it runs as it exits, to remove its rules, are not
killed with it. Whatever still runs after 10 seconds is.

To loosen it, add a drop-in rather than editing the unit:
`sudo systemctl edit sentryd`, then for example:

```ini
[Service]
# eBPF on a kernel older than 5.8
CapabilityBoundingSet=CAP_SYS_ADMIN
# a log file elsewhere
ReadWritePaths=/srv/log
```

A `CapabilityBoundingSet=` line in a drop-in adds to the unit's list.
`systemd-analyze security sentryd` rates the result: the unit scores 3.2
("OK"), against 9.4 ("UNSAFE") without the sandbox.

### Configuration

Notable keys of `default-config.json`:

- `Server.Address`: GUI address: `unix:///path`, `unix-abstract:name` (also `unix:@name`) or `host:port`.
- `Server.AllowedUIDs`: the users whose GUI the daemon connects to on a local
  address (unix or abstract socket, TCP to this machine), besides root. When the list is absent or empty, the daemon trusts the user accounts
  (`UID_MIN` to `UID_MAX` of `/etc/login.defs`, 1000 to 60000 by default) and
  refuses the system accounts. See [The GUI's address](#the-guis-address).
- `Server.LogFile`: the daemon's log (the standard output if empty). It has
  one line per message: control characters, from a program's path for
  instance, are escaped. A symbolic link in place of the file isn't followed
  (but those of `/dev`, such as `/dev/stderr`).
- `Server.Authentication`: `simple`, `tls-simple` or `tls-mutual`, with `TLSOptions`.
  `SkipVerify` isn't supported; Sentry always verifies the server certificate.
  TLS also applies to unix sockets; the GUI's
  certificate must then be valid for `localhost`.
- `DefaultAction` / `DefaultDuration`: what to do when the GUI isn't connected.
- `InterceptUnknown`: when the process of a connection can't be found,
  `false` (default) applies the default action, which no rule on the
  process can then override, and logs a warning (at most one a minute per
  destination, 20 a minute); `true` asks the GUI, which then shows no
  program.
- `ProcMonitorMethod`: `proc` (default) or `ebpf`. A change applies at once;
  if the eBPF probes cannot be loaded, the daemon says why (log and GUI
  alert) and uses `proc`. `proc` looks for the socket of a connection when
  its first packet is queued: a program that sends a datagram and exits, or
  runs another program, at once is not found (or, if the other program
  inherited the socket, mistaken for it), and its connection gets the
  default action without the GUI being asked (see `InterceptUnknown`). `ebpf` records the sender as it sends and, with exec tracking,
  reads each program as it starts. In a test (40 senders of each kind, on a
  4-core machine), it found all the Python senders that exited or exec'd
  right after sending (`proc`: almost none), and about 80% of the C ones,
  which live a few hundred microseconds; the others were unknown, never
  another program. Tracking costs the daemon about 100 µs of CPU per exec
  on the machine (some 10% of a core at 1000 execs per second).
- `Firewall`: `nftables` (default) or `iptables`. Sentry also accepts `none`,
  which leaves the system firewall alone. In that case you must queue traffic
  to `FwOptions.QueueNum` yourself: new outgoing connections, and for names,
  DNS answers after your input filter chains (`udp sport 53 ct state
  established ct direction reply`).
  A redirection of DNS queries (a DNAT of port 53, to a local resolver for
  instance) must come after the daemon's output chain, whose priority is
  -150: `dstnat` (-100) does. The daemon then judges the address a query
  was sent to, and still learns the names from the resolver's answers. With
  the same priority, which of the two comes first is undefined.
- `FwOptions`: `ConfigPath` (system-fw.json), `QueueNum`, `QueueBypass`,
  `MonitorInterval`.
- `DNS.Redirect` (false by default): sends this host's DNS queries to
  systemd-resolved. The firewall's rules come after the daemon's queue, in
  its table (`dns_redirect`, a destination NAT of port 53 to 127.0.0.53
  over IPv4, and to ::1 over IPv6 when the daemon runs systemd-resolved
  (`DNS.Resolved.Manage`: it then listens on [::1]:53 too);
  `dns_redirect_source`, which gives the queries sent to the stub
  127.0.0.1 as their source, since it ignores those from other addresses;
  `dns_refuse`, which rejects port 853, and port 53 over IPv6 when it is not
  redirected), or with iptables in `nat` OUTPUT and POSTROUTING and
  `filter` OUTPUT. The queries of the `systemd-resolve` user and those to
  this host (any of its addresses: `fib daddr type local`, `-m addrtype
  --dst-type LOCAL`; a DNS server of its own, as libvirt's dnsmasq) go their
  way. A rule that denies a query still does; otherwise it is allowed,
  without a question: it goes to systemd-resolved, whatever it was sent to.
  It is named after what it asks, and the stub counts as the system's
  resolver, whatever `/etc/resolv.conf` says. It needs the firewall
  (`nftables` or `iptables`) and systemd-resolved. It replaces a
  redirection of your own (see `Firewall` above), which you can then remove.
- `DNS.Resolved`: with `Manage` (false by default), systemd-resolved is the
  system's resolver: enabled and started, `/etc/resolv.conf` a link to its
  stub (NetworkManager is reloaded, and then hands it the network's
  settings), and `/etc/systemd/resolved.conf.d/50-sentry.conf` holding the
  settings of resolved.conf (`man resolved.conf`) that are set:
  - lists: `Servers` (`DNS=`, as `address[:port][%interface][#name]`, the
    name checked in the certificate with DNS over TLS), `FallbackServers`
    (`FallbackDNS=`: missing or null, systemd-resolved's built-in ones; an
    empty list, none), `Domains` (search domains, and with `~` before them,
    routing domains), `DNSStubListenerExtra` (`[udp:|tcp:]address[:port]`)
    and `RefuseRecordTypes` (`AAAA`, `TXT`..., systemd 258 or later). A list
    replaces the one of `/etc/systemd/resolved.conf`, it is not added to it;
  - `ServersOnly` (true by default): with `Servers`, `~.` in `Domains` too
    (added to those of `/etc/systemd/resolved.conf` if `Domains` is empty),
    so that the network's servers are not asked too;
  - `DNSOverTLS` (`yes`, `opportunistic`, `no`), `DNSSEC` (`yes`,
    `allow-downgrade`, `no`), `LLMNR` and `MulticastDNS` (`yes`, `resolve`,
    `no`), `Cache` (`yes`, `no-negative`, `no`), `CacheFromLocalhost`,
    `ReadEtcHosts` and `ResolveUnicastSingleLabel` (`yes`, `no`),
    `DNSStubListener` (`yes`, `udp`, `tcp`, `no`), and
    `StaleRetentionSec` (seconds, systemd 254 or later);
  - with `DNS.Redirect`, `DNSStubListenerExtra=[::1]:53` too (added to the
    listeners of `/etc/systemd/resolved.conf` if `DNSStubListenerExtra` is
    empty), for the queries to IPv6 servers the firewall sends it.

  Empty (or 0), a setting is left to `/etc/systemd/resolved.conf` and
  systemd-resolved's defaults. A wrong one is refused: the GUI gets the
  error, and a file edited by hand changes nothing (the warning says why).
  With `DNSStubListener` `no`, `/etc/resolv.conf` links to the file that
  lists the servers themselves (`/run/systemd/resolve/resolv.conf`), and
  `DNS.Redirect` does nothing (a warning says so). A change restarts
  systemd-resolved. What was there before is kept in
  `/etc/sentryd/dns-state.json`: with `Manage` off again, the drop-in goes,
  `/etc/resolv.conf` is put back (unless someone changed it in between)
  and systemd-resolved disabled again if it was.
  The daemon's sandbox keeps it from changing the system: it starts
  `sentryd-dns.service`, which runs `sentryd --apply-dns` with the default
  configuration file (with another one, or without that unit, the daemon
  tries itself). Its output: `journalctl -u sentryd-dns`.
  `sentryd --reset-dns` puts everything back (`scripts/install.sh uninstall`
  and the Arch package do it).
  The node's “systemd-resolved” action, in the GUI, shows its state, managed
  or not: its settings (systemd 258 or later), its servers and its
  statistics (255 or later).
- `Rules.Path` (`/etc/sentryd/rules` if empty), `Rules.EnableChecksums`,
  `Stats`, `Server.Loggers`, `Internal.FlushConnsOnStart`,
  `Tasks.ConfigPath`.

Edits to the file are picked up live, and so are changes the GUI pushes,
except `FwOptions.QueueNum`: the daemon listens on its queue from start to
exit, and its rules keep sending the packets there (a warning says so).
The rules are read again only when their directory changes: that drops the
temporary ones. `--queue-num`, `--rules-path` and `--fw-config-file` stay
over the file's values. A GUI can't change the paths the daemon writes to
(see [The GUI's address](#the-guis-address)).

## Testing

CI runs one fixed Rust release (`RUST_TOOLCHAIN` in
`.github/workflows/ci.yml`), so that a new release, with new clippy lints,
can't fail a change that has nothing to do with them. Moving to a newer one
is a change of its own: raise `RUST_TOOLCHAIN`, then fix what its clippy
reports. Another release's clippy may report other lints locally. CI also
checks that the crates build with their `rust-version`.

CI runs on Ubuntu, and again in Arch Linux and Fedora containers, with
their glibc, nft, iptables, NSS, Qt and Kirigami: the unit tests, the
end-to-end tests below (`none`, `iptables`, `nftables` and the GUI
protocol), the GUI's self-test (also in the Plasma style, from their
`qqc2-desktop-style`) and the installation script. Those containers have
the runner's kernel and no systemd: eBPF and the service are tested on
Ubuntu only, and SELinux nowhere (`install.sh` is given stand-ins for its
tools, to check what it relabels).

```sh
cargo test                       # unit tests + gRPC client integration test (no root needed)
cargo build
sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd none
sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd iptables
sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd nftables
cargo build -p sentryd -p sentry-ui-core --examples
sudo unshare --net --fork scripts/e2e-gui.sh target/debug   # real daemon + GUI core
# the eBPF process monitor against the running kernel (root: kprobes)
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p sentryd --test ebpf -- --ignored
sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd nftables ebpf
# the same, the daemon run by systemd in the unit's sandbox (see below)
sudo env SENTRYD_UNIT=data/init/sentryd.service unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd nftables
sudo env SENTRYD_UNIT=data/init/sentryd.service unshare --net --fork scripts/e2e-gui.sh target/debug
# the installed service (scripts/install.sh --no-start first)
sudo scripts/e2e-service.sh
```

The integration test (`crates/sentryd/tests/ui_client.rs`) runs a fake GUI
gRPC server on a unix socket. It covers subscription, pings with statistics,
queued alerts, AskRule, rule changes and deletions (applied in the order they
were sent), config changes, and starting and stopping tasks.

The e2e script runs the real daemon inside a throw-away network namespace. It
queues UDP traffic with iptables and checks that a deny rule matched on the
process path really drops packets, while other traffic gets the default action.
In `iptables` and `nftables` modes the daemon installs its own interception
rules, and the script also checks that they're removed when it exits, that a
packet the firewall drops is dropped whatever its source port, that
rejecting a connection leaves another one with the same ports alone, and
that a `QueueNum` changed in the configuration does not move the rules off
the queue the daemon listens on. For
DNS, `scripts/dns_test.py` plays the system's resolver (the first IPv4
nameserver of `/etc/resolv.conf`): its answer is delivered and the name it
gives then matches rules; an answer nobody asked for, one from another
server and one the input firewall drops name nothing; a query is named after
its question only toward the resolver; and a query redirected to the
resolver after the daemon (DNAT) is judged on the address it was sent to,
while its answer still names the address. With a `systemd-resolve` user,
`DNS.Redirect` is then turned on: a query to another address (routed through
lo, not this host's, and sent from an address of lo, as from an interface's)
reaches `dns_test.py` on 127.0.0.53, which like the stub answers only
127.0.0.0/8, and its answer names the address; a rule that denies a query
still does; a connection to port 853 and a query over IPv6 are refused, and
the daemon's log tells of both; those to an address of this host go their
way. In every mode, a datagram sent
from a raw socket, which no process's socket sent, must get the default
action and a warning in the daemon's log, one from port 53 that looks
like a DNS answer must go through the rules, and (as real root) one sent from
a UDP port that another user's program also holds (`SO_REUSEADDR`) must be
judged as its sender's, not that program's; with nss-systemd, a rule on the
name of a user known through NSS only (a userdb record it adds to `/run`)
must apply. In `nftables` mode it also checks that a chain someone else
added to a table the daemon created survives the daemon, that a system rule
whose counter nft refuses (named `icmp`) is left out alone, that system
rules rejecting `with tcp reset` and `with icmp` reject the UDP and the IPv6
traffic they match too, and that after a crash (`SIGKILL`) the daemon
started next removes on exit the chain the crashed one created. The script
can run without root in a user namespace, but for the crash:
`unshare -Urn scripts/e2e-nfqueue.sh target/debug/sentryd nftables`.
With `ebpf` as last argument, the daemon uses the eBPF process monitor and
the script checks that the probes found the processes, that execs are
tracked, and that the rule applies to a sender that exits or runs another
program right after sending. That needs real root:
the probes are the kernel's, not the namespace's.

With `SENTRYD_UNIT=<unit file>`, both e2e scripts run the daemon as a
systemd service made from that unit (`scripts/e2e-daemon.sh`). The service
is in the script's network namespace and can also write the script's work
directory; the rest of the unit is unchanged. The test programs, and the
GUI in `e2e-gui.sh`, then run as `nobody`. That way the daemon has to see
another user's processes and connect to another user's socket (mode 0600),
which is the case its capabilities are for. The scripts also check that:
- the service has fewer capabilities than root;
- it can write its configuration directory, `/var/log` and `/run/sentryd`,
  but not `/usr`, `/etc` or the homes;
- it is still running at the end;
- its log has no permission error.

`scripts/e2e-service.sh` starts the installed `sentryd.service`, in a
network namespace of its own so the machine's traffic isn't intercepted,
and checks that it runs with the installed configuration: its log is
written and readable by root only, it has no permission error, its
nftables rules are installed, and it stops cleanly.

`crates/sentryd/tests/ebpf.rs` loads the probes and checks what they record
for TCP and UDP, IPv4, IPv6 and IPv4-mapped connections, `sendto` and
connected sockets, a thread and another process; and which program a
process ran when it sent, after it exits, execs or forks, or when it was
started before the probes. It needs root, so a plain
`cargo test` skips it. Without root, the unit tests check the BTF reader
against the running kernel's type information, the assembler's encodings,
and that the probes can be built for the running kernel.

The firewall tests check the generated nft scripts and iptables commands. They
don't need root and never touch the live ruleset.

## License

GPL-3.0-or-later, like OpenSnitch, from which this project is derived. The
text of the license is in [LICENSE](LICENSE).
