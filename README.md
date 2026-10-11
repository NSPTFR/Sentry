# Sentry

Sentry is a rewrite in Rust of the [OpenSnitch](https://github.com/evilsocket/opensnitch)
daemon: an interactive application firewall for Linux. It intercepts every new
outgoing connection, finds the process behind it, and allows or denies it
according to your rules. Connections no rule covers are sent to the GUI so you
can decide what to do.

Sentry speaks the same gRPC protocol (`proto/ui.proto`) and reads the same
configuration, rule and firewall files as OpenSnitch. The upstream Python GUI
(`opensnitch-ui`) can drive it as is, and existing `/etc/opensnitchd` setups
keep working.

## Features

| Area | Status |
| --- | --- |
| NFQUEUE packet interception | Pure Rust nfnetlink client, no `libnetfilter_queue` C dependency. Verdicts are sent by packet id, so a packet held while the user decides doesn't block the queue. |
| Process lookup | `NETLINK_INET_DIAG` (sock_diag) socket lookup, with `/proc/net/*` as fallback, then a scan of `/proc/<pid>/fd`. Path, args, cwd, env, uid, process tree and MD5/SHA1 checksums. Processes are cached and validated by start time, so a reused PID is never mistaken for the old process. |
| Rules | All operator types (`simple`, `regexp`, `network`, `list`, `lists`, `range`) and all operands: `process.*`, `user.*`, `dest.*`, `source.*`, `protocol`, `iface.*`, `process.env.*`, hashes, lists. Rule precedence, temporary rules (`5m`, `1h`, …), `once` / `until restart` / `always`, live reload of the rules directory, network aliases (`LAN`, `MULTICAST`). |
| Blocklists | Domain (hosts format, `*.wildcard`, globs), regexp, IP, network and MD5 lists, reloaded when the files change. |
| DNS | Tracks DNS answers (A/AAAA/CNAME, including CNAME chains) to match connections by hostname. |
| GUI protocol | Ping with statistics, AskRule, Subscribe, PostAlert (gzip) and the bidirectional Notifications stream: rule changes, config changes, interception on/off, firewall reload, tasks. Unix, abstract unix and TCP sockets, with optional TLS (`tls-simple`, `tls-mutual`). |
| System firewall | nftables or iptables interception rules plus the user rules from `system-fw.json`, re-applied if another tool flushes them. |
| Tasks | pid-monitor, sockets-monitor and node-monitor, as used by the GUI. |
| Event loggers | syslog, remote and remote_syslog (TCP/UDP), in CSV, JSON, RFC5424 or RFC3164 format. |
| Socket kill / conntrack flush | `SOCK_DESTROY` for `reject` verdicts and conntrack flush (`FlushConnsOnStart`). |

### Not ported

- **eBPF and audit process monitors**: only the `proc` method exists. If the
  config asks for `ebpf` or `audit`, Sentry warns and falls back to `proc`.
- **eBPF DNS hook and systemd-resolved monitor**: DNS is learned from
  intercepted DNS responses only, as in upstream's default path.
- Profiling flags (`-cpu-profile`, `-mem-profile`, `-trace-file`).

## Layout

```
proto/ui.proto              gRPC protocol shared with the GUI (unchanged from upstream)
crates/sentry-proto         generated tonic/prost bindings (protoc is vendored)
crates/sentryd              the daemon (library + `sentryd` binary)
  src/netfilter             NFQUEUE over raw nfnetlink
  src/netlink               sock_diag lookups, SOCK_DESTROY, conntrack flush
  src/packet.rs, dns.rs     IPv4/IPv6/TCP/UDP/... decoding, DNS parsing & tracking
  src/procmon               /proc inspection, inode -> pid lookup, process cache
  src/conman.rs             connection = packet + process
  src/rule                  operators, lists, aliases, loader (live reload)
  src/firewall              nftables / iptables management, system-fw.json
  src/ui                    gRPC client to the GUI: ping, ask, alerts, notifications
  src/tasks                 GUI-driven monitor tasks
  src/statistics.rs, loggers.rs, config.rs, log.rs
data/                       default config, system firewall config, aliases, rules, systemd unit
scripts/e2e-nfqueue.sh      end-to-end test against the real kernel in a network namespace
```

## Building

```sh
cargo build --release
# binary: target/release/sentryd
```

You need Rust 1.80 or newer. `protoc` comes vendored through `protoc-bin-vendored`,
so no system packages are required to build.

## Installing

```sh
sudo install -m 755 target/release/sentryd /usr/local/bin/
sudo mkdir -p /etc/opensnitchd/rules
sudo cp data/default-config.json data/system-fw.json data/network_aliases.json /etc/opensnitchd/
sudo cp data/rules/*.json /etc/opensnitchd/rules/
sudo cp data/init/sentryd.service /etc/systemd/system/
sudo systemctl enable --now sentryd
```

Then start the OpenSnitch GUI (`opensnitch-ui`). By default it listens on
`unix:///tmp/osui.sock`, which is the address in `default-config.json`.

Requirements: Linux with `CONFIG_NETFILTER_NETLINK_QUEUE`, `CONFIG_INET_DIAG`
(plus `CONFIG_INET_DIAG_DESTROY` for `reject`), and `nft` or `iptables`
installed. Run `sentryd --check-requirements` to check your kernel.

## Usage

```
sentryd [--config-file /etc/opensnitchd/default-config.json] [--rules-path DIR]
        [--ui-socket unix:///tmp/osui.sock] [--queue-num N] [--workers 16]
        [--fw-config-file FILE] [--aliases-file FILE] [--no-live-reload]
        [--log-file FILE] [--log-utc true|false] [--log-micro]
        [--debug | --warning | --important | --error] [--check-requirements]
```

Upstream's single-dash spelling (`-debug`, `-rules-path`) is also accepted.

### Configuration

`default-config.json` uses the same schema as OpenSnitch. Notable keys:

- `Server.Address`: GUI address: `unix:///path`, `unix-abstract:name` or `host:port`.
- `Server.Authentication`: `simple`, `tls-simple` or `tls-mutual`, with `TLSOptions`.
  `SkipVerify` isn't supported; Sentry always verifies the server certificate.
- `DefaultAction` / `DefaultDuration`: what to do when the GUI isn't connected.
- `Firewall`: `nftables` (default) or `iptables`. Sentry also accepts `none`,
  which leaves the system firewall alone. In that case you must queue traffic
  to `FwOptions.QueueNum` yourself.
- `FwOptions`: `ConfigPath` (system-fw.json), `QueueNum`, `QueueBypass`,
  `MonitorInterval`.
- `Rules.Path`, `Rules.EnableChecksums`, `Stats`, `Server.Loggers`,
  `Internal.FlushConnsOnStart`, `Tasks.ConfigPath`.

Edits to the file are picked up live, and so are changes the GUI pushes.

## Testing

```sh
cargo test                       # unit tests + gRPC client integration test (no root needed)
cargo build && sudo unshare --net --fork scripts/e2e-nfqueue.sh target/debug/sentryd
```

The integration test (`crates/sentryd/tests/ui_client.rs`) runs a fake GUI
gRPC server on a unix socket. It covers subscription, pings with statistics,
queued alerts, AskRule, rule changes and deletions, and config changes.

The e2e script runs the real daemon inside a throw-away network namespace. It
queues UDP traffic with iptables and checks that a deny rule matched on the
process path really drops packets, while other traffic gets the default action.

## License

GPL-3.0-or-later, like OpenSnitch, from which this project is derived.
