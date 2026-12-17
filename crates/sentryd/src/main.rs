use clap::Parser;
use sentryd::config::{self, Config};
use sentryd::conman::{self, Connection, Unmatched};
use sentryd::dns::redirect::Fate;
use sentryd::loggers::LoggerManager;
use sentryd::netfilter::{self, Packet, Verdict};
use sentryd::rule::{self, Loader, Rule};
use sentryd::statistics::Statistics;
use sentryd::ui::{Client, StartOptions};
use sentryd::{core, dns, firewall, log, netlink, packet, procmon};
use sentryd::{debug, error, fatal, important, info, warning};
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "sentryd", version, about = "Interactive application firewall daemon")]
struct Args {
    /// Check system requirements for incompatibilities.
    #[arg(long)]
    check_requirements: bool,
    /// Process monitor method: "proc" or "ebpf".
    #[arg(long, default_value = "")]
    process_monitor_method: String,
    /// UI gRPC service address (unix:///path, unix-abstract:name, unix:@name or host:port).
    #[arg(long, default_value = "")]
    ui_socket: String,
    /// Netfilter queue number (overrides FwOptions.QueueNum when > 0).
    #[arg(long, default_value_t = 0)]
    queue_num: u16,
    /// Number of concurrent workers.
    #[arg(long, default_value_t = 16)]
    workers: usize,
    /// Disable rules live reloading.
    #[arg(long)]
    no_live_reload: bool,
    /// Path to load JSON rules from.
    #[arg(long, default_value = "")]
    rules_path: String,
    /// Path to the daemon configuration file.
    #[arg(long, default_value = config::DEFAULT_CONFIG_FILE)]
    config_file: String,
    /// Bring systemd-resolved in line with DNS.Resolved of the configuration
    /// file, and exit (as sentryd-dns.service does for the daemon).
    #[arg(long)]
    apply_dns: bool,
    /// Put back what DNS.Resolved changed, and exit (before uninstalling).
    #[arg(long)]
    reset_dns: bool,
    /// Path to the network aliases file.
    #[arg(long, default_value = config::DEFAULT_ALIASES_FILE)]
    aliases_file: String,
    /// Path to the system fw configuration file.
    #[arg(long, default_value = "")]
    fw_config_file: String,
    /// Write logs to this file instead of the standard output.
    #[arg(long, default_value = "")]
    log_file: String,
    /// Write logs output with UTC timezone.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    log_utc: bool,
    /// Write logs output with microsecond timestamp.
    #[arg(long)]
    log_micro: bool,
    /// Enable debug level logs.
    #[arg(long)]
    debug: bool,
    /// Enable warning level logs.
    #[arg(long)]
    warning: bool,
    /// Enable important level logs.
    #[arg(long)]
    important: bool,
    /// Enable error level logs.
    #[arg(long)]
    error: bool,
}

impl Args {
    fn overrides_logging(&self) -> bool {
        self.debug || self.warning || self.important || self.error || !self.log_file.is_empty() || self.log_micro
    }
}

fn setup_logging(a: &Args) {
    log::set_log_level(if a.debug {
        log::DEBUG
    } else if a.warning {
        log::WARNING
    } else if a.important {
        log::IMPORTANT
    } else if a.error {
        log::ERROR
    } else {
        log::INFO
    });
    log::set_log_utc(a.log_utc);
    log::set_log_micro(a.log_micro);
    let file = if a.log_file.is_empty() {
        log::STDOUT_FILE
    } else {
        &a.log_file
    };
    if let Err(e) = log::open_file(file) {
        error!("Error opening user defined log: {} {}", file, e);
    }
}

/// Accepts upstream's Go-style single-dash flags (`-debug`, `-rules-path x`).
fn normalize_args() -> Vec<String> {
    std::env::args()
        .enumerate()
        .map(|(i, a)| {
            if i > 0 && a.starts_with('-') && !a.starts_with("--") && a.len() > 2 {
                format!("-{a}")
            } else {
                a
            }
        })
        .collect()
}

struct Daemon {
    rules: Arc<Loader>,
    stats: Arc<Statistics>,
    ui: Arc<Client>,
    pid: i64,
}

impl Daemon {
    /// Applies the default action to a packet, and returns it.
    fn apply_default_action(&self, pkt: &mut Packet, con: Option<&Connection>) -> String {
        let action = self.ui.default_action();
        if action == rule::ALLOW {
            pkt.set_verdict_and_mark(Verdict::Accept, pkt.mark);
            return action;
        }
        if action == rule::REJECT {
            if let Some(c) = con {
                netlink::sock::kill_socket(&c.protocol, &c.src_ip, c.src_port, &c.dst_ip, c.dst_port);
            }
        }
        pkt.set_verdict(Verdict::Drop);
        action
    }

    fn on_packet(&self, mut pkt: Packet) {
        let Some(parsed) = packet::parse(&pkt.data) else {
            self.apply_default_action(&mut pkt, None);
            return;
        };
        // Inbound packets from the DNS port are queued only to learn names
        // from the responses: whatever else comes from that port is the
        // firewall's to filter (in the chains after the queue), not an
        // outgoing connection to match with the rules. (On the way out, a
        // packet from port 53 is a connection like any other.)
        if pkt.hook == netfilter::HOOK_LOCAL_IN && dns::from_dns_port(&parsed) {
            let replier = pkt.ct.replier(parsed.src);
            match dns::track_answers(&pkt.data, &parsed, replier) {
                dns::Response::No => {}
                dns::Response::Unused => self.stats.on_dns_response(),
                dns::Response::Learned(o) => {
                    self.stats.on_dns_response();
                    // a blocked name: the program that asked, while its
                    // socket waits for the answer
                    let receiver = o.blocked().then(|| conman::answer_receiver(&parsed)).flatten();
                    dns::names::record(&o, receiver);
                }
            }
            pkt.set_verdict_and_mark(Verdict::Accept, pkt.mark);
            return;
        }
        let mut con = match Connection::parse(&pkt, &parsed, self.ui.intercept_unknown()) {
            Ok(con) => con,
            Err(Unmatched::NoProcess(con, pid)) => {
                // (no one asked: tell it; a program that exec'd may still
                // hold the socket, for reject to close)
                let action = self.apply_default_action(&mut pkt, Some(&con));
                conman::warn_unknown(&con, pid, &action);
                return;
            }
            Err(Unmatched::NotHandled) => {
                self.apply_default_action(&mut pkt, None);
                return;
            }
        };
        if con.process.pid == self.pid {
            pkt.set_verdict(Verdict::Accept);
            return;
        }
        let matched = match dns::redirect::fate(&con.protocol, &con.dst_ip, con.dst_port, con.user_id) {
            None => self.accept_or_deny(&mut pkt, &mut con),
            Some(Fate::Redirected) => {
                // it goes to the system's resolver: named after what it asks
                if let Some(q) = dns::query_name(&pkt.data, &parsed) {
                    con.dst_host = q;
                }
                self.redirect_dns(&mut pkt, &con)
            }
            Some(Fate::Refused) => {
                let r = dns::redirect::REFUSED.clone();
                important!(
                    "{} {} -> {}:{}: DNS query refused, it can only go through systemd-resolved",
                    log::bold(&log::red("✘")),
                    log::bold(&con.process.path),
                    con.to(),
                    con.dst_port
                );
                self.enforce(&mut pkt, &con, r)
            }
        };
        if matched.as_ref().is_some_and(|r| r.nolog) {
            return;
        }
        self.stats.on_connection_event(&con, matched.as_deref());
    }

    /// Asks the GUI about a connection no rule matched, storing its answer.
    fn ask(&self, con: &mut Connection) -> Option<Arc<Rule>> {
        if con.dst_host.is_empty() {
            con.dst_host = dns::host_or(&con.dst_ip, "");
        }
        let r = self.ui.ask(con)?;
        let always = r.duration == rule::ALWAYS;
        let action = if r.action == rule::ALLOW {
            log::green(&r.action)
        } else {
            log::red(&r.action)
        };
        match self.rules.add(r, always) {
            Ok(r) => {
                important!(
                    "{} new rule: {} if {}",
                    if always { "Saved" } else { "Added" },
                    action,
                    r.operator
                );
                Some(Arc::new(r))
            }
            Err(e) => {
                error!("Error while adding rule: {}", e);
                None
            }
        }
    }

    fn accept_or_deny(&self, pkt: &mut Packet, con: &mut Connection) -> Option<Arc<Rule>> {
        // (the user's rules first, then the daemon's own)
        let r = match self.rules.find_first_match(con).or_else(|| rule::builtin::find(con)) {
            Some(r) => r,
            None => {
                let asking = self.ui.connected().then(|| self.ui.try_start_asking()).flatten();
                let Some(asking) = asking else {
                    debug!(
                        "UI is not running or busy, connected: {}, asking: {}",
                        self.ui.connected(),
                        self.ui.is_asking()
                    );
                    self.apply_default_action(pkt, Some(con));
                    return None;
                };
                let answer = self.ask(con);
                drop(asking);
                match answer {
                    Some(r) => r,
                    None => {
                        error!("Invalid rule received, applying default action");
                        self.apply_default_action(pkt, Some(con));
                        return None;
                    }
                }
            }
        };

        self.enforce(pkt, con, r)
    }

    /// A DNS query the firewall sends to systemd-resolved: a rule may deny
    /// it; otherwise it goes there, whatever it was sent to.
    fn redirect_dns(&self, pkt: &mut Packet, con: &Connection) -> Option<Arc<Rule>> {
        let denied = self
            .rules
            .find_first_match(con)
            .filter(|r| r.enabled && r.action != rule::ALLOW);
        if let Some(r) = denied {
            return self.enforce(pkt, con, r);
        }
        important!(
            "{} {} -> {}:{}: DNS query redirected to systemd-resolved",
            log::bold(&log::green("↪")),
            log::bold(&con.process.path),
            con.to(),
            con.dst_port
        );
        self.enforce(pkt, con, dns::redirect::REDIRECTED.clone())
    }

    /// Gives the packet the verdict of `r`.
    fn enforce(&self, pkt: &mut Packet, con: &Connection, r: Arc<Rule>) -> Option<Arc<Rule>> {
        let dst = format!("{}:{}", con.to(), con.dst_port);
        if !r.enabled {
            self.apply_default_action(pkt, Some(con));
            info!(
                "DISABLED ({}) {} -> {} ({})",
                self.ui.default_action(),
                log::bold(&con.process.path),
                dst,
                r.name
            );
        } else if r.action == rule::ALLOW {
            pkt.set_verdict_and_mark(Verdict::Accept, pkt.mark);
            debug!(
                "{} {} -> {}:{} => {} ({})",
                log::bold(&log::green("✔")),
                log::bold(&con.process.path),
                con.src_port,
                con.src_ip,
                dst,
                r.name
            );
        } else {
            if r.action == rule::REJECT {
                netlink::sock::kill_socket(&con.protocol, &con.src_ip, con.src_port, &con.dst_ip, con.dst_port);
            }
            pkt.set_verdict(Verdict::Drop);
            debug!(
                "{} {} -> {}:{} => {} ({})",
                log::bold(&log::red("✘")),
                log::bold(&con.process.path),
                con.src_port,
                con.src_ip,
                dst,
                log::red(&r.name)
            );
        }
        Some(r)
    }
}

/// `--apply-dns`, `--reset-dns`: the exit status.
fn apply_dns(config_file: &str, reset: bool) -> i32 {
    let options: sentryd::config::DnsOptions = if reset {
        Default::default()
    } else {
        match Config::load(config_file) {
            Ok((c, _)) => c.dns,
            Err(e) => {
                eprintln!("{config_file}: {e}");
                return 1;
            }
        }
    };
    let (o, stub6) = (&options.resolved, options.redirect_ipv6());
    match dns::manage::apply(o, stub6, std::path::Path::new("/"), &mut dns::manage::SystemSystemctl) {
        Ok(done) if done.is_empty() => {
            println!("DNS: nothing to change");
            0
        }
        Ok(done) => {
            done.iter().for_each(|d| println!("DNS: {d}"));
            0
        }
        Err(e) => {
            eprintln!("DNS: {e}");
            1
        }
    }
}

/// A worker: gives a verdict to the packets of the queue until it closes.
/// A panic while handling one must not end the worker (once the last one is
/// gone, the packets wait in the kernel for nobody); the packet at hand is
/// accepted when it is dropped, as any packet left without a verdict.
fn work(packets: crossbeam_channel::Receiver<Packet>, mut handle: impl FnMut(Packet)) {
    for pkt in packets {
        let id = pkt.id;
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(pkt))).is_err() {
            error!(
                "panic while handling packet {}: it was accepted, the worker goes on",
                id
            );
        }
    }
}

/// Exits on an error met once the firewall is loaded: its rules are removed
/// first, they would queue the traffic for a daemon that is gone.
fn die(msg: &str) -> ! {
    firewall::stop();
    fatal!("{}", msg)
}

fn main() {
    let args = Args::parse_from(normalize_args());
    if args.check_requirements {
        core::check_sys_requirements();
        return;
    }
    if args.apply_dns || args.reset_dns {
        std::process::exit(apply_dns(&args.config_file, args.reset_dns));
    }

    setup_logging(&args);
    important!("Starting {} v{}", core::NAME, core::VERSION);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .thread_name("sentryd-rt")
        .build()
        .unwrap_or_else(|e| fatal!("unable to start the async runtime: {}", e));

    info!("Loading network aliases from {} ...", args.aliases_file);
    if let Err(e) = rule::aliases::load(&args.aliases_file) {
        warning!("Error loading network aliases: {}", e);
    }

    let cfg: Config = match Config::load(&args.config_file) {
        Ok((c, _)) => c,
        Err(e) => fatal!("Error loading configuration {}: {}", args.config_file, e),
    };
    info!("Loading configuration file {} ...", args.config_file);

    let mut qnum = cfg.fw_options.queue_num;
    if args.queue_num > 0 && args.queue_num != qnum {
        qnum = args.queue_num;
    }
    info!("Using queue number {} ...", qnum);
    // Bound before the firewall is loaded (with the configuration, below):
    // a daemon that cannot get the queue has not put a rule that sends the
    // traffic to it, nor touched those of the daemon that holds it.
    let (tx, rx) = netfilter::channel();
    let mut queue = match netfilter::Queue::new(qnum, tx) {
        Ok(q) => q,
        Err(e) => {
            warning!("Is the daemon already running?");
            fatal!("Error creating queue #{}: {}", qnum, e);
        }
    };

    if !args.rules_path.is_empty() {
        if let Err(e) = std::fs::read_dir(&args.rules_path) {
            fatal!("Error loading rules path {}: {}", args.rules_path, e);
        }
    }
    let rules = Loader::new(!args.no_live_reload);
    let loggers = Arc::new(LoggerManager::new());
    let stats = Arc::new(Statistics::new(rules.clone(), loggers.clone()));
    // (the command line's values are applied with the configuration, and
    // kept over it when it changes)
    let start = StartOptions {
        queue_num: qnum,
        fw_config_file: args.fw_config_file.clone(),
        rules_path: args.rules_path.clone(),
    };
    let ui = Client::new(
        rt.handle().clone(),
        &args.ui_socket,
        start,
        &args.config_file,
        stats.clone(),
        rules.clone(),
        loggers,
    );

    let daemon = Arc::new(Daemon {
        rules: rules.clone(),
        stats,
        ui: ui.clone(),
        pid: std::process::id() as i64,
    });
    debug!("Starting {} workers ...", args.workers);
    for i in 0..args.workers.max(1) {
        let rx = rx.clone();
        let d = daemon.clone();
        std::thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || work(rx, |pkt| d.on_packet(pkt)))
            .unwrap_or_else(|e| die(&format!("unable to start worker: {e}")));
    }

    info!("Listening on queue number {} ...", qnum);
    dns::resolved::start();

    ui.connect();

    if args.overrides_logging() {
        setup_logging(&args);
    }
    if !args.process_monitor_method.is_empty() {
        if let Err(e) = procmon::set_monitor_method(&args.process_monitor_method) {
            let msg = format!("Unable to set process monitor method via parameter: {e}");
            ui.send_warning_alert(&msg);
            warning!("{}", msg);
        }
    }

    rt.spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            procmon::cache::purge_dead();
        }
    });
    // the names the DNS server blocks, as events
    let blocked = daemon.stats.clone();
    rt.spawn(async move {
        loop {
            tokio::time::sleep(dns::names::HOLD).await;
            for n in dns::names::take_notices() {
                let con = n.connection();
                info!(
                    "{} {}: blocked by the DNS server ({}), answer to {}",
                    log::bold(&log::red("✘")),
                    log::bold(&n.name),
                    n.address,
                    if con.process.path.is_empty() {
                        "an unknown program"
                    } else {
                        &con.process.path
                    }
                );
                blocked.on_blocked_name(&con, &dns::names::BLOCKED);
            }
        }
    });

    info!("Running on netfilter queue #{} ...", qnum);
    rt.block_on(async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
        let mut quit = signal(SignalKind::quit()).expect("SIGQUIT handler");
        let sig = tokio::select! {
            _ = tokio::signal::ctrl_c() => "interrupt",
            _ = term.recv() => "terminated",
            _ = hup.recv() => "hangup",
            _ = quit.recv() => "quit",
        };
        log::raw("\n");
        important!("Got signal: {}", sig);
    });

    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(10));
        error!("clean-up is taking too long, exiting");
        std::process::exit(0);
    });
    info!("Cleaning up ...");
    firewall::stop();
    ui.close();
    queue.close();
    rt.shutdown_timeout(Duration::from_secs(2));
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic on one packet does not stop the worker.
    #[test]
    fn worker_survives_a_panic() {
        let (tx, rx) = netfilter::channel();
        for id in 1..=3 {
            let mut pkt = Packet::detached(Vec::new());
            pkt.id = id;
            tx.send(pkt).unwrap();
        }
        drop(tx);
        let mut handled = Vec::new();
        work(rx, |pkt| {
            if pkt.id == 2 {
                panic!("test: a packet that makes the handler panic");
            }
            handled.push(pkt.id);
        });
        assert_eq!(handled, [1, 3]);
    }
}
