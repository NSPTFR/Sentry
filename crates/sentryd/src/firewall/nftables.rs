//! nftables backend (port of `firewall/nftables`).
//!
//! Instead of talking netlink, the desired state is rendered as an nft script
//! and applied atomically with `nft -f -`:
//! - the interception table (`inet sentry`) is ours: it is deleted and
//!   re-created as a whole;
//! - in any other table, also one created here for the system rules, others
//!   may add chains and rules of their own: our chains are created if
//!   missing and our rules are inserted with a comment
//!   (`sentry-key-system`), so they can be deleted by handle later on.
//!   Nothing else in those tables is touched.
//!
//! What was added to the other tables (tables, chains, counters, and the
//! policies changed) is also kept in a file under /run, for the daemon that
//! starts after a crash: it removes it all, as the one that crashed would
//! have.

use super::config::{FwChain, SystemConfig};
use super::{exprs, DNS_KEY, INTERCEPTION_KEY, SYSTEM_KEY};
use crate::core;
use crate::dns::redirect::Redirect;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::fmt::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

pub const NAME: &str = "nftables";
pub const TABLE: &str = "sentry";
pub const CHAIN_DNS_INPUT: &str = "dns_input";
pub const CHAIN_MANGLE_OUTPUT: &str = "mangle_output";
/// DNS.Redirect: the queries to send to systemd-resolved, the source they
/// are given there, and those to refuse.
pub const CHAIN_DNS_REDIRECT: &str = "dns_redirect";
pub const CHAIN_DNS_REDIRECT_SOURCE: &str = "dns_redirect_source";
pub const CHAIN_DNS_REFUSE: &str = "dns_refuse";
/// After the chains of priority `filter` (0), firewalld's (`filter + 10`)
/// and `security` (50), before those of source NAT (100), so that the order
/// with them is known.
const DNS_INPUT_PRIORITY: i32 = 75;
/// Replies in connections this host started: answers to its queries.
const DNS_ANSWERS: &str = "udp sport 53 ct state established ct direction reply";

const FAMILIES: &[&str] = &["inet", "ip", "ip6", "bridge", "arp", "netdev"];
const PRIORITY_NAMES: &[&str] = &["raw", "mangle", "dstnat", "filter", "security", "srcnat", "out"];

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TableId {
    pub family: String,
    pub name: String,
}

impl TableId {
    pub fn new(family: &str, name: &str) -> TableId {
        TableId {
            family: family.to_string(),
            name: name.to_string(),
        }
    }

    pub fn sentry() -> TableId {
        TableId::new("inet", TABLE)
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.family, self.name)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BaseChain {
    pub ctype: &'static str,
    pub hook: String,
    pub priority: String,
    pub policy: &'static str,
}

impl BaseChain {
    fn new(ctype: &'static str, hook: &str, priority: i32) -> BaseChain {
        BaseChain {
            ctype,
            hook: hook.to_string(),
            priority: priority.to_string(),
            policy: "accept",
        }
    }

    /// What cannot change once a chain exists.
    fn hook_spec(&self) -> String {
        format!("type {} hook {} priority {};", self.ctype, self.hook, self.priority)
    }

    pub fn spec(&self) -> String {
        format!("{} policy {};", self.hook_spec(), self.policy)
    }
}

/// A rule to add. `n` identifies it within the plan.
#[derive(Debug, Clone, PartialEq)]
pub struct RulePlan {
    pub n: usize,
    pub text: String,
    pub key: &'static str,
    pub id: String,
    /// The named counters it uses: declared only with it, so that a name
    /// nft refuses (`icmp`, `log`...) fails this rule, not the others.
    pub counters: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChainPlan {
    pub n: usize,
    pub name: String,
    pub base: Option<BaseChain>,
    /// Holds interception rules: always kept.
    pub intercept: bool,
    pub rules: Vec<RulePlan>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TablePlan {
    pub id: TableId,
    pub chains: Vec<ChainPlan>,
}

/// The desired state, built from the configuration (pure, no system access).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    pub tables: Vec<TablePlan>,
    /// Chains and rules that couldn't be translated.
    pub errors: Vec<String>,
    seq: usize,
}

impl Plan {
    /// `queue` is `Some((queue_num, bypass))` to add the interception rules.
    pub fn new(cfg: Option<&SystemConfig>, queue: Option<(u16, bool)>) -> Plan {
        let mut plan = Plan::default();
        if let Some(cfg) = cfg.filter(|c| c.enabled) {
            for chain in cfg.system_rules.iter().flat_map(|g| &g.chains) {
                if let Err(e) = plan.add_chain(chain) {
                    plan.errors.push(e);
                }
            }
        }
        if let Some((num, bypass)) = queue {
            plan.add_interception(num, bypass);
        }
        plan
    }

    fn next(&mut self) -> usize {
        self.seq += 1;
        self.seq
    }

    fn chain(&mut self, table: &TableId, name: &str, base: Option<BaseChain>) -> &mut ChainPlan {
        let n = self.next();
        let ti = match self.tables.iter().position(|t| t.id == *table) {
            Some(i) => i,
            None => {
                self.tables.push(TablePlan {
                    id: table.clone(),
                    chains: Vec::new(),
                });
                self.tables.len() - 1
            }
        };
        let chains = &mut self.tables[ti].chains;
        let ci = match chains.iter().position(|c| c.name == name) {
            Some(i) => i,
            None => {
                chains.push(ChainPlan {
                    n,
                    name: name.to_string(),
                    base: None,
                    intercept: false,
                    rules: Vec::new(),
                });
                chains.len() - 1
            }
        };
        let chain = &mut chains[ci];
        if chain.base.is_none() {
            chain.base = base;
        }
        chain
    }

    fn add_chain(&mut self, chain: &FwChain) -> Result<(), String> {
        if chain.name.is_empty() || chain.table.is_empty() || chain.family.is_empty() {
            return Err(format!(
                "invalid chain {:?} (table {:?}, family {:?}): Name, Table and Family cannot be empty",
                chain.name, chain.table, chain.family
            ));
        }
        let family = chain.family.trim().to_ascii_lowercase();
        if !FAMILIES.contains(&family.as_str()) {
            return Err(format!("invalid family {} (chain {})", chain.family, chain.name));
        }
        let table = TableId::new(&family, exprs::ident(chain.table.trim(), "table name")?);
        let name = exprs::ident(chain.name.trim(), "chain name")?;
        let base = chain_base(chain).map_err(|e| format!("{e} (chain {name})"))?;

        // The interception chains are the daemon's: one defined elsewhere
        // (another hook, a NAT or regular chain) took the queue rules there,
        // and the DNS answers' before the filter chains.
        let daemons = match name {
            CHAIN_MANGLE_OUTPUT => Some(("output", None)),
            CHAIN_DNS_INPUT => Some(("input", Some(DNS_INPUT_PRIORITY.to_string()))),
            _ => None,
        };
        if let Some((hook, priority)) = daemons.filter(|_| table == TableId::sentry()) {
            let fits = base.as_ref().is_some_and(|b| {
                b.ctype == "filter" && b.hook == hook && priority.as_ref().is_none_or(|p| *p == b.priority)
            });
            if !fits {
                let priority = priority.map(|p| format!(", priority {p}")).unwrap_or_default();
                return Err(format!(
                    "chain {name} of table {table} holds the interception rules: it can only be defined as a filter chain of hook {hook}{priority}"
                ));
            }
        }

        let mut rules = Vec::new();
        for r in chain.rules.iter().filter(|r| r.enabled) {
            let id = if r.uuid.is_empty() {
                r.description.clone()
            } else {
                r.uuid.clone()
            };
            match exprs::rule(r, &family) {
                Ok(Some(t)) => {
                    // (the same id: an error names that rule)
                    for text in std::iter::once(t.text).chain(t.rest) {
                        rules.push(RulePlan {
                            n: self.next(),
                            text,
                            key: SYSTEM_KEY,
                            id: id.clone(),
                            counters: t.counters.clone(),
                        });
                    }
                }
                Ok(None) => crate::debug!("nftables: rule without expressions skipped ({})", id),
                Err(e) => self.errors.push(format!("{e} ({id})")),
            }
        }
        self.chain(&table, name, base).rules.extend(rules);
        Ok(())
    }

    /// DNS responses are queued from a chain of their own: a packet the
    /// daemon accepts goes on with the next chain of the hook, so in a chain
    /// holding other rules it would skip them (and the chain's policy). That
    /// chain comes after the filter chains: only the responses the firewall
    /// let in are seen, and of those, only answers to this host's queries. New connections are queued after the
    /// system rules of mangle_output, so they can exclude traffic.
    fn add_interception(&mut self, num: u16, bypass: bool) {
        let queue = format!("queue num {num}{}", if bypass { " bypass" } else { "" });
        let rule = |n, text: String| RulePlan {
            n,
            text,
            key: INTERCEPTION_KEY,
            id: String::new(),
            counters: Vec::new(),
        };
        let (dns, other, syn) = (self.next(), self.next(), self.next());
        let table = TableId::sentry();

        let input = self.chain(
            &table,
            CHAIN_DNS_INPUT,
            Some(BaseChain::new("filter", "input", DNS_INPUT_PRIORITY)),
        );
        input.intercept = true;
        input.rules.insert(0, rule(dns, format!("{DNS_ANSWERS} {queue}")));

        let output = self.chain(
            &table,
            CHAIN_MANGLE_OUTPUT,
            Some(BaseChain::new("route", "output", -150)),
        );
        output.intercept = true;
        output
            .rules
            .push(rule(other, format!("meta l4proto != tcp ct state related,new {queue}")));
        // only SYN packets: "ct state new" also matches packets out of order (ACK, SYN+ACK, ...)
        output
            .rules
            .push(rule(syn, format!("tcp flags & (fin|syn|rst|ack) == syn {queue}")));
    }

    /// DNS.Redirect: the queries of all but systemd-resolved to port 53 of
    /// another host go to its stub (destination NAT): over IPv4, and over
    /// IPv6 if `r.ipv6`; else, and to port 853 (DNS over TLS or QUIC), they
    /// are refused, after the filter rules. Both come after the queue of
    /// mangle_output (-150): the daemon sees where a query was sent. Those
    /// to this host go their way: the loopback addresses (also when `fib`
    /// is missing), and the others (`fib daddr type local`). A query sent
    /// to the stub gets 127.0.0.1 as its source, which it answers
    /// (`dns::redirect::STUB_SOURCE`).
    pub fn add_dns_redirect(&mut self, r: Redirect) {
        use crate::dns::redirect::{DNS_PORT as DNS, DOT_PORT as DOT, STUB, STUB6, STUB_SOURCE};
        let table = TableId::sentry();
        let mut nat = vec![
            format!("meta skuid {} return", r.resolved_uid),
            "ip daddr 127.0.0.0/8 return".to_string(),
            "ip6 daddr ::1 return".to_string(),
            "fib daddr type local return".to_string(),
        ];
        let mut refuse = nat.clone();
        for proto in ["udp", "tcp"] {
            nat.push(format!("meta nfproto ipv4 {proto} dport {DNS} dnat ip to {STUB}"));
        }
        if r.ipv6 {
            for proto in ["udp", "tcp"] {
                nat.push(format!("meta nfproto ipv6 {proto} dport {DNS} dnat ip6 to {STUB6}"));
            }
        } else {
            refuse.push(format!("meta nfproto ipv6 udp dport {DNS} reject"));
            refuse.push(format!("meta nfproto ipv6 tcp dport {DNS} reject with tcp reset"));
        }
        refuse.push(format!("udp dport {DOT} reject"));
        refuse.push(format!("tcp dport {DOT} reject with tcp reset"));
        let source: Vec<String> = ["udp", "tcp"]
            .iter()
            .map(|proto| {
                format!("ip daddr {STUB} ip saddr != 127.0.0.0/8 {proto} dport {DNS} ct status dnat snat ip to {STUB_SOURCE}")
            })
            .collect();
        for (name, base, rules) in [
            (CHAIN_DNS_REDIRECT, BaseChain::new("nat", "output", -100), &nat[..]),
            (
                CHAIN_DNS_REDIRECT_SOURCE,
                BaseChain::new("nat", "postrouting", 100),
                &source[..],
            ),
            (CHAIN_DNS_REFUSE, BaseChain::new("filter", "output", 0), &refuse[..]),
        ] {
            let rules: Vec<RulePlan> = rules
                .iter()
                .map(|text| RulePlan {
                    n: self.next(),
                    text: text.clone(),
                    key: DNS_KEY,
                    id: "DNS.Redirect".to_string(),
                    counters: Vec::new(),
                })
                .collect();
            self.chain(&table, name, Some(base)).rules.extend(rules);
        }
    }

    /// Some kernels (4.x) refuse `type route` chains; use `type filter` instead.
    fn downgrade_route(&mut self) -> bool {
        let mut changed = false;
        for chain in self.tables.iter_mut().flat_map(|t| t.chains.iter_mut()) {
            if let Some(base) = chain.base.as_mut().filter(|b| b.ctype == "route") {
                base.ctype = "filter";
                changed = true;
            }
        }
        changed
    }

    fn chains(&self) -> impl Iterator<Item = &ChainPlan> {
        self.tables.iter().flat_map(|t| t.chains.iter())
    }
}

/// Base chain definition from type + hook (port of `GetChainPriority`), or
/// `None` for regular chains. A non-empty `Priority` overrides the default.
pub fn chain_base(chain: &FwChain) -> Result<Option<BaseChain>, String> {
    let family = chain.family.trim().to_ascii_lowercase();
    let ctype = chain.r#type.trim().to_ascii_lowercase();
    let hook = chain.hook.trim().to_ascii_lowercase();
    if ctype.is_empty() && hook.is_empty() {
        return Ok(None);
    }
    // (not taken for another one: a hook "inptu" became output)
    if !CHAIN_TYPES.contains(&ctype.as_str()) {
        return Err(format!("invalid chain type: {:?}", chain.r#type));
    }
    if !HOOKS.contains(&hook.as_str()) {
        return Err(format!("invalid chain hook: {:?}", chain.hook));
    }
    let (priority, kind) = priority(&family, &ctype, &hook).ok_or(format!(
        "invalid system firewall combination: {}, {}",
        chain.r#type, chain.hook
    ))?;
    let priority = match chain.priority.trim() {
        "" => priority.to_string(),
        p if p.parse::<i32>().is_ok() || PRIORITY_NAMES.contains(&p) => p.to_string(),
        p => return Err(format!("invalid chain priority: {p}")),
    };
    let policy = if chain.policy.trim().eq_ignore_ascii_case("drop") {
        "drop"
    } else {
        "accept"
    };
    Ok(Some(BaseChain {
        ctype: kind,
        hook,
        priority,
        policy,
    }))
}

/// The chain types of system-fw.json ("" is filter).
const CHAIN_TYPES: &[&str] = &[
    "",
    "filter",
    "mangle",
    "raw",
    "conntrack",
    "natdest",
    "natsource",
    "security",
    "selinux",
];
const HOOKS: &[&str] = &["input", "output", "prerouting", "postrouting", "forward", "ingress"];

/// https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks#Priority_within_hook
fn priority(family: &str, ctype: &str, hook: &str) -> Option<(i32, &'static str)> {
    let nat = ctype == "natdest" || ctype == "natsource";
    if (nat && hook == "forward")
        || (family == "netdev" && (ctype != "filter" || hook != "ingress"))
        || (family == "arp" && (ctype != "filter" || (hook != "output" && hook != "input")))
        || (family == "bridge" && (ctype != "filter" || hook == "egress" || hook == "ingress"))
    {
        return None;
    }
    Some(match ctype {
        "filter" if family == "bridge" => match hook {
            "prerouting" => (-300, "filter"),
            "output" => (100, "filter"),
            "postrouting" => (300, "filter"),
            _ => (-200, "filter"),
        },
        // mangle chains must be of type filter, otherwise some kernels (4.19) refuse them
        "mangle" => (-150, "filter"),
        "raw" => (-300, "filter"),
        "conntrack" => match hook {
            "output" => (100, "filter"),
            "postrouting" => (300, "nat"),
            "input" => (i32::MAX, "filter"),
            _ => (-200, "filter"),
        },
        "natdest" if hook == "output" => (100, "nat"),
        "natdest" => (-100, "nat"),
        "natsource" => (100, "nat"),
        "security" => (50, "filter"),
        "selinux" if hook == "postrouting" => (-225, "filter"),
        "selinux" => (225, "filter"),
        _ => (0, "filter"),
    })
}

/// The loaded ruleset, parsed from `nft -a list ruleset`.
#[derive(Debug, Default, PartialEq)]
pub struct Ruleset {
    pub tables: Vec<LTable>,
}

#[derive(Debug, Default, PartialEq)]
pub struct LTable {
    pub id: TableId,
    pub counters: Vec<String>,
    pub chains: Vec<LChain>,
    /// Holds something else than chains and counters (sets, maps, ...).
    pub other: bool,
}

#[derive(Debug, Default, PartialEq)]
pub struct LChain {
    pub name: String,
    /// `type filter hook input priority filter;` for base chains.
    pub spec: Option<String>,
    pub policy: Option<String>,
    pub rules: Vec<LRule>,
}

#[derive(Debug, PartialEq)]
pub struct LRule {
    pub handle: u64,
    pub comment: Option<String>,
}

impl LRule {
    fn ours(&self) -> bool {
        matches!(self.comment.as_deref(), Some(INTERCEPTION_KEY | SYSTEM_KEY | DNS_KEY))
    }
}

impl Ruleset {
    pub fn parse(out: &str) -> Ruleset {
        let mut rs = Ruleset::default();
        let mut depth = 0i64;
        let mut in_chain = false;
        for line in out.lines() {
            let unquoted = strip_quoted(line);
            let code = unquoted.split('#').next().unwrap_or_default();
            let words: Vec<&str> = code.split_whitespace().collect();
            match (depth, words.as_slice()) {
                (0, ["table", family, name, ..]) => {
                    rs.tables.push(LTable {
                        id: TableId::new(family, name),
                        ..Default::default()
                    });
                }
                (1, ["chain", name, ..]) => {
                    if let Some(t) = rs.tables.last_mut() {
                        t.chains.push(LChain {
                            name: name.to_string(),
                            ..Default::default()
                        });
                        in_chain = true;
                    }
                }
                (1, ["counter", name, ..]) => {
                    if let Some(t) = rs.tables.last_mut() {
                        t.counters.push(name.to_string());
                    }
                }
                (1, [word, ..]) if *word != "}" => {
                    if let Some(t) = rs.tables.last_mut() {
                        t.other = true;
                    }
                }
                (2, ["type", ..]) if in_chain => {
                    if let Some(c) = rs.tables.last_mut().and_then(|t| t.chains.last_mut()) {
                        let spec = line.trim();
                        let (spec, policy) = match spec.split_once(" policy ") {
                            Some((s, p)) => (s, Some(p.trim().trim_end_matches(';').trim().to_string())),
                            None => (spec, None),
                        };
                        c.spec = Some(spec.trim().to_string());
                        c.policy = policy;
                    }
                }
                (2, _) if in_chain => {
                    let handle = line.rsplit_once("# handle ").and_then(|(_, h)| h.trim().parse().ok());
                    if let (Some(handle), Some(c)) = (handle, rs.tables.last_mut().and_then(|t| t.chains.last_mut())) {
                        let comment = line
                            .rsplit_once(" comment \"")
                            .and_then(|(_, rest)| rest.split('"').next())
                            .map(str::to_string);
                        c.rules.push(LRule { handle, comment });
                    }
                }
                _ => {}
            }
            depth += code.matches('{').count() as i64 - code.matches('}').count() as i64;
            if depth <= 1 {
                in_chain = false;
            }
        }
        rs
    }

    pub fn table(&self, id: &TableId) -> Option<&LTable> {
        self.tables.iter().find(|t| t.id == *id)
    }

    pub fn chain(&self, id: &TableId, name: &str) -> Option<&LChain> {
        self.table(id).and_then(|t| t.chains.iter().find(|c| c.name == name))
    }
}

fn strip_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut quoted, mut escaped) = (false, false);
    for c in s.chars() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else {
            out.push(c);
        }
    }
    out
}

/// We expect 3 interception rules: the DNS one first in dns_input, and the
/// 2 queue rules last in mangle_output.
pub fn interception_ok(rs: &Ruleset) -> bool {
    let Some(table) = rs.table(&TableId::sentry()) else {
        return false;
    };
    let mut found = 0;
    for chain in &table.chains {
        let ours = chain
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.comment.as_deref() == Some(INTERCEPTION_KEY));
        for (i, _) in ours {
            if chain.name == CHAIN_DNS_INPUT && i != 0 {
                crate::warning!("nftables DNS rule not in 1st position ({})", i);
                return false;
            }
            if chain.name == CHAIN_MANGLE_OUTPUT && i + 2 < chain.rules.len() {
                crate::warning!(
                    "nftables queue rule is not the latest of the list ({}/{})",
                    i,
                    chain.rules.len()
                );
                return false;
            }
            found += 1;
        }
    }
    if found != 3 {
        crate::warning!("nftables interception rules not loaded: {}", found);
    }
    found == 3
}

/// A chain of another table that we created or whose policy we changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ForeignChain {
    table: TableId,
    name: String,
    created: bool,
    /// Created: the definition it was created with (none for a regular
    /// chain). Otherwise the one it had, to restore its policy.
    spec: Option<String>,
    policy: Option<String>,
}

#[derive(Debug, Default, PartialEq)]
struct Script {
    text: String,
    tables: BTreeSet<TableId>,
    chains: Vec<ForeignChain>,
    counters: BTreeSet<(TableId, String)>,
}

/// Where the daemons keep what they added to the ruleset.
const STATE_DIR: &str = "/run/sentryd";

/// What we added to the other tables, as saved for the next daemon.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct Added {
    /// The network namespace's: the file's name holds its inode, which is
    /// reused once it is gone.
    netns_cookie: Option<u64>,
    tables: BTreeSet<TableId>,
    chains: Vec<ForeignChain>,
    counters: BTreeSet<(TableId, String)>,
}

/// The file for this network namespace: a daemon in another one (a test's)
/// has a ruleset of its own.
fn state_file() -> Option<PathBuf> {
    let netns = std::fs::metadata("/proc/self/ns/net").ok()?.ino();
    Some(Path::new(STATE_DIR).join(format!("nftables-{netns}.json")))
}

/// Identifies this network namespace while the system runs (Linux 5.14 or
/// later).
fn netns_cookie() -> Option<u64> {
    #[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
    const SO_NETNS_COOKIE: libc::c_int = 0x50;
    #[cfg(not(any(target_arch = "sparc", target_arch = "sparc64")))]
    const SO_NETNS_COOKIE: libc::c_int = 71;
    use std::os::fd::AsRawFd;
    let sock = std::os::unix::net::UnixDatagram::unbound().ok()?;
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: the option is a u64, written to `cookie`, of `len` bytes.
    let res = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_NETNS_COOKIE,
            (&mut cookie as *mut u64).cast(),
            &mut len,
        )
    };
    (res == 0 && len as usize == std::mem::size_of::<u64>()).then_some(cookie)
}

#[derive(Debug, Default)]
pub struct Nft {
    bin: String,
    pub queue_num: u16,
    pub bypass: bool,
    /// Tables we created for the system rules. They are not ours as a
    /// whole: they are deleted once not needed only if nobody else added
    /// anything to them.
    tables: BTreeSet<TableId>,
    chains: Vec<ForeignChain>,
    counters: BTreeSet<(TableId, String)>,
    /// Where they are saved (none in tests).
    state_file: Option<PathBuf>,
    netns_cookie: Option<u64>,
    /// Saving them failed already (said once).
    unsaved: bool,
}

impl Nft {
    /// Takes over what a previous daemon added to the other tables, if it
    /// did not remove it (it crashed).
    pub fn new(bin: String, queue_num: u16, bypass: bool) -> Nft {
        Nft::with_state_file(bin, queue_num, bypass, state_file(), netns_cookie())
    }

    fn with_state_file(
        bin: String,
        queue_num: u16,
        bypass: bool,
        state_file: Option<PathBuf>,
        netns_cookie: Option<u64>,
    ) -> Nft {
        let mut nft = Nft {
            bin,
            queue_num,
            bypass,
            state_file,
            netns_cookie,
            ..Default::default()
        };
        let Some(path) = nft.state_file.clone() else {
            return nft;
        };
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return nft,
            Err(e) => {
                crate::warning!("nftables: {}: {}", path.display(), e);
                return nft;
            }
        };
        match serde_json::from_str::<Added>(&raw) {
            // (another namespace's, that had this inode)
            Ok(added) if added.netns_cookie.is_some() && added.netns_cookie != netns_cookie => {
                crate::debug!("nftables: {} is another network namespace's", path.display());
            }
            Ok(added) => {
                crate::info!(
                    "nftables: a previous daemon left {} chains in other tables ({})",
                    added.chains.len(),
                    path.display()
                );
                nft.tables = added.tables;
                nft.chains = added.chains;
                nft.counters = added.counters;
            }
            Err(e) => crate::warning!("nftables: {}: {}", path.display(), e),
        }
        nft
    }

    /// Saves what we added to the other tables; with nothing left, removes
    /// the file.
    fn save_state(&mut self) {
        let Some(path) = &self.state_file else {
            return;
        };
        let res = if self.tables.is_empty() && self.chains.is_empty() && self.counters.is_empty() {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                res => res,
            }
        } else {
            let added = Added {
                netns_cookie: self.netns_cookie,
                tables: self.tables.clone(),
                chains: self.chains.clone(),
                counters: self.counters.clone(),
            };
            let dir = path.parent().unwrap_or(Path::new(STATE_DIR));
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .and_then(|()| serde_json::to_vec(&added).map_err(std::io::Error::other))
                .and_then(|raw: Vec<u8>| core::write_atomic(path, &raw))
        };
        match res {
            Ok(()) => self.unsaved = false,
            Err(e) if !self.unsaved => {
                self.unsaved = true;
                crate::warning!(
                    "nftables: could not save what was added to the ruleset in {} ({}): after a crash, the next \
                     daemon will not remove it",
                    path.display(),
                    e
                );
            }
            Err(_) => {}
        }
    }

    /// Whether a table we created still holds nothing but what we added.
    fn only_ours(&self, lt: &LTable) -> bool {
        let created = |name: &str| {
            self.chains
                .iter()
                .any(|fc| fc.created && fc.table == lt.id && fc.name == name)
        };
        !lt.other
            && lt
                .chains
                .iter()
                .all(|lc| created(&lc.name) && lc.rules.iter().all(LRule::ours))
            && lt
                .counters
                .iter()
                .all(|c| self.counters.contains(&(lt.id.clone(), c.clone())))
    }

    /// Renders the script turning `cur` into `plan`. Chains and rules not
    /// selected by `keep_chain`/`keep_rule` are left out, except for the
    /// interception ones.
    fn script(
        &self,
        plan: &Plan,
        cur: &Ruleset,
        keep_chain: &dyn Fn(&ChainPlan) -> bool,
        keep_rule: &dyn Fn(&RulePlan) -> bool,
    ) -> Script {
        let ours = TableId::sentry();
        let keep_chain = |c: &ChainPlan| c.intercept || keep_chain(c);
        let keep_rule = |r: &RulePlan| r.key == INTERCEPTION_KEY || keep_rule(r);
        let planned_table = |id: &TableId| plan.tables.iter().any(|t| t.id == *id);
        let planned_chain = |id: &TableId, name: &str| {
            plan.tables
                .iter()
                .filter(|t| t.id == *id)
                .flat_map(|t| &t.chains)
                .any(|c| c.name == name && keep_chain(c))
        };
        let previous = |id: &TableId, name: &str| self.chains.iter().find(|p| p.table == *id && p.name == name);
        // the counters of a table's rules that are kept
        let counters = |t: &TablePlan| {
            let mut names: Vec<String> = Vec::new();
            let rules = t.chains.iter().filter(|c| keep_chain(c)).flat_map(|c| &c.rules);
            for name in rules.filter(|r| keep_rule(r)).flat_map(|r| &r.counters) {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
            names
        };
        // the chains to have in the other tables
        let foreign = || {
            plan.tables
                .iter()
                .filter(|t| t.id != ours)
                .flat_map(|t| t.chains.iter().filter(|c| keep_chain(c)).map(move |c| (t, c)))
        };
        let mut s = Script::default();
        let out = &mut s.text;

        // the interception table, when not needed anymore
        if cur.table(&ours).is_some() && !planned_table(&ours) {
            let _ = writeln!(out, "delete table {ours}");
        }
        // our rules in other tables, stale ones included
        for t in cur.tables.iter().filter(|t| t.id != ours) {
            for c in &t.chains {
                for r in c.rules.iter().filter(|r| r.ours()) {
                    let _ = writeln!(out, "delete rule {} {} handle {}", t.id, c.name, r.handle);
                }
            }
        }
        // chains and counters added to other tables that are not needed anymore
        for fc in self.chains.iter().filter(|fc| !planned_chain(&fc.table, &fc.name)) {
            let Some(lc) = cur.chain(&fc.table, &fc.name) else {
                continue;
            };
            if fc.created {
                if lc.rules.iter().all(LRule::ours) {
                    let _ = writeln!(out, "delete chain {} {}", fc.table, fc.name);
                }
            } else if let (Some(spec), Some(policy)) = (&fc.spec, &fc.policy) {
                if lc.policy.as_ref() != Some(policy) {
                    let _ = writeln!(out, "add chain {} {} {{ {spec} policy {policy}; }}", fc.table, fc.name);
                }
            }
        }
        // chains we created that are now defined otherwise (a chain cannot
        // change its type, hook or priority): re-created below, unless
        // someone else added rules to them
        for (t, c) in foreign() {
            let hook = c.base.as_ref().map(BaseChain::hook_spec);
            let changed = previous(&t.id, &c.name).is_some_and(|p| p.created && p.spec != hook);
            if changed
                && cur
                    .chain(&t.id, &c.name)
                    .is_some_and(|lc| lc.rules.iter().all(LRule::ours))
            {
                let _ = writeln!(out, "delete chain {} {}", t.id, c.name);
            }
        }
        for (tid, name) in &self.counters {
            let planned = plan.tables.iter().any(|t| t.id == *tid && counters(t).contains(name));
            if !planned && cur.table(tid).is_some_and(|t| t.counters.contains(name)) {
                let _ = writeln!(out, "delete counter {tid} {name}");
            }
        }
        // tables we created that are not needed anymore
        for tid in self.tables.iter().filter(|tid| !planned_table(tid)) {
            if cur.table(tid).is_some_and(|lt| self.only_ours(lt)) {
                let _ = writeln!(out, "delete table {tid}");
            }
        }

        // the interception table: replaced as a whole
        for t in plan.tables.iter().filter(|t| t.id == ours) {
            let _ = writeln!(out, "add table {0}\ndelete table {0}\ntable {0} {{", t.id);
            for c in counters(t) {
                let _ = writeln!(out, "\tcounter {c} {{\n\t}}");
            }
            for c in t.chains.iter().filter(|c| keep_chain(c)) {
                let _ = writeln!(out, "\tchain {} {{", c.name);
                if let Some(b) = &c.base {
                    let _ = writeln!(out, "\t\t{}", b.spec());
                }
                for r in c.rules.iter().filter(|r| keep_rule(r)) {
                    let _ = writeln!(out, "\t\t{} comment \"{}\"", r.text, r.key);
                }
                let _ = writeln!(out, "\t}}");
            }
            let _ = writeln!(out, "}}");
        }

        // the other tables: only what we add to them is ours
        for t in plan.tables.iter().filter(|t| t.id != ours) {
            let lt = cur.table(&t.id);
            if lt.is_none() {
                let _ = writeln!(out, "add table {}", t.id);
            }
            if lt.is_none() || self.tables.contains(&t.id) {
                s.tables.insert(t.id.clone());
            }
            for name in counters(t) {
                let key = (t.id.clone(), name.clone());
                if lt.is_some_and(|lt| lt.counters.contains(&name)) && !self.counters.contains(&key) {
                    continue;
                }
                let _ = writeln!(out, "add counter {} {name}", t.id);
                s.counters.insert(key);
            }
        }
        // every chain before the rules, which may jump to any of them
        for (t, c) in foreign() {
            let prev = previous(&t.id, &c.name);
            let (table, name) = (t.id.clone(), c.name.clone());
            match cur.chain(&t.id, &c.name) {
                Some(lc) if !prev.is_some_and(|p| p.created) => {
                    // not ours: only its policy may change, the original one is restored later
                    let (spec, policy) = match prev {
                        Some(p) => (p.spec.clone(), p.policy.clone()),
                        None => (lc.spec.clone(), lc.policy.clone()),
                    };
                    if let (Some(b), Some(sp)) = (&c.base, &lc.spec) {
                        if lc.policy.as_deref() != Some(b.policy) {
                            let _ = writeln!(out, "add chain {} {} {{ {sp} policy {}; }}", t.id, c.name, b.policy);
                        }
                    }
                    s.chains.push(ForeignChain {
                        table,
                        name,
                        created: false,
                        spec,
                        policy,
                    });
                }
                _ => {
                    match &c.base {
                        Some(b) => writeln!(out, "add chain {} {} {{ {} }}", t.id, c.name, b.spec()),
                        None => writeln!(out, "add chain {} {}", t.id, c.name),
                    }
                    .ok();
                    s.chains.push(ForeignChain {
                        table,
                        name,
                        created: true,
                        spec: c.base.as_ref().map(BaseChain::hook_spec),
                        policy: None,
                    });
                }
            }
        }
        for (t, c) in foreign() {
            // inserted in reverse order, so they end up on top in the configured order
            for r in c.rules.iter().rev().filter(|r| keep_rule(r)) {
                let _ = writeln!(out, "insert rule {} {} {} comment \"{}\"", t.id, c.name, r.text, r.key);
            }
        }
        s
    }

    fn commit(&mut self, s: Script) {
        let changed = (&self.tables, &self.chains, &self.counters) != (&s.tables, &s.chains, &s.counters);
        self.tables = s.tables;
        self.chains = s.chains;
        self.counters = s.counters;
        if changed || self.unsaved {
            self.save_state();
        }
    }

    fn run(&self, script: &str, check: bool) -> anyhow::Result<()> {
        if script.trim().is_empty() {
            return Ok(());
        }
        let args: &[&str] = if check { &["-c", "-f", "-"] } else { &["-f", "-"] };
        crate::trace!("nftables script:\n{}", script);
        core::exec_stdin(&self.bin, args, script)
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!(nft_error(&e.to_string())))
    }

    fn list(&self) -> anyhow::Result<Ruleset> {
        Ok(Ruleset::parse(&core::exec(&self.bin, &["-a", "list", "ruleset"])?))
    }

    /// Applies the plan. Returns the errors of the chains and rules that
    /// couldn't be added, which are left out; fails only if the tables and
    /// interception rules can't be added.
    pub fn apply(&mut self, mut plan: Plan) -> anyhow::Result<Vec<String>> {
        let mut errors = std::mem::take(&mut plan.errors);
        let mut cur = self.list()?;
        let all = self.script(&plan, &cur, &|_| true, &|_| true);
        let err = match self.run(&all.text, false) {
            Ok(()) => {
                self.commit(all);
                return Ok(errors);
            }
            Err(e) => e,
        };
        crate::warning!(
            "nftables: error applying the firewall rules ({}), checking them one by one",
            err
        );

        let base = |plan: &Plan| self.run(&self.script(plan, &cur, &|_| false, &|_| false).text, true);
        if let Err(e) = base(&plan) {
            if !plan.downgrade_route() || base(&plan).is_err() {
                anyhow::bail!("error adding the interception tables and chains: {}", e);
            }
            crate::error!("Error adding interception chain mangle_output-sentry-inet, using type filter");
        }

        // 1. find the invalid chains and rules without touching the ruleset
        let mut bad_chains = HashSet::new();
        for c in plan.chains().filter(|c| !c.intercept) {
            if let Err(e) = self.run(&self.script(&plan, &cur, &|x| x.n == c.n, &|_| false).text, true) {
                errors.push(format!("chain {}: {}", c.name, e));
                bad_chains.insert(c.n);
            }
        }
        let mut bad_rules = HashSet::new();
        let keep_chain = |c: &ChainPlan| !bad_chains.contains(&c.n);
        for r in plan
            .chains()
            .filter(|c| keep_chain(c))
            .flat_map(|c| &c.rules)
            .filter(|r| r.key == SYSTEM_KEY || r.key == DNS_KEY)
        {
            if let Err(e) = self.run(&self.script(&plan, &cur, &keep_chain, &|x| x.n == r.n).text, true) {
                errors.push(format!("{} ({})", e, r.id));
                bad_rules.insert(r.n);
            }
        }
        let fin = self.script(&plan, &cur, &keep_chain, &|r| !bad_rules.contains(&r.n));
        let err = match self.run(&fin.text, false) {
            Ok(()) => {
                self.commit(fin);
                return Ok(errors);
            }
            Err(e) => e,
        };

        // 2. some errors (hooks validation) are only detected when committing:
        // add the chains and rules one at a time, each step replacing the whole state
        crate::warning!(
            "nftables: error applying the firewall rules ({}), adding them one by one",
            err
        );
        let base = self.script(&plan, &cur, &|_| false, &|_| false);
        if let Err(e) = self.run(&base.text, false) {
            anyhow::bail!("error adding the interception tables and chains: {}", e);
        }
        self.commit(base);
        let (mut chains, mut rules) = (HashSet::new(), HashSet::new());
        for c in plan.chains().filter(|c| !c.intercept && keep_chain(c)) {
            cur = self.list()?;
            let s = self.script(&plan, &cur, &|x| x.n == c.n || chains.contains(&x.n), &|_| false);
            match self.run(&s.text, false) {
                Ok(()) => {
                    self.commit(s);
                    chains.insert(c.n);
                }
                Err(e) => errors.push(format!("chain {}: {}", c.name, e)),
            }
        }
        let keep_chain = |c: &ChainPlan| chains.contains(&c.n);
        let candidates = plan.chains().filter(|c| keep_chain(c)).flat_map(|c| &c.rules);
        for r in candidates.filter(|r| (r.key == SYSTEM_KEY || r.key == DNS_KEY) && !bad_rules.contains(&r.n)) {
            cur = self.list()?;
            let s = self.script(&plan, &cur, &keep_chain, &|x| x.n == r.n || rules.contains(&x.n));
            match self.run(&s.text, false) {
                Ok(()) => {
                    self.commit(s);
                    rules.insert(r.n);
                }
                Err(e) => errors.push(format!("{} ({})", e, r.id)),
            }
        }
        Ok(errors)
    }

    /// Removes everything we added.
    pub fn clear(&mut self) {
        if let Err(e) = self.apply(Plan::default()) {
            crate::warning!("nftables: error deleting the firewall rules: {}", e);
        }
    }

    pub fn interception_loaded(&self) -> bool {
        match core::exec(&self.bin, &["-a", "list", "table", "inet", TABLE]) {
            Ok(out) => interception_ok(&Ruleset::parse(&out)),
            Err(e) => {
                crate::debug!("nftables: error listing the interception rules: {}", e);
                false
            }
        }
    }
}

/// Keeps the "Error: ..." parts of nft's stderr.
fn nft_error(msg: &str) -> String {
    let errors: Vec<&str> = msg
        .lines()
        .filter_map(|l| l.split_once("Error: ").map(|(_, e)| e.trim()))
        .collect();
    if errors.is_empty() {
        msg.trim().to_string()
    } else {
        errors.join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::config::{ExprStatement, ExprValues, Expressions, FwChains, FwRule};

    const SYSTEM_FW: &str = include_str!("../../../../data/system-fw.json");

    fn chain(name: &str, table: &str, family: &str, ctype: &str, hook: &str) -> FwChain {
        FwChain {
            name: name.to_string(),
            table: table.to_string(),
            family: family.to_string(),
            r#type: ctype.to_string(),
            hook: hook.to_string(),
            policy: "accept".to_string(),
            ..Default::default()
        }
    }

    fn rule(uuid: &str, name: &str, values: &[(&str, &str)], target: &str) -> FwRule {
        let values = values
            .iter()
            .map(|(k, v)| ExprValues {
                key: k.to_string(),
                value: v.to_string(),
            })
            .collect();
        FwRule {
            uuid: uuid.to_string(),
            enabled: true,
            expressions: vec![Expressions {
                statement: Some(ExprStatement {
                    op: String::new(),
                    name: name.to_string(),
                    values,
                }),
            }],
            target: target.to_string(),
            ..Default::default()
        }
    }

    fn config(chains: Vec<FwChain>) -> SystemConfig {
        SystemConfig {
            enabled: true,
            version: 1,
            system_rules: vec![FwChains { rule: None, chains }],
        }
    }

    /// DNS.Redirect: in the daemon's table, after its queue.
    #[test]
    fn dns_redirect_script() {
        let v4 = Redirect {
            resolved_uid: 977,
            ipv6: false,
        };
        let mut plan = Plan::new(None, Some((0, true)));
        plan.add_dns_redirect(v4);
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        let ours = "\t\tmeta skuid 977 return comment \"sentry-key-dns\"
\t\tip daddr 127.0.0.0/8 return comment \"sentry-key-dns\"
\t\tip6 daddr ::1 return comment \"sentry-key-dns\"
\t\tfib daddr type local return comment \"sentry-key-dns\"
";
        let source = "\tchain dns_redirect_source {
\t\ttype nat hook postrouting priority 100; policy accept;
\t\tip daddr 127.0.0.53 ip saddr != 127.0.0.0/8 udp dport 53 ct status dnat snat ip to 127.0.0.1 comment \"sentry-key-dns\"
\t\tip daddr 127.0.0.53 ip saddr != 127.0.0.0/8 tcp dport 53 ct status dnat snat ip to 127.0.0.1 comment \"sentry-key-dns\"
\t}
";
        let expected = format!(
            "\tchain dns_redirect {{
\t\ttype nat hook output priority -100; policy accept;
{ours}\t\tmeta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.53 comment \"sentry-key-dns\"
\t\tmeta nfproto ipv4 tcp dport 53 dnat ip to 127.0.0.53 comment \"sentry-key-dns\"
\t}}
{source}\tchain dns_refuse {{
\t\ttype filter hook output priority 0; policy accept;
{ours}\t\tmeta nfproto ipv6 udp dport 53 reject comment \"sentry-key-dns\"
\t\tmeta nfproto ipv6 tcp dport 53 reject with tcp reset comment \"sentry-key-dns\"
\t\tudp dport 853 reject comment \"sentry-key-dns\"
\t\ttcp dport 853 reject with tcp reset comment \"sentry-key-dns\"
\t}}
}}
"
        );
        assert!(s.text.ends_with(&expected), "{}", s.text);
        assert!(s.text.contains("\tchain mangle_output {"));
        // without interception too
        let mut plan = Plan::new(None, None);
        plan.add_dns_redirect(v4);
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert!(s.text.ends_with(&expected) && !s.text.contains("queue"), "{}", s.text);

        // over IPv6 too, to [::1]:53
        let mut plan = Plan::new(None, None);
        plan.add_dns_redirect(Redirect { ipv6: true, ..v4 });
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        let expected = format!(
            "\tchain dns_redirect {{
\t\ttype nat hook output priority -100; policy accept;
{ours}\t\tmeta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.53 comment \"sentry-key-dns\"
\t\tmeta nfproto ipv4 tcp dport 53 dnat ip to 127.0.0.53 comment \"sentry-key-dns\"
\t\tmeta nfproto ipv6 udp dport 53 dnat ip6 to ::1 comment \"sentry-key-dns\"
\t\tmeta nfproto ipv6 tcp dport 53 dnat ip6 to ::1 comment \"sentry-key-dns\"
\t}}
{source}\tchain dns_refuse {{
\t\ttype filter hook output priority 0; policy accept;
{ours}\t\tudp dport 853 reject comment \"sentry-key-dns\"
\t\ttcp dport 853 reject with tcp reset comment \"sentry-key-dns\"
\t}}
}}
"
        );
        assert!(s.text.ends_with(&expected), "{}", s.text);
    }

    #[test]
    fn interception_script() {
        let plan = Plan::new(None, Some((0, true)));
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert_eq!(
            s.text,
            "add table inet sentry
delete table inet sentry
table inet sentry {
\tchain dns_input {
\t\ttype filter hook input priority 75; policy accept;
\t\tudp sport 53 ct state established ct direction reply queue num 0 bypass comment \"sentry-key-interception\"
\t}
\tchain mangle_output {
\t\ttype route hook output priority -150; policy accept;
\t\tmeta l4proto != tcp ct state related,new queue num 0 bypass comment \"sentry-key-interception\"
\t\ttcp flags & (fin|syn|rst|ack) == syn queue num 0 bypass comment \"sentry-key-interception\"
\t}
}
"
        );
        // nothing to remember: that table is replaced as a whole
        assert_eq!(
            s,
            Script {
                text: s.text.clone(),
                ..Default::default()
            }
        );

        let plan = Plan::new(None, Some((3, false)));
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert!(s
            .text
            .contains("udp sport 53 ct state established ct direction reply queue num 3 comment"));
        assert!(!s.text.contains("bypass"));
    }

    /// A reject that nft narrows is followed by the rule for the rest, in
    /// the daemon's table and in another one.
    #[test]
    fn a_reject_and_its_rest() {
        let mut r = rule("r", "ip", &[("saddr", "203.0.113.0/24")], "reject");
        r.target_parameters = "with tcp reset".to_string();
        let mut own = chain("filter_input", "sentry", "inet", "filter", "input");
        own.rules.push(r.clone());
        let mut other = chain("input", "filter", "inet", "filter", "input");
        other.rules.push(r);
        let plan = Plan::new(Some(&config(vec![own, other])), None);
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        let lines: Vec<&str> = s.text.lines().map(str::trim).collect();
        let at = |l: String| {
            lines
                .iter()
                .position(|x| *x == l)
                .unwrap_or_else(|| panic!("{l} not in {}", s.text))
        };
        let (reset, rest) = (
            "ip saddr 203.0.113.0/24 reject with tcp reset",
            "ip saddr 203.0.113.0/24 reject",
        );
        let key = format!("comment \"{SYSTEM_KEY}\"");
        assert!(at(format!("{reset} {key}")) < at(format!("{rest} {key}")));
        // (inserted at the top: the last one first)
        let insert = "insert rule inet filter input";
        assert!(at(format!("{insert} {rest} {key}")) < at(format!("{insert} {reset} {key}")));
    }

    /// The configuration cannot move the interception chains: to another
    /// hook, a NAT or regular chain, or the DNS answers' before the filter
    /// chains.
    #[test]
    fn interception_chains_stay_the_daemons() {
        let plan = |c: FwChain| Plan::new(Some(&config(vec![c])), Some((0, true)));
        // as the default configuration defines mangle_output
        let ok = plan(chain("mangle_output", "sentry", "inet", "mangle", "output"));
        assert!(ok.errors.is_empty(), "{:?}", ok.errors);
        let mut dns = chain("dns_input", "sentry", "inet", "filter", "input");
        dns.priority = "75".to_string();
        assert!(plan(dns.clone()).errors.is_empty());
        dns.priority = "-150".to_string();
        for c in [
            chain("mangle_output", "sentry", "inet", "mangle", "input"),
            chain("mangle_output", "sentry", "inet", "natdest", "output"),
            chain("mangle_output", "sentry", "inet", "", ""),
            chain("dns_input", "sentry", "inet", "filter", "output"),
            chain("dns_input", "sentry", "inet", "mangle", "input"),
            dns,
        ] {
            let name = c.name.clone();
            let p = plan(c);
            assert!(
                p.errors.len() == 1 && p.errors[0].contains("holds the interception rules"),
                "{:?}",
                p.errors
            );
            let hook = p
                .chains()
                .find(|c| c.name == name)
                .and_then(|c| c.base.clone())
                .unwrap()
                .hook;
            assert_eq!(hook, if name == "dns_input" { "input" } else { "output" });
        }
        // a chain of that name in another table is another chain
        assert!(plan(chain("mangle_output", "mytable", "inet", "filter", "input"))
            .errors
            .is_empty());
    }

    #[test]
    fn default_config_plan() {
        let cfg = SystemConfig::parse(SYSTEM_FW).unwrap();
        let plan = Plan::new(Some(&cfg), Some((0, true)));
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
        assert_eq!(plan.tables.len(), 1);
        let t = &plan.tables[0];
        assert_eq!(t.id, TableId::sentry());
        let names: Vec<&str> = t.chains.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "filter_forward",
                "filter_output",
                "filter_input",
                "filter_prerouting",
                "mangle_prerouting",
                "mangle_postrouting",
                "nat_prerouting",
                "nat_postrouting",
                "nat_input",
                "nat_output",
                "mangle_output",
                "mangle_forward",
                "dns_input"
            ]
        );
        let spec = |n: &str| {
            t.chains
                .iter()
                .find(|c| c.name == n)
                .unwrap()
                .base
                .as_ref()
                .unwrap()
                .spec()
        };
        assert_eq!(
            spec("filter_forward"),
            "type filter hook forward priority 0; policy accept;"
        );
        assert_eq!(
            spec("mangle_prerouting"),
            "type filter hook prerouting priority -150; policy accept;"
        );
        // the configured mangle_output (type filter) wins over the interception one (type route)
        assert_eq!(
            spec("mangle_output"),
            "type filter hook output priority -150; policy accept;"
        );
        assert_eq!(
            spec("nat_prerouting"),
            "type nat hook prerouting priority -100; policy accept;"
        );
        assert_eq!(
            spec("nat_postrouting"),
            "type nat hook postrouting priority 100; policy accept;"
        );
        assert_eq!(spec("nat_input"), "type nat hook input priority 100; policy accept;");
        assert_eq!(spec("nat_output"), "type nat hook output priority 100; policy accept;");

        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        // the DNS rule has its own chain: an accepted response still goes
        // through filter_input, were it to hold rules or a drop policy
        let expected_input = "\tchain filter_input {
\t\ttype filter hook input priority 0; policy accept;
\t}
";
        assert!(s.text.contains(expected_input), "{}", s.text);
        let expected_dns = "\tchain dns_input {
\t\ttype filter hook input priority 75; policy accept;
\t\tudp sport 53 ct state established ct direction reply queue num 0 bypass comment \"sentry-key-interception\"
\t}
";
        assert!(s.text.contains(expected_dns), "{}", s.text);
        let expected_output = "\tchain mangle_output {
\t\ttype filter hook output priority -150; policy accept;
\t\ticmp type { echo-request, echo-reply, destination-unreachable } accept comment \"sentry-key-system\"
\t\ticmpv6 type { echo-request, echo-reply, destination-unreachable } accept comment \"sentry-key-system\"
\t\tmeta l4proto != tcp ct state related,new queue num 0 bypass comment \"sentry-key-interception\"
\t\ttcp flags & (fin|syn|rst|ack) == syn queue num 0 bypass comment \"sentry-key-interception\"
\t}
";
        assert!(s.text.contains(expected_output), "{}", s.text);
        // disabled rules are not added
        assert!(!s.text.contains("51820"));
        assert!(!s.text.contains("127.0.0.0"));

        // without interception the system chains are kept
        let plan = Plan::new(Some(&cfg), None);
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert!(s.text.contains("\tchain mangle_output {"));
        assert!(!s.text.contains(INTERCEPTION_KEY));

        // disabled firewall: only interception
        let cfg = SystemConfig { enabled: false, ..cfg };
        assert_eq!(Plan::new(Some(&cfg), Some((0, true))), Plan::new(None, Some((0, true))));
    }

    #[test]
    fn invalid_rules_are_reported() {
        let mut c = chain("filter_input", "sentry", "inet", "filter", "input");
        c.rules = vec![
            rule("good", "tcp", &[("dport", "22")], "accept"),
            rule("bad-port", "tcp", &[("dport", "ssh")], "accept"),
            rule("bad-verdict", "udp", &[("dport", "53")], "stop"),
            rule("bad-stmt", "foo", &[], "accept"),
        ];
        let mut disabled = rule("disabled", "foo", &[], "accept");
        disabled.enabled = false;
        c.rules.push(disabled);
        let plan = Plan::new(Some(&config(vec![c])), None);
        assert_eq!(plan.errors.len(), 3, "{:?}", plan.errors);
        assert!(plan.errors[0].ends_with("(bad-port)"));
        assert!(plan.errors[1].ends_with("(bad-verdict)"));
        assert!(plan.errors[2].ends_with("(bad-stmt)"));
        let rules = &plan.tables[0].chains[0].rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].text, "tcp dport 22 accept");

        let bad_chains = vec![
            chain("", "sentry", "inet", "filter", "input"),
            chain("c", "sentry", "", "filter", "input"),
            chain("c", "sentry", "foo", "filter", "input"),
            chain("c", "bad table", "inet", "filter", "input"),
            chain("c", "t", "inet", "natdest", "forward"),
            chain("c", "t", "netdev", "filter", "input"),
            chain("c", "t", "arp", "filter", "forward"),
            chain("c", "t", "bridge", "filter", "ingress"),
            FwChain {
                priority: "10; flush ruleset".to_string(),
                ..chain("c", "t", "inet", "filter", "input")
            },
        ];
        let plan = Plan::new(Some(&config(bad_chains)), None);
        assert_eq!(plan.errors.len(), 9, "{:?}", plan.errors);
        assert!(plan.tables.is_empty());
    }

    #[test]
    fn chain_priorities() {
        let base = |family: &str, ctype: &str, hook: &str| {
            chain_base(&chain("c", "t", family, ctype, hook))
                .unwrap()
                .map(|b| (b.ctype, b.hook, b.priority))
        };
        let b = |t: &'static str, h: &str, p: i32| Some((t, h.to_string(), p.to_string()));
        assert_eq!(base("inet", "", ""), None);
        assert_eq!(base("inet", "filter", "input"), b("filter", "input", 0));
        assert_eq!(base("inet", "mangle", "output"), b("filter", "output", -150));
        assert_eq!(base("inet", "raw", "prerouting"), b("filter", "prerouting", -300));
        assert_eq!(base("inet", "conntrack", "prerouting"), b("filter", "prerouting", -200));
        assert_eq!(base("inet", "conntrack", "postrouting"), b("nat", "postrouting", 300));
        assert_eq!(base("inet", "conntrack", "input"), b("filter", "input", i32::MAX));
        assert_eq!(base("ip", "natdest", "prerouting"), b("nat", "prerouting", -100));
        assert_eq!(base("ip", "natsource", "postrouting"), b("nat", "postrouting", 100));
        assert_eq!(base("inet", "security", "input"), b("filter", "input", 50));
        assert_eq!(base("inet", "selinux", "input"), b("filter", "input", 225));
        assert_eq!(base("inet", "selinux", "postrouting"), b("filter", "postrouting", -225));
        assert_eq!(base("bridge", "filter", "prerouting"), b("filter", "prerouting", -300));
        assert_eq!(base("bridge", "filter", "forward"), b("filter", "forward", -200));
        assert_eq!(base("netdev", "filter", "ingress"), b("filter", "ingress", 0));
        assert_eq!(base("inet", "Filter", "OUTPUT"), b("filter", "output", 0));
        // an unknown hook or type is an error, not output or filter: a chain
        // "inptu" with policy drop dropped all outgoing traffic
        for (ctype, hook) in [
            ("filter", "inptu"),
            ("filter", "egress"),
            ("filter", ""),
            ("filtre", "input"),
        ] {
            let e = chain_base(&chain("c", "t", "inet", ctype, hook)).unwrap_err();
            assert!(e.starts_with("invalid chain"), "{e}");
        }

        let mut c = chain("c", "t", "inet", "filter", "input");
        c.priority = "-5".to_string();
        c.policy = "DROP".to_string();
        assert_eq!(
            chain_base(&c).unwrap().unwrap().spec(),
            "type filter hook input priority -5; policy drop;"
        );
        c.priority = "mangle".to_string();
        assert_eq!(chain_base(&c).unwrap().unwrap().priority, "mangle");
    }

    #[test]
    fn regular_chains_counters_and_jumps() {
        let mut out = chain("output", "mytable", "ip", "filter", "output");
        let mut cnt = rule("cnt", "counter", &[("name", "out-counter")], "");
        cnt.expressions.push(Expressions {
            statement: Some(ExprStatement {
                name: "notrack".to_string(),
                ..Default::default()
            }),
        });
        out.rules = vec![rule("j", "tcp", &[("dport", "80")], "jump"), cnt];
        out.rules[0].target_parameters = "web".to_string();
        let mut web = chain("web", "mytable", "ip", "", "");
        web.rules = vec![rule("l", "log", &[("prefix", "web")], "accept")];
        let plan = Plan::new(Some(&config(vec![out, web])), None);
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert_eq!(
            s.text,
            "add table ip mytable
add counter ip mytable out-counter
add chain ip mytable output { type filter hook output priority 0; policy accept; }
add chain ip mytable web
insert rule ip mytable output counter name \"out-counter\" notrack comment \"sentry-key-system\"
insert rule ip mytable output tcp dport 80 jump web comment \"sentry-key-system\"
insert rule ip mytable web log prefix \"web\" accept comment \"sentry-key-system\"
"
        );
        assert_eq!(s.tables, BTreeSet::from([TableId::new("ip", "mytable")]));
    }

    const LISTING: &str = r#"table inet filter { # handle 1
	counter cnt1 { # handle 3
		packets 0 bytes 0
	}

	counter sentry { # handle 8
		packets 0 bytes 0
	}

	set blocked { # handle 4
		type ipv4_addr
		elements = { 1.1.1.1, 2.2.2.2,
			     3.3.3.3 }
	}

	chain input { # handle 1
		type filter hook input priority filter; policy drop;
		tcp dport 443 accept comment "sentry-key-system" # handle 10
		tcp dport { 80, 8080 } counter name "sentry" accept comment "sentry-key-system" # handle 9
		tcp dport 22 accept comment "my { rule # handle 99" # handle 5
		ip saddr @blocked drop # handle 6
	}

	chain newchain { # handle 7
		tcp dport 443 accept comment "sentry-key-system" # handle 11
	}
}
table inet sentry { # handle 2
	chain filter_input { # handle 1
		type filter hook input priority filter; policy accept;
		tcp dport 22 accept comment "sentry-key-system" # handle 5
	}
	chain dns_input { # handle 3
		type filter hook input priority filter + 75; policy accept;
		udp sport 53 ct state established ct direction reply queue flags bypass to 0 comment "sentry-key-interception" # handle 4
	}
	chain mangle_output { # handle 2
		type route hook output priority mangle; policy accept;
		icmp type echo-request accept comment "sentry-key-system" # handle 6
		meta l4proto != tcp ct state established,related queue flags bypass to 0 comment "sentry-key-interception" # handle 7
		tcp flags & (fin | syn | rst | ack) == syn queue flags bypass to 0 comment "sentry-key-interception" # handle 8
	}
}
# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter { # handle 3
	chain OUTPUT { # handle 1
		type filter hook output priority filter; policy accept;
		meta l4proto icmp counter packets 0 bytes 0 accept # handle 2
	}
}
"#;

    #[test]
    fn parse_listing() {
        let rs = Ruleset::parse(LISTING);
        assert_eq!(rs.tables.len(), 3);
        let filter = &rs.tables[0];
        assert_eq!(filter.id, TableId::new("inet", "filter"));
        assert_eq!(filter.counters, ["cnt1", "sentry"]);
        // the set
        assert!(filter.other);
        assert!(!rs.tables[1].other && !rs.tables[2].other);
        assert_eq!(filter.chains.len(), 2);
        let input = &filter.chains[0];
        assert_eq!(input.spec.as_deref(), Some("type filter hook input priority filter;"));
        assert_eq!(input.policy.as_deref(), Some("drop"));
        let handles: Vec<(u64, bool)> = input.rules.iter().map(|r| (r.handle, r.ours())).collect();
        assert_eq!(handles, [(10, true), (9, true), (5, false), (6, false)]);
        assert_eq!(input.rules[2].comment.as_deref(), Some("my { rule # handle 99"));
        assert_eq!(filter.chains[1].spec, None);
        assert_eq!(
            rs.chain(&TableId::new("ip", "filter"), "OUTPUT").unwrap().rules[0].handle,
            2
        );
        assert!(interception_ok(&rs));
    }

    #[test]
    fn interception_checks() {
        assert!(!interception_ok(&Ruleset::default()));
        // DNS rule not first
        let dns = "\t\tudp sport 53 ct state established ct direction reply queue flags bypass to 0 \
                   comment \"sentry-key-interception\" # handle 4\n";
        let moved = LISTING.replace(dns, &format!("\t\taccept # handle 12\n{dns}"));
        assert_ne!(moved, LISTING);
        assert!(!interception_ok(&Ruleset::parse(&moved)));
        // a rule appended after the queue rules
        let last = "== syn queue flags bypass to 0 comment \"sentry-key-interception\" # handle 8\n";
        let appended = LISTING.replace(last, &format!("{last}\t\taccept # handle 9\n"));
        assert!(!interception_ok(&Ruleset::parse(&appended)));
        // missing rule
        let missing = LISTING.replace("comment \"sentry-key-interception\" # handle 4", "# handle 4");
        assert!(!interception_ok(&Ruleset::parse(&missing)));
    }

    #[test]
    fn foreign_tables() {
        let cur = Ruleset::parse(LISTING);
        let mut input = chain("input", "filter", "inet", "filter", "input");
        input.rules = vec![
            rule("a", "tcp", &[("dport", "80")], "accept"),
            rule("b", "udp", &[("dport", "53")], "drop"),
        ];
        let mut new = chain("mychain", "filter", "inet", "", "");
        new.rules = vec![rule("c", "counter", &[("name", "mine")], "accept")];
        let nat = chain("post", "nat", "ip", "natsource", "postrouting");
        let plan = Plan::new(Some(&config(vec![input, new, nat])), Some((0, true)));
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("sentryd").join("nftables-1.json");
        let with_state = |cookie| Nft::with_state_file(String::new(), 0, true, Some(state.clone()), Some(cookie));
        let mut nft = with_state(7);
        let s = nft.script(&plan, &cur, &|_| true, &|_| true);
        // stale rules of ours in other tables are deleted, our table is re-created,
        // the user's chain policy is changed, a missing table is created
        let (head, rest) = s.text.split_once("add table inet sentry\n").unwrap();
        assert_eq!(
            head,
            "delete rule inet filter input handle 10
delete rule inet filter input handle 9
delete rule inet filter newchain handle 11
"
        );
        let (ours, tail) = rest.split_once("\n}\n").unwrap();
        assert!(ours.starts_with("delete table inet sentry\ntable inet sentry {\n\tchain dns_input {"));
        assert_eq!(
            tail,
            "add counter inet filter mine
add table ip nat
add chain inet filter input { type filter hook input priority filter; policy accept; }
add chain inet filter mychain
add chain ip nat post { type nat hook postrouting priority 100; policy accept; }
insert rule inet filter input udp dport 53 drop comment \"sentry-key-system\"
insert rule inet filter input tcp dport 80 accept comment \"sentry-key-system\"
insert rule inet filter mychain counter name \"mine\" accept comment \"sentry-key-system\"
"
        );
        assert_eq!(s.tables, BTreeSet::from([TableId::new("ip", "nat")]));
        assert_eq!(
            s.chains,
            [
                ForeignChain {
                    table: TableId::new("inet", "filter"),
                    name: "input".to_string(),
                    created: false,
                    spec: Some("type filter hook input priority filter;".to_string()),
                    policy: Some("drop".to_string()),
                },
                ForeignChain {
                    table: TableId::new("inet", "filter"),
                    name: "mychain".to_string(),
                    created: true,
                    spec: None,
                    policy: None,
                },
                ForeignChain {
                    table: TableId::new("ip", "nat"),
                    name: "post".to_string(),
                    created: true,
                    spec: Some("type nat hook postrouting priority 100;".to_string()),
                    policy: None,
                },
            ]
        );
        assert_eq!(
            s.counters,
            BTreeSet::from([(TableId::new("inet", "filter"), "mine".to_string())])
        );
        nft.commit(s);

        // cleaning up: policy restored, created chains and counter deleted, and the table
        // we created too, as it holds nothing else
        let after = r#"table inet filter { # handle 1
	counter mine { # handle 12
	}
	chain input { # handle 1
		type filter hook input priority filter; policy accept;
		tcp dport 80 accept comment "sentry-key-system" # handle 20
		udp dport 53 drop comment "sentry-key-system" # handle 21
		tcp dport 22 accept # handle 5
	}
	chain mychain { # handle 7
		counter name "mine" accept comment "sentry-key-system" # handle 22
	}
}
table inet sentry { # handle 30
}
table ip nat { # handle 31
	chain post { # handle 1
		type nat hook postrouting priority srcnat; policy accept;
	}
}
"#;
        let cleanup = |nft: &Nft| nft.script(&Plan::default(), &Ruleset::parse(after), &|_| true, &|_| true);
        let s = cleanup(&nft);
        assert_eq!(
            s.text,
            "delete table inet sentry
delete rule inet filter input handle 20
delete rule inet filter input handle 21
delete rule inet filter mychain handle 22
add chain inet filter input { type filter hook input priority filter; policy drop; }
delete chain inet filter mychain
delete chain ip nat post
delete counter inet filter mine
delete table ip nat
"
        );
        assert_eq!(
            s,
            Script {
                text: s.text.clone(),
                ..Default::default()
            }
        );

        // The daemon crashed: the next one (in this network namespace) knows
        // what it added, and removes the same, then the file
        assert!(state.exists());
        let mut restarted = with_state(7);
        assert_eq!(cleanup(&restarted), s);
        // (without it, only the rules are known to be ours: the policy stays
        // drop, the chains stay)
        let unaware = "delete table inet sentry
delete rule inet filter input handle 20
delete rule inet filter input handle 21
delete rule inet filter mychain handle 22
";
        assert_eq!(cleanup(&with_state(8)).text, unaware);
        restarted.commit(cleanup(&restarted));
        assert!(!state.exists());
        assert_eq!(cleanup(&with_state(7)).text, unaware);
    }

    /// A named counter is declared with the rules using it, not in the
    /// script that adds the interception rules alone: a name nft refuses
    /// (`icmp`, `log`...) fails those rules, not the interception.
    #[test]
    fn counters_come_with_their_rules() {
        let mut out = chain("output", "mytable", "ip", "filter", "output");
        out.rules = vec![
            rule("c", "counter", &[("name", "icmp")], "accept"),
            rule("a", "tcp", &[("dport", "80")], "accept"),
        ];
        let mut own = chain("filter_input", "sentry", "inet", "filter", "input");
        own.rules = vec![rule("o", "counter", &[("name", "log")], "accept")];
        let plan = Plan::new(Some(&config(vec![out, own])), Some((0, true)));
        assert!(plan.errors.is_empty(), "{:?}", plan.errors);
        let (nft, cur) = (Nft::default(), Ruleset::default());
        let base = nft.script(&plan, &cur, &|_| false, &|_| false);
        assert!(base.text.contains("queue num 0 bypass"), "{}", base.text);
        let tcp = nft.script(&plan, &cur, &|_| true, &|r| r.text.starts_with("tcp"));
        for s in [&base, &tcp] {
            assert!(!s.text.contains("counter"), "{}", s.text);
            assert!(s.counters.is_empty());
        }
        let all = nft.script(&plan, &cur, &|_| true, &|_| true);
        assert!(all.text.contains("add counter ip mytable icmp\n"), "{}", all.text);
        assert!(all.text.contains("\tcounter log {\n\t}\n"), "{}", all.text);
    }

    #[test]
    fn keep_filters() {
        let mut c = chain("filter_input", "sentry", "inet", "filter", "input");
        c.rules = vec![
            rule("a", "tcp", &[("dport", "1")], "accept"),
            rule("b", "tcp", &[("dport", "2")], "accept"),
        ];
        let other = chain("other", "sentry", "inet", "filter", "forward");
        let plan = Plan::new(Some(&config(vec![c, other])), Some((0, false)));
        let b = plan.chains().flat_map(|c| &c.rules).find(|r| r.id == "b").unwrap().n;
        let s = Nft::default().script(&plan, &Ruleset::default(), &|c| c.name == "filter_input", &|r| r.n == b);
        assert!(s
            .text
            .contains("udp sport 53 ct state established ct direction reply queue num 0 comment"));
        assert!(s.text.contains("tcp dport 2 accept"));
        assert!(!s.text.contains("tcp dport 1 accept"));
        assert!(!s.text.contains("chain other"));
        // the interception chains are always kept
        let s = Nft::default().script(&plan, &Ruleset::default(), &|_| false, &|_| false);
        assert!(s.text.contains("\tchain dns_input {") && s.text.contains("\tchain mangle_output {"));
        assert!(!s.text.contains("chain filter_input"));
    }

    /// A table created for the system rules is not ours as a whole: what
    /// others add to it afterwards survives a reload and the daemon's exit.
    #[test]
    fn created_tables_are_shared() {
        let mut nft = Nft::default();
        let mut c = chain("input", "filter", "inet", "filter", "input");
        c.rules.push(rule("ssh", "tcp", &[("dport", "22")], "accept"));
        let plan = Plan::new(Some(&config(vec![c])), None);
        // `inet filter` does not exist yet
        let s = nft.script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        assert_eq!(
            s.text,
            "add table inet filter
add chain inet filter input { type filter hook input priority 0; policy accept; }
insert rule inet filter input tcp dport 22 accept comment \"sentry-key-system\"
"
        );
        nft.commit(s);

        // later, someone adds a chain and a set of their own to it
        let ours = "table inet filter { # handle 1
\tchain input { # handle 1
\t\ttype filter hook input priority filter; policy accept;
\t\ttcp dport 22 accept comment \"sentry-key-system\" # handle 3
\t}
";
        let theirs = "\tchain admin_input { # handle 5
\t\ttype filter hook input priority filter + 10; policy drop;
\t\tct state established,related accept # handle 6
\t}
";
        let shared = Ruleset::parse(&format!("{ours}{theirs}}}\n"));
        assert_eq!(shared.tables[0].chains.len(), 2);
        let reload = nft.script(&plan, &shared, &|_| true, &|_| true);
        assert_eq!(
            reload.text,
            "delete rule inet filter input handle 3
add chain inet filter input { type filter hook input priority 0; policy accept; }
insert rule inet filter input tcp dport 22 accept comment \"sentry-key-system\"
"
        );
        // at exit: our rule and chain go, the table stays
        let clear = nft.script(&Plan::default(), &shared, &|_| true, &|_| true);
        assert_eq!(
            clear.text,
            "delete rule inet filter input handle 3
delete chain inet filter input
"
        );
        let with_set = Ruleset::parse(&format!(
            "{ours}\tset blocked {{ # handle 9\n\t\ttype ipv4_addr\n\t}}\n}}\n"
        ));
        let clear = nft.script(&Plan::default(), &with_set, &|_| true, &|_| true);
        assert!(!clear.text.contains("delete table"), "{}", clear.text);
        // a rule added to our chain keeps the chain too
        let in_chain = ours.replace("\t}\n", "\t\tudp dport 53 accept # handle 8\n\t}\n");
        let clear = nft.script(
            &Plan::default(),
            &Ruleset::parse(&format!("{in_chain}}}\n")),
            &|_| true,
            &|_| true,
        );
        assert_eq!(clear.text, "delete rule inet filter input handle 3\n");

        // nobody else uses it: the table goes with what we added
        let alone = Ruleset::parse(&format!("{ours}}}\n"));
        let clear = nft.script(&Plan::default(), &alone, &|_| true, &|_| true);
        assert_eq!(
            clear.text,
            "delete rule inet filter input handle 3
delete chain inet filter input
delete table inet filter
"
        );
        // ... unless it was there before us
        let clear = Nft::default().script(&Plan::default(), &alone, &|_| true, &|_| true);
        assert_eq!(clear.text, "delete rule inet filter input handle 3\n");
    }

    /// A chain cannot change its hook or priority: one we created is
    /// re-created when the configuration changes them.
    #[test]
    fn created_chains_follow_their_definition() {
        let mut nft = Nft::default();
        let mut c = chain("input", "filter", "inet", "filter", "input");
        c.rules.push(rule("ssh", "tcp", &[("dport", "22")], "accept"));
        let plan = Plan::new(Some(&config(vec![c.clone()])), None);
        let s = nft.script(&plan, &Ruleset::default(), &|_| true, &|_| true);
        nft.commit(s);
        let listing = "table inet filter { # handle 1
\tchain input { # handle 1
\t\ttype filter hook input priority filter; policy accept;
\t\ttcp dport 22 accept comment \"sentry-key-system\" # handle 3
\t}
}
";
        let cur = Ruleset::parse(listing);
        // unchanged (but for the policy, which a chain can change)
        c.policy = "drop".to_string();
        let plan = Plan::new(Some(&config(vec![c.clone()])), None);
        let s = nft.script(&plan, &cur, &|_| true, &|_| true);
        assert!(!s.text.contains("delete chain"), "{}", s.text);
        assert!(s
            .text
            .contains("add chain inet filter input { type filter hook input priority 0; policy drop; }"));

        c.priority = "10".to_string();
        let plan = Plan::new(Some(&config(vec![c])), None);
        let s = nft.script(&plan, &cur, &|_| true, &|_| true);
        assert_eq!(
            s.text,
            "delete rule inet filter input handle 3
delete chain inet filter input
add chain inet filter input { type filter hook input priority 10; policy drop; }
insert rule inet filter input tcp dport 22 accept comment \"sentry-key-system\"
"
        );
        // not with someone else's rule in it: nft reports the conflict
        let used = Ruleset::parse(&listing.replace("\t}\n", "\t\taccept # handle 9\n\t}\n"));
        let s = nft.script(&plan, &used, &|_| true, &|_| true);
        assert!(!s.text.contains("delete chain"), "{}", s.text);
    }

    #[test]
    fn nft_errors() {
        let msg = "nft: /dev/stdin:3:3-14: Error: Could not process rule: Operation not supported\n\
                   \t\tmeta nftrace 1 accept\n\t\t^^^^^^^^^^^^";
        assert_eq!(nft_error(msg), "Could not process rule: Operation not supported");
        assert_eq!(nft_error("nft: boom"), "nft: boom");
    }
}
