//! iptables backend (port of `firewall/iptables`): runs iptables/ip6tables,
//! tagging every rule with a comment so that they can be found and deleted.

use super::config::{FwRule, SystemConfig};
use super::{DNS_KEY, INTERCEPTION_KEY, SYSTEM_KEY};
use crate::core;
use crate::dns::redirect::Redirect;

pub const NAME: &str = "iptables";

const TABLES: &[&str] = &["filter", "mangle", "nat", "raw", "security"];

/// A rule, without the action (-I, -A, -D, -C).
#[derive(Debug, Clone, PartialEq)]
pub struct IptRule {
    pub table: String,
    pub chain: String,
    pub spec: Vec<String>,
}

impl IptRule {
    pub fn args(&self, action: &str) -> Vec<String> {
        let mut args = vec![
            "-t".to_string(),
            self.table.clone(),
            action.to_string(),
            self.chain.clone(),
        ];
        args.extend(self.spec.iter().cloned());
        args
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn comment(key: &str) -> Vec<String> {
    strings(&["-m", "comment", "--comment", key])
}

fn nfqueue(queue_num: u16, bypass: bool) -> Vec<String> {
    let mut v = strings(&["-j", "NFQUEUE", "--queue-num", &queue_num.to_string()]);
    if bypass {
        v.push("--queue-bypass".to_string());
    }
    v
}

/// Where DNS answers are queued from: the INPUT chain of the security
/// table, which comes after filter's, so only the answers the firewall let
/// in are seen. (Not from filter itself: a packet the daemon accepts goes
/// on with the next table of the hook, so it would skip the rest of filter
/// INPUT, and its policy.)
pub const DNS_TABLE: &str = "security";
/// Without a security table (iptable_security), before the filter rules.
pub const DNS_TABLE_FALLBACK: &str = "mangle";

/// `-t <table> -I INPUT -p udp --sport 53 -m conntrack --ctstate ESTABLISHED
/// --ctdir REPLY -j NFQUEUE --queue-num N [--queue-bypass]`: answers to the
/// queries of this host only.
pub fn dns_rule(table: &str, queue_num: u16, bypass: bool) -> IptRule {
    let mut spec = strings(&["-p", "udp", "--sport", "53"]);
    spec.extend(strings(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED",
        "--ctdir",
        "REPLY",
    ]));
    spec.extend(comment(INTERCEPTION_KEY));
    spec.extend(nfqueue(queue_num, bypass));
    IptRule {
        table: table.to_string(),
        chain: "INPUT".to_string(),
        spec,
    }
}

/// `-t mangle -A OUTPUT -m conntrack --ctstate NEW,RELATED -j NFQUEUE ...`
pub fn conn_rule(queue_num: u16, bypass: bool) -> IptRule {
    let mut spec = strings(&["-m", "conntrack", "--ctstate", "NEW,RELATED"]);
    spec.extend(comment(INTERCEPTION_KEY));
    spec.extend(nfqueue(queue_num, bypass));
    IptRule {
        table: "mangle".to_string(),
        chain: "OUTPUT".to_string(),
        spec,
    }
}

/// DNS.Redirect (`dns::redirect`), for iptables then ip6tables: the queries
/// of all but systemd-resolved to port 53 of another host go to its stub
/// over IPv4, and over IPv6 if `r.ipv6` (nat OUTPUT, after the queue of
/// mangle OUTPUT); else, and to port 853, they are refused (filter OUTPUT).
/// Those sent to the stub get 127.0.0.1 as their source, which it answers
/// (nat POSTROUTING).
pub fn dns_redirect_rules(r: Redirect) -> [Vec<IptRule>; 2] {
    use crate::dns::redirect::{DNS_PORT, DOT_PORT, STUB, STUB6, STUB_SOURCE};
    let rule = |table: &str, proto: &str, port: u16, target: &[&str]| {
        let mut spec = strings(&["-p", proto, "--dport", &port.to_string()]);
        // (not to this host)
        spec.extend(strings(&["-m", "addrtype", "!", "--dst-type", "LOCAL"]));
        spec.extend(strings(&[
            "-m",
            "owner",
            "!",
            "--uid-owner",
            &r.resolved_uid.to_string(),
        ]));
        spec.extend(comment(DNS_KEY));
        spec.extend(strings(target));
        IptRule {
            table: table.to_string(),
            chain: "OUTPUT".to_string(),
            spec,
        }
    };
    let (stub, stub6) = (STUB.to_string(), STUB6.to_string());
    let to_stub = ["-j", "DNAT", "--to-destination", stub.as_str()];
    let to_stub6 = ["-j", "DNAT", "--to-destination", stub6.as_str()];
    let reset = ["-j", "REJECT", "--reject-with", "tcp-reset"];
    let dot = || {
        [
            rule("filter", "udp", DOT_PORT, &["-j", "REJECT"]),
            rule("filter", "tcp", DOT_PORT, &reset),
        ]
    };
    let mut ipv4 = vec![
        rule("nat", "udp", DNS_PORT, &to_stub),
        rule("nat", "tcp", DNS_PORT, &to_stub),
    ];
    let (stub_source, port) = (STUB_SOURCE.to_string(), DNS_PORT.to_string());
    for proto in ["udp", "tcp"] {
        let mut spec = strings(&["-p", proto, "-d", &stub, "--dport", &port, "!", "-s", "127.0.0.0/8"]);
        spec.extend(strings(&["-m", "conntrack", "--ctstate", "DNAT"]));
        spec.extend(comment(DNS_KEY));
        spec.extend(strings(&["-j", "SNAT", "--to-source", &stub_source]));
        ipv4.push(IptRule {
            table: "nat".to_string(),
            chain: "POSTROUTING".to_string(),
            spec,
        });
    }
    ipv4.extend(dot());
    let mut ipv6 = if r.ipv6 {
        vec![
            rule("nat", "udp", DNS_PORT, &to_stub6),
            rule("nat", "tcp", DNS_PORT, &to_stub6),
        ]
    } else {
        vec![
            rule("filter", "udp", DNS_PORT, &["-j", "REJECT"]),
            rule("filter", "tcp", DNS_PORT, &reset),
        ]
    };
    ipv6.extend(dot());
    [ipv4, ipv6]
}

/// The legacy `Rule` entries of the configuration (iptables ignores chains).
pub fn system_rules(cfg: &SystemConfig) -> (Vec<IptRule>, Vec<String>) {
    let (mut rules, mut errors) = (Vec::new(), Vec::new());
    // version 0 has no Enabled field
    if !cfg.enabled && cfg.version > 0 {
        return (rules, errors);
    }
    for r in cfg.system_rules.iter().filter_map(|g| g.rule.as_ref()) {
        if !r.enabled && cfg.version > 0 {
            continue;
        }
        match system_rule(r) {
            Ok(r) => rules.push(r),
            Err(e) => errors.push(e),
        }
    }
    (rules, errors)
}

/// `-t <Table> <Chain> <Parameters> -m comment --comment ... -j <Target> <TargetParameters>`
pub fn system_rule(r: &FwRule) -> Result<IptRule, String> {
    let (chain, target) = (r.chain.trim(), r.target.trim());
    if chain.is_empty() || target.is_empty() {
        return Err(format!(
            "invalid iptables rule, chain and target required: {:?} {:?}",
            r.chain, r.target
        ));
    }
    let table = if r.table.trim().is_empty() {
        "filter"
    } else {
        r.table.trim()
    };
    let mut spec: Vec<String> = r.parameters.split_whitespace().map(String::from).collect();
    spec.extend(comment(SYSTEM_KEY));
    spec.extend(strings(&["-j", target]));
    spec.extend(r.target_parameters.split_whitespace().map(String::from));
    Ok(IptRule {
        table: table.to_string(),
        chain: chain.to_string(),
        spec,
    })
}

/// Rules of `iptables -t <table> -S` tagged with `key` (any of ours if
/// `None`), as `-D` arguments.
pub fn tagged_rules(table: &str, listing: &str, key: Option<&str>) -> Vec<Vec<String>> {
    let ours = |c: &str| match key {
        Some(k) => c == k,
        None => c == INTERCEPTION_KEY || c == SYSTEM_KEY || c == DNS_KEY,
    };
    listing
        .lines()
        .filter_map(|line| {
            let mut args = split_args(line);
            let tagged = args.windows(2).any(|w| w[0] == "--comment" && ours(&w[1]));
            if args.first().map(String::as_str) != Some("-A") || !tagged {
                return None;
            }
            args[0] = "-D".to_string();
            Some([vec!["-t".to_string(), table.to_string()], args].concat())
        })
        .collect()
}

/// Splits an `iptables -S` line, honoring double quotes.
fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut escaped, mut has_arg) = (false, false, false);
    for c in line.chars() {
        match c {
            _ if escaped => {
                cur.push(c);
                escaped = false;
            }
            '\\' if quoted => escaped = true,
            '"' => {
                quoted = !quoted;
                has_arg = true;
            }
            c if c.is_whitespace() && !quoted => {
                if has_arg || !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
                has_arg = false;
            }
            c => cur.push(c),
        }
    }
    if has_arg || !cur.is_empty() {
        args.push(cur);
    }
    args
}

pub struct Ipt {
    bins: Vec<String>,
    pub queue_num: u16,
    pub bypass: bool,
    intercepting: bool,
    /// The table DNS answers are queued from.
    dns_table: &'static str,
    /// System rules currently loaded.
    system: Option<Vec<IptRule>>,
    /// The DNS.Redirect rules loaded, for systemd-resolved's uid.
    redirect: Option<Option<Redirect>>,
}

impl Ipt {
    pub fn new(bin: String, queue_num: u16, bypass: bool) -> Ipt {
        let mut bins = vec![bin];
        // on some systems IPv6 is disabled
        if core::ipv6_enabled() {
            bins.push(core::which("ip6tables").unwrap_or_else(|| "ip6tables".to_string()));
        }
        Ipt {
            bins,
            queue_num,
            bypass,
            intercepting: false,
            dns_table: DNS_TABLE,
            system: None,
            redirect: None,
        }
    }

    /// Runs the rule with iptables and ip6tables, returning the errors.
    fn run(&self, action: &str, rule: &IptRule) -> Vec<String> {
        let args = rule.args(action);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.bins
            .iter()
            .filter_map(|bin| core::exec(bin, &args).err().map(|e| e.to_string()))
            .collect()
    }

    /// Deletes the rules tagged with `key` (all of ours if `None`).
    fn sweep(&self, key: Option<&str>) {
        for bin in &self.bins {
            for table in TABLES {
                let Ok(out) = core::exec(bin, &["-t", table, "-S"]) else {
                    continue;
                };
                for args in tagged_rules(table, &out, key) {
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    if let Err(e) = core::exec(bin, &args) {
                        crate::debug!("iptables: error deleting rule: {}", e);
                    }
                }
            }
        }
    }

    pub fn apply(
        &mut self,
        cfg: &SystemConfig,
        intercept: bool,
        redirect: Option<Redirect>,
    ) -> anyhow::Result<Vec<String>> {
        let (rules, mut errors) = system_rules(cfg);
        if self.redirect != Some(redirect) {
            self.sweep(Some(DNS_KEY));
            if let Some(r) = redirect {
                for (bin, family) in self.bins.iter().zip(dns_redirect_rules(r)) {
                    for r in &family {
                        let args = r.args("-I");
                        let args: Vec<&str> = args.iter().map(String::as_str).collect();
                        if let Err(e) = core::exec(bin, &args) {
                            errors.push(format!("DNS.Redirect: {e}"));
                        }
                    }
                }
            }
            self.redirect = Some(redirect);
        }
        if self.system.as_ref() != Some(&rules) {
            self.sweep(Some(SYSTEM_KEY));
            // inserted in reverse order, so they end up on top in the configured order
            for r in rules.iter().rev() {
                errors.extend(self.run("-I", r));
            }
            self.system = Some(rules);
        }
        if intercept && !self.intercepting {
            self.dns_table = DNS_TABLE;
            let mut errs = self.run("-I", &dns_rule(DNS_TABLE, self.queue_num, self.bypass));
            if !errs.is_empty() {
                self.sweep(Some(INTERCEPTION_KEY));
                crate::warning!(
                    "iptables: DNS answers queued from the {} table, before the filter rules ({})",
                    DNS_TABLE_FALLBACK,
                    errs.join("; ")
                );
                self.dns_table = DNS_TABLE_FALLBACK;
                errs = self.run("-I", &dns_rule(DNS_TABLE_FALLBACK, self.queue_num, self.bypass));
            }
            errs.extend(self.run("-A", &conn_rule(self.queue_num, self.bypass)));
            if !errs.is_empty() {
                self.sweep(Some(INTERCEPTION_KEY));
                anyhow::bail!("error adding the interception rules: {}", errs.join("; "));
            }
            self.intercepting = true;
        } else if !intercept && self.intercepting {
            self.sweep(Some(INTERCEPTION_KEY));
            self.intercepting = false;
        }
        Ok(errors)
    }

    /// Deletes and adds again every rule.
    pub fn reload(
        &mut self,
        cfg: &SystemConfig,
        intercept: bool,
        redirect: Option<Redirect>,
    ) -> anyhow::Result<Vec<String>> {
        self.clear();
        self.apply(cfg, intercept, redirect)
    }

    /// Removes every rule we added, stale ones included.
    pub fn clear(&mut self) {
        self.sweep(None);
        self.intercepting = false;
        self.system = None;
        self.redirect = None;
    }

    pub fn interception_loaded(&self) -> bool {
        let rules = [
            dns_rule(self.dns_table, self.queue_num, self.bypass),
            conn_rule(self.queue_num, self.bypass),
        ];
        rules.iter().all(|r| self.run("-C", r).is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::config::FwChains;

    const SYSTEM_FW: &str = include_str!("../../../../data/system-fw.json");

    fn join(v: &[String]) -> String {
        v.join(" ")
    }

    #[test]
    fn interception_rules() {
        assert_eq!(
            join(&dns_rule(DNS_TABLE, 0, true).args("-I")),
            "-t security -I INPUT -p udp --sport 53 -m conntrack --ctstate ESTABLISHED --ctdir REPLY \
             -m comment --comment sentry-key-interception -j NFQUEUE --queue-num 0 --queue-bypass"
        );
        assert_eq!(dns_rule(DNS_TABLE_FALLBACK, 0, true).table, "mangle");
        assert_eq!(
            join(&conn_rule(2, false).args("-A")),
            "-t mangle -A OUTPUT -m conntrack --ctstate NEW,RELATED -m comment --comment sentry-key-interception \
             -j NFQUEUE --queue-num 2"
        );
    }

    #[test]
    fn dns_redirect() {
        let v4 = Redirect {
            resolved_uid: 977,
            ipv6: false,
        };
        let [ipv4, ipv6] = dns_redirect_rules(v4);
        let all = |rules: &[IptRule]| rules.iter().map(|r| join(&r.args("-I"))).collect::<Vec<_>>();
        let tail = "-m addrtype ! --dst-type LOCAL -m owner ! --uid-owner 977 -m comment --comment sentry-key-dns -j";
        let dot = [
            format!("-t filter -I OUTPUT -p udp --dport 853 {tail} REJECT"),
            format!("-t filter -I OUTPUT -p tcp --dport 853 {tail} REJECT --reject-with tcp-reset"),
        ];
        let source = "-d 127.0.0.53 --dport 53 ! -s 127.0.0.0/8 -m conntrack --ctstate DNAT \
                      -m comment --comment sentry-key-dns -j SNAT --to-source 127.0.0.1";
        assert_eq!(
            all(&ipv4),
            [
                format!("-t nat -I OUTPUT -p udp --dport 53 {tail} DNAT --to-destination 127.0.0.53"),
                format!("-t nat -I OUTPUT -p tcp --dport 53 {tail} DNAT --to-destination 127.0.0.53"),
                format!("-t nat -I POSTROUTING -p udp {source}"),
                format!("-t nat -I POSTROUTING -p tcp {source}"),
                dot[0].clone(),
                dot[1].clone(),
            ]
        );
        assert_eq!(
            all(&ipv6),
            [
                format!("-t filter -I OUTPUT -p udp --dport 53 {tail} REJECT"),
                format!("-t filter -I OUTPUT -p tcp --dport 53 {tail} REJECT --reject-with tcp-reset"),
                dot[0].clone(),
                dot[1].clone(),
            ]
        );
        // over IPv6 too, to [::1]:53
        let [ipv4_too, ipv6] = dns_redirect_rules(Redirect { ipv6: true, ..v4 });
        assert_eq!(all(&ipv4_too), all(&ipv4));
        assert_eq!(
            all(&ipv6),
            [
                format!("-t nat -I OUTPUT -p udp --dport 53 {tail} DNAT --to-destination ::1"),
                format!("-t nat -I OUTPUT -p tcp --dport 53 {tail} DNAT --to-destination ::1"),
                dot[0].clone(),
                dot[1].clone(),
            ]
        );
        // removed with the others
        let listing = format!("-A OUTPUT -p udp --dport 53 ! -d ::1 {tail} REJECT\n");
        assert_eq!(tagged_rules("filter", &listing, None).len(), 1);
    }

    #[test]
    fn legacy_system_rules() {
        let mut cfg = SystemConfig::parse(SYSTEM_FW).unwrap();
        // the default rule is disabled
        assert_eq!(system_rules(&cfg), (vec![], vec![]));

        let rule = cfg.system_rules[0].rule.as_mut().unwrap();
        rule.enabled = true;
        let (rules, errors) = system_rules(&cfg);
        assert!(errors.is_empty());
        assert_eq!(
            join(&rules[0].args("-I")),
            "-t mangle -I OUTPUT -p icmp -m comment --comment sentry-key-system -j ACCEPT"
        );

        cfg.enabled = false;
        assert!(system_rules(&cfg).0.is_empty());
        // version 0 has neither Enabled fields
        cfg.version = 0;
        cfg.system_rules[0].rule.as_mut().unwrap().enabled = false;
        assert_eq!(system_rules(&cfg).0.len(), 1);

        let r = FwRule {
            chain: "INPUT".to_string(),
            parameters: " -p tcp  --dport 22 ".to_string(),
            target: "REJECT".to_string(),
            target_parameters: "--reject-with tcp-reset".to_string(),
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            join(&system_rule(&r).unwrap().args("-D")),
            "-t filter -D INPUT -p tcp --dport 22 -m comment --comment sentry-key-system \
             -j REJECT --reject-with tcp-reset"
        );
        assert!(system_rule(&FwRule {
            chain: String::new(),
            ..r.clone()
        })
        .is_err());
        assert!(system_rule(&FwRule {
            target: String::new(),
            ..r.clone()
        })
        .is_err());

        let cfg = SystemConfig {
            enabled: true,
            version: 1,
            system_rules: vec![FwChains {
                rule: Some(FwRule {
                    target: String::new(),
                    ..r
                }),
                chains: vec![],
            }],
        };
        assert_eq!(system_rules(&cfg).1.len(), 1);
    }

    #[test]
    fn listing_sweep() {
        let listing = "-P PREROUTING ACCEPT
-P OUTPUT ACCEPT
-A OUTPUT -p icmp -m comment --comment sentry-key-system -j ACCEPT
-A OUTPUT -p tcp -m comment --comment \"my rule\" -j ACCEPT
-A OUTPUT -m conntrack --ctstate NEW,RELATED -m comment --comment \"sentry-key-interception\" -j NFQUEUE --queue-num 0
";
        let all = tagged_rules("mangle", listing, None);
        assert_eq!(all.len(), 2);
        assert_eq!(
            join(&all[0]),
            "-t mangle -D OUTPUT -p icmp -m comment --comment sentry-key-system -j ACCEPT"
        );
        assert_eq!(
            join(&all[1]),
            "-t mangle -D OUTPUT -m conntrack --ctstate NEW,RELATED -m comment --comment sentry-key-interception \
             -j NFQUEUE --queue-num 0"
        );
        assert_eq!(tagged_rules("mangle", listing, Some(SYSTEM_KEY)).len(), 1);
        assert_eq!(tagged_rules("mangle", listing, Some(INTERCEPTION_KEY)), all[1..]);
        assert_eq!(
            split_args(r#"-A X --comment "a \"b\" c" -j "" ACCEPT"#),
            ["-A", "X", "--comment", "a \"b\" c", "-j", "", "ACCEPT"]
        );
    }
}
