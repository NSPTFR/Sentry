//! Daemon configuration (`default-config.json`), same schema as upstream.

use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_FILE: &str = "/etc/sentryd/default-config.json";
pub const DEFAULT_ALIASES_FILE: &str = "/etc/sentryd/network_aliases.json";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct TlsOptions {
    #[serde(rename = "CACert")]
    pub ca_cert: String,
    pub server_cert: String,
    pub server_key: String,
    pub client_cert: String,
    pub client_key: String,
    pub client_auth_type: String,
    pub skip_verify: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ServerAuth {
    #[serde(rename = "Type")]
    pub auth_type: String,
    #[serde(rename = "TLSOptions")]
    pub tls_options: TlsOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct LoggerConfig {
    pub name: String,
    pub format: String,
    pub protocol: String,
    pub server: String,
    pub write_timeout: String,
    pub connect_timeout: String,
    pub tag: String,
    pub workers: usize,
    pub max_connect_attempts: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ServerConfig {
    pub address: String,
    pub authentication: ServerAuth,
    pub log_file: String,
    #[serde(deserialize_with = "null_default")]
    pub loggers: Vec<LoggerConfig>,
    /// Who may be the GUI on a local socket, besides root and the daemon's
    /// own user; when empty, the user accounts (see `ui::trust`).
    #[serde(
        rename = "AllowedUIDs",
        deserialize_with = "null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allowed_uids: Vec<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RulesOptions {
    pub path: String,
    pub enable_checksums: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct FwOptions {
    pub firewall: String,
    pub config_path: String,
    pub monitor_interval: String,
    pub queue_num: u16,
    pub queue_bypass: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct TasksOptions {
    pub config_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct InternalOptions {
    #[serde(rename = "GCPercent")]
    pub gc_percent: i64,
    pub flush_conns_on_start: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct StatsConfig {
    pub max_events: usize,
    pub max_stats: usize,
    pub workers: usize,
}

/// eBPF options are accepted for compatibility but unused: the probes of
/// the `ebpf` process monitor are built in, there are no modules to load.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct EbpfConfig {
    pub modules_path: String,
    pub ring_buff_size: i64,
    pub events_workers: i64,
    pub queue_events_size: i64,
}

/// Audit options are accepted for compatibility but unused.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct AuditConfig {
    pub audisp_socket_path: String,
}

/// How the host resolves names (`DNS`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DnsOptions {
    /// Sends this host's DNS queries to systemd-resolved, and refuses those
    /// that cannot go there (`dns::redirect`).
    pub redirect: bool,
    pub resolved: ResolvedOptions,
}

/// systemd-resolved's settings, when the daemon manages it
/// (`dns::manage`): those of resolved.conf. An empty one (`""`, an empty
/// list) is not set, and keeps systemd-resolved's own.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ResolvedOptions {
    /// Runs systemd-resolved, as the system's resolver (its stub in
    /// /etc/resolv.conf), with these settings.
    pub manage: bool,
    /// The servers it asks (`DNS=` of resolved.conf): `address[:port][%interface][#name]`.
    /// None: those of the network.
    #[serde(deserialize_with = "null_default")]
    pub servers: Vec<String>,
    /// Only `servers` are asked, not the network's too (`Domains=~.`).
    /// True by default.
    pub servers_only: bool,
    /// The servers asked when no other is known (`FallbackDNS=`). Missing
    /// or null: systemd-resolved's built-in ones; empty: none.
    pub fallback_servers: Option<Vec<String>>,
    /// Search domains, and with `~`, domains whose queries go to `servers`
    /// first (`Domains=`).
    #[serde(deserialize_with = "null_default")]
    pub domains: Vec<String>,
    /// `no`, `opportunistic` or `yes` (`DNSOverTLS=`).
    #[serde(rename = "DNSOverTLS", deserialize_with = "null_default")]
    pub dns_over_tls: String,
    /// `no`, `allow-downgrade` or `yes` (`DNSSEC=`).
    #[serde(rename = "DNSSEC", deserialize_with = "null_default")]
    pub dnssec: String,
    /// `yes`, `resolve` or `no` (`LLMNR=`).
    #[serde(rename = "LLMNR", deserialize_with = "null_default")]
    pub llmnr: String,
    /// `yes`, `resolve` or `no` (`MulticastDNS=`).
    #[serde(rename = "MulticastDNS", deserialize_with = "null_default")]
    pub multicast_dns: String,
    /// `yes`, `no-negative` or `no` (`Cache=`).
    #[serde(deserialize_with = "null_default")]
    pub cache: String,
    /// `yes` or `no` (`CacheFromLocalhost=`).
    #[serde(deserialize_with = "null_default")]
    pub cache_from_localhost: String,
    /// `yes`, `udp`, `tcp` or `no` (`DNSStubListener=`). With `no`,
    /// /etc/resolv.conf lists the servers themselves.
    #[serde(rename = "DNSStubListener", deserialize_with = "null_default")]
    pub stub_listener: String,
    /// More addresses the stub listens on (`DNSStubListenerExtra=`):
    /// `[udp:|tcp:]address[:port]`, an IPv6 address with a port in
    /// brackets.
    #[serde(rename = "DNSStubListenerExtra", deserialize_with = "null_default")]
    pub stub_listener_extra: Vec<String>,
    /// `yes` or `no` (`ReadEtcHosts=`).
    #[serde(deserialize_with = "null_default")]
    pub read_etc_hosts: String,
    /// `yes` or `no` (`ResolveUnicastSingleLabel=`).
    #[serde(deserialize_with = "null_default")]
    pub resolve_unicast_single_label: String,
    /// How long answers are kept past their TTL, to answer when the
    /// servers don't (`StaleRetentionSec=`, systemd 254); 0: not set.
    #[serde(deserialize_with = "null_default")]
    pub stale_retention_sec: u64,
    /// Record types whose queries are refused (`RefuseRecordTypes=`,
    /// systemd 258): `AAAA`, `TXT`...
    #[serde(deserialize_with = "null_default")]
    pub refuse_record_types: Vec<String>,
}

impl Default for ResolvedOptions {
    fn default() -> Self {
        ResolvedOptions {
            manage: false,
            servers: Vec::new(),
            servers_only: true,
            fallback_servers: None,
            domains: Vec::new(),
            dns_over_tls: String::new(),
            dnssec: String::new(),
            llmnr: String::new(),
            multicast_dns: String::new(),
            cache: String::new(),
            cache_from_localhost: String::new(),
            stub_listener: String::new(),
            stub_listener_extra: Vec::new(),
            read_etc_hosts: String::new(),
            resolve_unicast_single_label: String::new(),
            stale_retention_sec: 0,
            refuse_record_types: Vec::new(),
        }
    }
}

impl ResolvedOptions {
    /// Whether the daemon turns systemd-resolved's stub off: nothing
    /// listens on 127.0.0.53.
    pub fn stub_off(&self) -> bool {
        self.manage && self.stub_listener == "no"
    }
}

impl DnsOptions {
    /// Whether the queries to IPv6 servers go to systemd-resolved too: the
    /// daemon runs it, and has it listen on [::1]:53 for them.
    pub fn redirect_ipv6(&self) -> bool {
        self.redirect && self.resolved.manage && !self.resolved.stub_off()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Config {
    pub log_level: Option<i32>,
    pub firewall: String,
    pub default_action: String,
    pub default_duration: String,
    pub proc_monitor_method: String,
    pub fw_options: FwOptions,
    pub audit: AuditConfig,
    pub ebpf: EbpfConfig,
    pub server: ServerConfig,
    pub rules: RulesOptions,
    pub internal: InternalOptions,
    pub stats: StatsConfig,
    #[serde(rename = "Tasks")]
    pub tasks: TasksOptions,
    pub intercept_unknown: bool,
    #[serde(rename = "LogUTC")]
    pub log_utc: bool,
    pub log_micro: bool,
    #[serde(rename = "DNS")]
    pub dns: DnsOptions,
}

fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

impl Config {
    pub fn parse(raw: &str) -> anyhow::Result<Config> {
        Ok(serde_json::from_str(raw)?)
    }

    pub fn load(path: &str) -> anyhow::Result<(Config, String)> {
        if path.is_empty() {
            anyhow::bail!("Configuration file cannot be empty");
        }
        let raw = std::fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            anyhow::bail!("Configuration file {} is empty", path);
        }
        Ok((Config::parse(&raw)?, raw))
    }
}

/// Validates and writes a raw configuration received from the GUI (mode
/// 0600, replaced in one step: an interrupted save keeps the previous one).
pub fn save(path: &str, raw: &str) -> anyhow::Result<()> {
    Config::parse(raw).map_err(|e| anyhow::anyhow!("Error parsing configuration {}: {}", raw, e))?;
    crate::core::write_atomic(path, raw.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_default_config() {
        let raw = include_str!("../../../data/default-config.json");
        let c = Config::parse(raw).unwrap();
        assert_eq!(c.server.address, "unix:///tmp/sentry-ui.sock");
        assert_eq!(c.server.authentication.auth_type, "simple");
        assert_eq!(c.server.authentication.tls_options.client_auth_type, "no-client-cert");
        assert_eq!(c.default_action, "allow");
        assert_eq!(c.log_level, Some(2));
        assert_eq!(c.firewall, "nftables");
        assert_eq!(c.fw_options.monitor_interval, "15s");
        assert!(c.fw_options.queue_bypass);
        assert_eq!(c.rules.path, "/etc/sentryd/rules/");
        assert_eq!(c.stats.max_events, 250);
        assert!(c.internal.flush_conns_on_start);
        assert!(c.log_utc);
    }

    #[test]
    fn tolerates_nulls_and_unknown_fields() {
        let c = Config::parse(r#"{"Server":{"Loggers":null,"AllowedUIDs":null},"Unknown":1,"LogLevel":null}"#).unwrap();
        assert!(c.server.loggers.is_empty());
        assert!(c.server.allowed_uids.is_empty());
        assert_eq!(c.log_level, None);
    }

    #[test]
    fn allowed_uids() {
        let c = Config::parse(r#"{"Server":{"AllowedUIDs":[1000,1001]}}"#).unwrap();
        assert_eq!(c.server.allowed_uids, [1000, 1001]);
        assert!(Config::parse(r#"{"Server":{"AllowedUIDs":[-1]}}"#).is_err());
        assert!(Config::parse(r#"{"Server":{"AllowedUIDs":"1000"}}"#).is_err());
    }

    #[test]
    fn dns_options() {
        let c = Config::parse(
            r#"{"DNS":{"Redirect":true,"Resolved":{"Manage":true,"Servers":["9.9.9.9#dns.quad9.net"],
                "DNSOverTLS":"yes","DNSSEC":"allow-downgrade"}}}"#,
        )
        .unwrap();
        assert!(c.dns.redirect && c.dns.resolved.manage);
        assert!(c.dns.redirect_ipv6(), "systemd-resolved run by the daemon");
        assert_eq!(c.dns.resolved.servers, ["9.9.9.9#dns.quad9.net"]);
        assert_eq!(
            (c.dns.resolved.dns_over_tls.as_str(), c.dns.resolved.dnssec.as_str()),
            ("yes", "allow-downgrade")
        );
        assert!(c.dns.resolved.servers_only && c.dns.resolved.fallback_servers.is_none());
        let c = Config::parse(r#"{"DNS":{"Resolved":{"Servers":null,"FallbackServers":null,"Cache":null}}}"#).unwrap();
        assert_eq!(c.dns, DnsOptions::default());

        let c = Config::parse(
            r#"{"DNS":{"Resolved":{"Manage":true,"ServersOnly":false,"FallbackServers":[],
                "Domains":["lan","~corp.example"],"LLMNR":"resolve","MulticastDNS":"no",
                "Cache":"no-negative","CacheFromLocalhost":"yes","DNSStubListener":"no",
                "DNSStubListenerExtra":["udp:192.168.1.2"],"ReadEtcHosts":"no",
                "ResolveUnicastSingleLabel":"yes","StaleRetentionSec":86400,
                "RefuseRecordTypes":["AAAA"]}}}"#,
        )
        .unwrap();
        let r = &c.dns.resolved;
        assert!(!r.servers_only && r.stub_off());
        // not without its stub, nor when the daemon does not run it
        let mut d = DnsOptions {
            redirect: true,
            ..c.dns.clone()
        };
        assert!(!d.redirect_ipv6());
        d.resolved.stub_listener = String::new();
        assert!(d.redirect_ipv6());
        d.resolved.manage = false;
        assert!(!d.redirect_ipv6());
        assert_eq!(r.fallback_servers.as_deref(), Some(&[][..]));
        assert_eq!(r.domains, ["lan", "~corp.example"]);
        assert_eq!(
            [&r.llmnr, &r.multicast_dns, &r.cache, &r.cache_from_localhost],
            ["resolve", "no", "no-negative", "yes"]
        );
        assert_eq!(r.stub_listener_extra, ["udp:192.168.1.2"]);
        assert_eq!([&r.read_etc_hosts, &r.resolve_unicast_single_label], ["no", "yes"]);
        assert_eq!(
            (r.stale_retention_sec, r.refuse_record_types.as_slice()),
            (86400, &["AAAA".to_string()][..])
        );
        // as it was written
        assert_eq!(Config::parse(&serde_json::to_string(&c).unwrap()).unwrap(), c);
    }

    #[test]
    fn save_validates() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        let p = p.to_str().unwrap();
        assert!(save(p, "{not json").is_err());
        save(p, r#"{"DefaultAction":"deny"}"#).unwrap();
        assert_eq!(Config::load(p).unwrap().0.default_action, "deny");
    }
}
