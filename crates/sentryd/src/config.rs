//! Daemon configuration (`default-config.json`), same schema as upstream.

use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_FILE: &str = "/etc/opensnitchd/default-config.json";
pub const DEFAULT_ALIASES_FILE: &str = "/etc/opensnitchd/network_aliases.json";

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
        assert_eq!(c.server.address, "unix:///tmp/osui.sock");
        assert_eq!(c.server.authentication.auth_type, "simple");
        assert_eq!(c.server.authentication.tls_options.client_auth_type, "no-client-cert");
        assert_eq!(c.default_action, "allow");
        assert_eq!(c.log_level, Some(2));
        assert_eq!(c.firewall, "nftables");
        assert_eq!(c.fw_options.monitor_interval, "15s");
        assert!(c.fw_options.queue_bypass);
        assert_eq!(c.rules.path, "/etc/opensnitchd/rules/");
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
    fn save_validates() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.json");
        let p = p.to_str().unwrap();
        assert!(save(p, "{not json").is_err());
        save(p, r#"{"DefaultAction":"deny"}"#).unwrap();
        assert_eq!(Config::load(p).unwrap().0.default_action, "deny");
    }
}
