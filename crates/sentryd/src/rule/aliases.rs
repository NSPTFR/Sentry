//! Named groups of networks usable as `dest.network` data, e.g. "LAN".

use ipnet::IpNet;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::LazyLock;

static ALIASES: LazyLock<RwLock<HashMap<String, Vec<IpNet>>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

/// Parses an address or CIDR ("10.0.0.0/8", "::1").
pub fn parse_net(s: &str) -> Option<IpNet> {
    let s = s.trim();
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

pub fn load(path: &str) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(path)?;
    let parsed: HashMap<String, Vec<String>> = serde_json::from_str(&raw)?;
    let mut map = ALIASES.write();
    for (alias, nets) in parsed {
        map.insert(alias, nets.iter().filter_map(|n| parse_net(n)).collect());
    }
    Ok(())
}

pub fn get(alias: &str) -> Option<Vec<IpNet>> {
    ALIASES.read().get(alias).cloned()
}

pub fn alias_for_ip(ip: &str) -> Option<String> {
    let ip: IpAddr = ip.parse().ok()?;
    ALIASES
        .read()
        .iter()
        .find(|(_, nets)| nets.iter().any(|n| n.contains(&ip)))
        .map(|(k, _)| k.clone())
}

#[cfg(test)]
pub fn insert(alias: &str, nets: &[&str]) {
    ALIASES
        .write()
        .insert(alias.into(), nets.iter().filter_map(|n| parse_net(n)).collect());
}
