// TEMPORARY STUB
use sentry_proto::protocol as pb;
pub const DEFAULT_CONFIG_FILE: &str = "/etc/opensnitchd/system-fw.json";
pub fn init(_: &str, _: &str, _: &str, _: bool, _: u16) -> anyhow::Result<()> { Ok(()) }
pub fn reload(_: &str, _: &str, _: &str, _: bool, _: u16) -> anyhow::Result<()> { Ok(()) }
pub fn stop() {}
pub fn is_running() -> bool { false }
pub fn name() -> Option<String> { None }
pub fn enable_interception() -> anyhow::Result<()> { Ok(()) }
pub fn disable_interception() -> anyhow::Result<()> { Ok(()) }
pub fn serialize() -> anyhow::Result<pb::SysFirewall> { Ok(Default::default()) }
pub fn save_configuration(_: &pb::SysFirewall) -> anyhow::Result<()> { Ok(()) }
