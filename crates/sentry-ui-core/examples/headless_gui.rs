//! The GUI core without Qt, answering every question automatically. Used by
//! scripts/e2e-gui.sh to test a real daemon against the GUI protocol.
//!
//!   cargo run -p sentry-ui-core --example headless_gui -- unix:///tmp/sentry-ui.sock DENY_PORT
//!
//! Connections to DENY_PORT are denied "always" (from this executable and
//! port); everything else is allowed once. Prints one line per answer.

use sentry_ui_core::{Core, Settings};
use serde_json::{json, Value};
use std::time::Duration;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let address = args.next().unwrap_or_else(|| "unix:///tmp/sentry-ui.sock".into());
    let deny_port: u64 = args.next().and_then(|p| p.parse().ok()).unwrap_or(9998);
    let dir = std::env::temp_dir().join(format!("sentry-headless-gui-{}", std::process::id()));
    let mut settings = Settings::default();
    settings.server.address = address;
    settings.prompt.timeout_secs = 0;
    let core = Core::new(settings, dir.join("settings.json"), tokio::runtime::Handle::current())?;
    core.start();
    let mut rx = core.bus.subscribe();
    loop {
        let ev = rx.recv().await?;
        match ev.topic.as_str() {
            "prompt" => {
                let Ok(p) = core.call("prompt.current", Value::Null) else {
                    continue;
                };
                if p.is_null() {
                    continue;
                }
                let c = &p["connection"];
                let deny = c["dstPort"].as_u64() == Some(deny_port);
                let answer = json!({
                    "id": p["id"],
                    "action": if deny { "deny" } else { "allow" },
                    "duration": if deny { "always" } else { "once" },
                    "target": "process_path",
                    "checkDstPort": deny,
                });
                match core.call("prompt.answer", answer) {
                    Ok(rule) => println!(
                        "ANSWER {} {} {}:{}",
                        rule["name"].as_str().unwrap_or(""),
                        rule["action"].as_str().unwrap_or(""),
                        c["dstIp"].as_str().unwrap_or(""),
                        c["dstPort"]
                    ),
                    Err(e) => println!("ANSWER-ERROR {e}"),
                }
            }
            "status" if ev.payload["event"] == "connected" => println!("NODE {}", ev.payload["node"]),
            "events" => {
                let rows = core.query("events", &json!({"limit": 1})).unwrap_or_default();
                if let Some(r) = rows.first() {
                    println!(
                        "EVENT {} {} {}:{}",
                        r["action"].as_str().unwrap_or(""),
                        r["process"].as_str().unwrap_or(""),
                        r["dst_ip"].as_str().unwrap_or(""),
                        r["dst_port"]
                    );
                }
            }
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
