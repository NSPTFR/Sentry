//! `Backend`: the QML singleton giving access to the core. Commands take
//! and return JSON strings; core events are re-emitted as `busEvent`.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QString, status)]
        type Backend = super::BackendRust;

        /// Runs a core command; returns `{"ok": true, "result": ...}` or
        /// `{"ok": false, "error": "..."}`. Commands talking to daemons
        /// return `{"pending": token}` and complete with a "result" event.
        #[qinvokable]
        fn call(self: Pin<&mut Backend>, method: &QString, args: &QString) -> QString;

        #[qsignal]
        #[cxx_name = "busEvent"]
        fn bus_event(self: Pin<&mut Backend>, topic: QString, payload: QString);
    }

    impl cxx_qt::Threading for Backend {}
    impl cxx_qt::Initialize for Backend {}
}

use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;

#[derive(Default)]
pub struct BackendRust {
    status: QString,
}

const STATUS_TOPICS: &[&str] = &["status", "nodes", "stats", "prompt", "rules", "events"];

impl qobject::Backend {
    pub fn call(self: Pin<&mut Self>, method: &QString, args: &QString) -> QString {
        let method = method.to_string();
        let args: Value = serde_json::from_str(&args.to_string()).unwrap_or(Value::Null);
        let res = match method.as_str() {
            "app.info" => Ok(json!({
                "version": env!("CARGO_PKG_VERSION"),
                "args": crate::ARGS.get(),
                "warnings": crate::STARTUP_WARNINGS.get().cloned().unwrap_or_default(),
                "trayAvailable": crate::integration::tray_available(),
            })),
            "app.activationToken" => match args.get("token").and_then(Value::as_str) {
                // Qt's Wayland integration uses (and clears) it at the next
                // window activation.
                Some(t) if !t.is_empty() && !t.contains('\0') => {
                    std::env::set_var("XDG_ACTIVATION_TOKEN", t);
                    Ok(Value::Null)
                }
                _ => Err("missing argument \"token\"".into()),
            },
            "app.attentionSeen" => {
                crate::integration::ATTENTION.store(false, std::sync::atomic::Ordering::Relaxed);
                super::core().bus.publish("ui", json!({"action": "seen"}));
                Ok(Value::Null)
            }
            "app.autostart" => match args.get("enable").and_then(Value::as_bool) {
                Some(enable) => crate::integration::set_autostart(enable)
                    .map(|_| json!(enable))
                    .map_err(|e| e.to_string()),
                None => Ok(json!(crate::integration::autostart_enabled())),
            },
            "query" => {
                let source = args
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let params = args.get("params").cloned().unwrap_or(Value::Null);
                super::core().query(&source, &params).map(Value::Array)
            }
            _ => super::core().call(&method, args),
        };
        let out = match res {
            Ok(Value::Object(o)) if o.contains_key("pending") => Value::Object(o),
            Ok(v) => json!({"ok": true, "result": v}),
            Err(e) => json!({"ok": false, "error": e}),
        };
        QString::from(out.to_string().as_str())
    }

    fn refresh_status(self: Pin<&mut Self>) {
        let s = super::core().call("status", Value::Null).unwrap_or(Value::Null);
        let s = QString::from(s.to_string().as_str());
        if s != self.status {
            self.set_status(s);
        }
    }
}

impl cxx_qt::Initialize for qobject::Backend {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().refresh_status();
        let qt = self.qt_thread();
        let core = super::core().clone();
        let mut rx = core.bus.subscribe();
        // A signal asked to quit before we listened.
        if crate::integration::QUIT_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = qt.queue(|mut this| {
                this.as_mut()
                    .bus_event(QString::from("ui"), QString::from(r#"{"action":"quit"}"#));
            });
        }
        core.runtime().spawn(async move {
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                let refresh = STATUS_TOPICS.contains(&ev.topic.as_str());
                let queued = qt.queue(move |mut this| {
                    if refresh {
                        this.as_mut().refresh_status();
                    }
                    this.as_mut().bus_event(
                        QString::from(ev.topic.as_str()),
                        QString::from(ev.payload.to_string().as_str()),
                    );
                });
                if queued.is_err() {
                    break;
                }
            }
        });
        let _ = self.rust();
    }
}
