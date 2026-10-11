//! `SentryListModel`: a list model over a core query. Each row is exposed
//! as a JS object through the `row` role. The model refreshes itself when
//! the core publishes changes relevant to its source.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++Qt" {
        include!(<QtCore/QAbstractListModel>);
        #[qobject]
        type QAbstractListModel;
    }

    unsafe extern "C++" {
        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[base = QAbstractListModel]
        #[qml_element]
        /// Query source: events, alerts, nodes, rules, firewall, hosts, apps,
        /// addresses, ports, users, protocols, rules-hits.
        #[qproperty(QString, source)]
        /// Query parameters as JSON (node, action, text, column, value, limit).
        #[qproperty(QString, params)]
        /// Refresh automatically on core events (default true).
        #[qproperty(bool, live, cxx_name = "live")]
        #[qproperty(i32, count)]
        #[qproperty(QString, error)]
        type SentryListModel = super::ListModelRust;

        #[qinvokable]
        fn refresh(self: Pin<&mut SentryListModel>);

        /// The row at `index` as a JS object (undefined if out of range).
        #[qinvokable]
        fn get(self: &SentryListModel, index: i32) -> QVariant;

        #[inherit]
        #[cxx_name = "beginResetModel"]
        unsafe fn begin_reset_model(self: Pin<&mut SentryListModel>);
        #[inherit]
        #[cxx_name = "endResetModel"]
        unsafe fn end_reset_model(self: Pin<&mut SentryListModel>);

        #[qinvokable]
        #[cxx_override]
        fn data(self: &SentryListModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &SentryListModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &SentryListModel, parent: &QModelIndex) -> i32;
    }

    impl cxx_qt::Threading for SentryListModel {}
    impl cxx_qt::Initialize for SentryListModel {}
}

use core::pin::Pin;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

const ROLE_ROW: i32 = 0x0101;
/// Coalesce bursts of events into one refresh.
const REFRESH_DELAY: Duration = Duration::from_millis(300);

pub struct ListModelRust {
    source: QString,
    params: QString,
    live: bool,
    count: i32,
    error: QString,
    rows: Vec<QVariant>,
    scheduled: Arc<AtomicBool>,
}

impl Default for ListModelRust {
    fn default() -> Self {
        ListModelRust {
            source: QString::default(),
            params: QString::from("{}"),
            live: true,
            count: 0,
            error: QString::default(),
            rows: Vec::new(),
            scheduled: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Core topics that invalidate each source.
fn topics_for(source: &str) -> &'static [&'static str] {
    match source {
        "nodes" => &["nodes", "stats", "rules"],
        "rules" => &["rules", "nodes"],
        "alerts" => &["alerts"],
        "firewall" => &["firewall", "nodes"],
        _ => &["events"],
    }
}

impl qobject::SentryListModel {
    pub fn refresh(mut self: Pin<&mut Self>) {
        let source = self.source.to_string();
        if source.is_empty() {
            return;
        }
        let params: Value = serde_json::from_str(&self.params.to_string()).unwrap_or(Value::Null);
        let (rows, error) = match super::core().query(&source, &params) {
            Ok(rows) => (rows.iter().map(super::to_qvariant).collect(), String::new()),
            Err(e) => (Vec::new(), e),
        };
        unsafe {
            self.as_mut().begin_reset_model();
            self.as_mut().rust_mut().rows = rows;
            self.as_mut().end_reset_model();
        }
        let n = self.rows.len() as i32;
        if n != self.count {
            self.as_mut().set_count(n);
        }
        let error = QString::from(error.as_str());
        if error != self.error {
            self.as_mut().set_error(error);
        }
    }

    pub fn get(&self, index: i32) -> QVariant {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.rows.get(i))
            .cloned()
            .unwrap_or_default()
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        if role != ROLE_ROW {
            return QVariant::default();
        }
        self.get(index.row())
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut roles = QHash::<QHashPair_i32_QByteArray>::default();
        roles.insert(ROLE_ROW, QByteArray::from("row"));
        roles
    }

    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        self.rows.len() as i32
    }

    fn schedule_refresh(self: Pin<&mut Self>) {
        if self.scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let qt = self.qt_thread();
        let flag = self.scheduled.clone();
        super::core().runtime().spawn(async move {
            tokio::time::sleep(REFRESH_DELAY).await;
            flag.store(false, Ordering::Release);
            let _ = qt.queue(|this| this.refresh());
        });
    }
}

impl cxx_qt::Initialize for qobject::SentryListModel {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().on_source_changed(|m| m.refresh()).release();
        self.as_mut().on_params_changed(|m| m.refresh()).release();
        let qt = self.qt_thread();
        let mut rx = super::core().bus.subscribe();
        super::core().runtime().spawn(async move {
            loop {
                let ev = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                let queued = qt.queue(move |this| {
                    if this.live && topics_for(&this.source.to_string()).contains(&ev.topic.as_str()) {
                        this.schedule_refresh();
                    }
                });
                if queued.is_err() {
                    break;
                }
            }
        });
    }
}
