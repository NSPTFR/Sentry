//! `SentryListModel`: a list model over a core query. Each row is exposed
//! as a JS object through the `row` role. The model refreshes itself when
//! the core publishes changes relevant to its source.
//!
//! Database sources (events, alerts, statistics) are queried on a blocking
//! thread, never on the GUI thread: their rows arrive later (`modelReset`),
//! and `loading` is true until the first ones of the current source are in
//! (the rows of other params stay until then). Memory sources (nodes,
//! rules, firewall) are read at once, except rules sorted by last match,
//! whose hits come from the database.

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
        /// No rows of the current source yet (database sources, until
        /// their first result): e.g. no "empty" placeholder meanwhile.
        #[qproperty(bool, loading)]
        type SentryListModel = super::ListModelRust;

        /// Reloads the rows (database sources: in the background).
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
use parking_lot::Mutex;
use sentry_ui_core::api::is_memory_source;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast::error::RecvError;

const ROLE_ROW: i32 = 0x0101;
/// Coalesce bursts of events into one refresh.
const REFRESH_DELAY: Duration = Duration::from_millis(300);
/// Statistics (a GROUP BY over every stored event) refresh live at most
/// this often: hit counts don't need each daemon ping.
const AGGREGATE_INTERVAL: Duration = Duration::from_secs(3);

/// A query: its source and params (JSON text).
type Key = (String, String);
type QueryResult = Result<Vec<Value>, String>;

/// What the model shows: compared with new results (off the GUI thread for
/// database sources) so that an unchanged result doesn't reset the views.
#[derive(Default)]
struct Shown {
    key: Key,
    result: Option<QueryResult>,
}

pub struct ListModelRust {
    source: QString,
    params: QString,
    live: bool,
    count: i32,
    error: QString,
    loading: bool,
    rows: Vec<QVariant>,
    shown: Arc<Mutex<Shown>>,
    /// A debounced live refresh is pending.
    scheduled: Arc<AtomicBool>,
    /// A refresh for a source or params change is queued (one for both
    /// when QML sets them at creation).
    change_queued: bool,
    /// A database query is running; `again`: refresh once more after it.
    running: bool,
    again: bool,
    /// When the last database query started, and how long it took.
    last_start: Option<Instant>,
    last_took: Duration,
}

impl Default for ListModelRust {
    fn default() -> Self {
        ListModelRust {
            source: QString::default(),
            params: QString::from("{}"),
            live: true,
            count: 0,
            error: QString::default(),
            loading: false,
            rows: Vec::new(),
            shown: Arc::default(),
            scheduled: Arc::new(AtomicBool::new(false)),
            change_queued: false,
            running: false,
            again: false,
            last_start: None,
            last_took: Duration::ZERO,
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

/// The shortest time between two live refreshes of a database source:
/// statistics are throttled, and a slow query (a big database) waits at
/// least twice its duration, so that SQLite stays mostly free for the
/// daemons' events. (Rules sorted by last match refresh live on rule
/// changes; their page throttles the refreshes for new hits.)
fn live_interval(source: &str, last_took: Duration) -> Duration {
    let base = match source {
        "events" | "alerts" | "rules" => Duration::ZERO,
        _ => AGGREGATE_INTERVAL,
    };
    base.max(last_took * 2)
}

impl qobject::SentryListModel {
    fn key(&self) -> Key {
        (self.source.to_string(), self.params.to_string())
    }

    /// The current query reads only memory (at once, on this thread).
    fn reads_memory(&self) -> bool {
        let params: Value = serde_json::from_str(&self.params.to_string()).unwrap_or(Value::Null);
        is_memory_source(&self.source.to_string(), &params)
    }

    pub fn refresh(mut self: Pin<&mut Self>) {
        let key = self.key();
        if key.0.is_empty() {
            // Nothing to show (a running query's result is dropped).
            self.apply(key, Ok(Vec::new()), false);
            return;
        }
        let params: Value = serde_json::from_str(&key.1).unwrap_or(Value::Null);
        if is_memory_source(&key.0, &params) {
            let res = super::core().query(&key.0, &params);
            self.apply(key, res, false);
            return;
        }
        if self.running {
            self.as_mut().rust_mut().again = true;
            return;
        }
        {
            let mut r = self.as_mut().rust_mut();
            r.running = true;
            r.last_start = Some(Instant::now());
        }
        let qt = self.qt_thread();
        let shown = self.shown.clone();
        super::core().runtime().spawn_blocking(move || {
            let start = Instant::now();
            let res = super::core().query(&key.0, &params);
            let took = start.elapsed();
            let unchanged = {
                let s = shown.lock();
                s.key == key && s.result.as_ref() == Some(&res)
            };
            let _ = qt.queue(move |this| this.finish(key, res, unchanged, took));
        });
    }

    /// A database query ended: shows its rows if they are still wanted.
    fn finish(mut self: Pin<&mut Self>, key: Key, res: QueryResult, unchanged: bool, took: Duration) {
        {
            let mut r = self.as_mut().rust_mut();
            r.running = false;
            r.last_took = took;
        }
        if key == self.key() {
            if unchanged {
                if self.loading {
                    self.as_mut().set_loading(false);
                }
            } else {
                self.as_mut().apply(key, res, true);
            }
        }
        if self.again {
            self.as_mut().rust_mut().again = false;
            self.refresh();
        }
    }

    /// Shows `res`, the result of query `key`. Unless `changed` (already
    /// compared), an identical result keeps the rows (no model reset).
    fn apply(mut self: Pin<&mut Self>, key: Key, res: QueryResult, changed: bool) {
        let same = !changed && {
            let s = self.shown.lock();
            s.key == key && s.result.as_ref() == Some(&res)
        };
        if !same {
            let (rows, error) = match &res {
                Ok(rows) => (rows.iter().map(super::to_qvariant).collect(), String::new()),
                Err(e) => (Vec::new(), e.clone()),
            };
            unsafe {
                self.as_mut().begin_reset_model();
                self.as_mut().rust_mut().rows = rows;
                self.as_mut().end_reset_model();
            }
            *self.shown.lock() = Shown { key, result: Some(res) };
            let n = self.rows.len() as i32;
            if n != self.count {
                self.as_mut().set_count(n);
            }
            let error = QString::from(error.as_str());
            if error != self.error {
                self.as_mut().set_error(error);
            }
        }
        if self.loading {
            self.as_mut().set_loading(false);
        }
    }

    /// The source (`new_source`) or the params changed.
    fn changed(mut self: Pin<&mut Self>, new_source: bool) {
        if self.source.is_empty() || self.reads_memory() {
            self.refresh();
            return;
        }
        if new_source && !self.loading {
            self.as_mut().set_loading(true);
        }
        if self.change_queued {
            return;
        }
        self.as_mut().rust_mut().change_queued = true;
        let _ = self.qt_thread().queue(|mut this| {
            this.as_mut().rust_mut().change_queued = false;
            this.refresh();
        });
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
        let mut delay = REFRESH_DELAY;
        if let (false, Some(start)) = (self.reads_memory(), self.last_start) {
            let interval = live_interval(&self.source.to_string(), self.last_took);
            delay = delay.max(interval.saturating_sub(start.elapsed()));
        }
        let qt = self.qt_thread();
        let flag = self.scheduled.clone();
        super::core().runtime().spawn(async move {
            tokio::time::sleep(delay).await;
            flag.store(false, Ordering::Release);
            // frozen meanwhile (paused, scrolled away): no refresh
            let _ = qt.queue(|this| {
                if this.live {
                    this.refresh();
                }
            });
        });
    }
}

impl cxx_qt::Initialize for qobject::SentryListModel {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().on_source_changed(|m| m.changed(true)).release();
        self.as_mut().on_params_changed(|m| m.changed(false)).release();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_refresh_live_less_often() {
        let ms = Duration::from_millis;
        assert_eq!(live_interval("events", ms(20)), ms(40));
        assert_eq!(live_interval("alerts", Duration::ZERO), Duration::ZERO);
        assert_eq!(live_interval("rules", ms(10)), ms(20));
        assert_eq!(live_interval("hosts", ms(40)), AGGREGATE_INTERVAL);
        assert_eq!(live_interval("apps", ms(2000)), ms(4000));
    }
}
