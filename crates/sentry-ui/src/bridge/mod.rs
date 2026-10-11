//! cxx-qt bridges exposed to QML (module `org.sentry.ui`).

pub mod backend;
pub mod listmodel;

use cxx_qt_lib::{QList, QMap, QMapPair_QString_QVariant, QString, QVariant};
use sentry_ui_core::Core;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

static CORE: OnceLock<Arc<Core>> = OnceLock::new();

pub fn set_core(core: Arc<Core>) {
    let _ = CORE.set(core);
}

pub fn core() -> &'static Arc<Core> {
    CORE.get().expect("core initialized before QML")
}

/// JSON -> QVariant (objects become QVariantMap, arrays QVariantList), so
/// QML gets native JS values.
pub fn to_qvariant(v: &Value) -> QVariant {
    match v {
        Value::Null => QVariant::default(),
        Value::Bool(b) => QVariant::from(b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                QVariant::from(&i)
            } else {
                QVariant::from(&n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => QVariant::from(&QString::from(s.as_str())),
        Value::Array(a) => {
            let mut l = QList::<QVariant>::default();
            for x in a {
                l.append(to_qvariant(x));
            }
            QVariant::from(&l)
        }
        Value::Object(o) => {
            let mut m = QMap::<QMapPair_QString_QVariant>::default();
            for (k, x) in o {
                m.insert(QString::from(k.as_str()), to_qvariant(x));
            }
            QVariant::from(&m)
        }
    }
}
