//! Core of the Sentry GUI, independent of Qt.
//!
//! The GUI is the gRPC *server* of `proto/ui.proto`: daemons (Sentry or
//! OpenSnitch) connect to it, ping it with statistics, ask what to do with
//! unknown connections and receive notifications (rule/config/firewall
//! changes, tasks). This crate implements that server, keeps the state of
//! every node, stores events in SQLite and exposes everything to the UI
//! through [`Core::call`] (JSON commands), [`Core::query`] (rows for list
//! views) and an event [`bus`].

pub mod api;
pub mod asn;
pub mod bus;
pub mod db;
pub mod desktop;
pub mod firewall;
mod inflate_limit;
pub mod nodes;
pub mod prompt;
pub mod rulebuilder;
pub mod server;
pub mod settings;
pub mod uistate;
pub mod users;

pub use api::Core;
pub use bus::{Bus, UiEvent};
pub use settings::Settings;
