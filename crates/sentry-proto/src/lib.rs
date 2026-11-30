//! Generated gRPC bindings for `proto/ui.proto`, the protocol spoken between
//! the daemon and the GUI.

#![allow(clippy::all)]

pub mod protocol {
    tonic::include_proto!("protocol");
}

pub use protocol::*;
