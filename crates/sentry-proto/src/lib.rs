//! Generated gRPC bindings for `proto/ui.proto`, the protocol spoken between
//! the daemon and the GUI. The wire format is identical to OpenSnitch's, so
//! the upstream Python UI can drive this daemon unchanged.

#![allow(clippy::all)]

pub mod protocol {
    tonic::include_proto!("protocol");
}

pub use protocol::*;
