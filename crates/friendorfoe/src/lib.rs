//! Judge callers by what they do, whether human or agent.
//!
//! `friendorfoe` is an I/O-free detection library. Hand it a request, and
//! later the response, and it returns findings: what it saw, which layer saw
//! it, and whether it recommends denying or diverting the caller. It never
//! opens a socket, reads the environment or touches the filesystem; what a
//! finding means on the wire is the host's decision.
//!
//! Start with [`engine::Engine`].

pub mod action;
pub mod adaptive;
pub mod baseline;
pub mod breadcrumb;
pub mod calibration;
pub mod campaign;
pub mod catalog;
pub mod clock;
pub mod consumption;
mod coordination;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod exchange;
pub mod grpc_ws;
pub mod horizon;
pub mod invariants;
pub mod json;
pub mod jwt;
pub mod policy;
mod reservation;
pub mod session_change;
pub mod sha256;
pub mod shared;
pub mod shunt;
pub mod task;

#[cfg(any(test, feature = "test-util"))]
pub mod testing;

#[cfg(test)]
mod patient_attacker_tests;
