//! Envoy external-processing sidecar for the friendorfoe detection library.
//!
//! Envoy's `ext_proc` HTTP filter streams each request and response to this
//! service over gRPC. The service runs them through a
//! [`friendorfoe_facade::Detector`] and tells Envoy to continue, to answer
//! with a refusal, or to send a response body with a decoy added.
//!
//! - [`processor`] is the protocol: one HTTP exchange as a state machine.
//! - [`service`] is the gRPC server around it.
//! - [`config`] reads the settings; [`report`] writes the findings.
//!
//! The sidecar detects and refuses. It does not route a diverted caller to a
//! decoy backend: a `divert` finding is answered like a `deny`.

pub mod config;
pub mod processor;
pub mod report;
pub mod service;
