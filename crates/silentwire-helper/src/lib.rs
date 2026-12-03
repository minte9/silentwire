//! The SilentWire helper (FR-004, ADR-0007): the privilege drop ([`privileges`]) and the
//! request loop ([`serve`]) run by the `silentwire-helper` program, and the window's
//! client for it ([`client`]).
//!
//! The protocol itself is in `silentwire_core::helper_protocol`.

#![forbid(unsafe_code)]

pub mod client;
pub mod privileges;
pub mod serve;
