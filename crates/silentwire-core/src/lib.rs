//! SilentWire core library: socket collection and analysis without GUI dependencies.
//!
//! The entry point is [`Collector`], which reads the kernel socket tables in
//! `/proc/net`, resolves socket owners from `/etc/passwd`, attributes sockets to the
//! observable processes in `/proc/<pid>/fd`, and returns a [`Snapshot`].
//!
//! ```no_run
//! let mut collector = silentwire_core::Collector::new();
//! let snapshot = collector.snapshot();
//! for socket in &snapshot.sockets {
//!     println!("{} {} {}", socket.protocol.name(), socket.local, socket.state.label());
//! }
//! ```
//!
//! The library runs unprivileged (ADR-0001), executes no external commands and opens
//! no network sockets (NFR-006). [`system_processes`] and [`helper_protocol`] are used
//! by the separate privileged helper (FR-004, ADR-0007).

#![forbid(unsafe_code)]

pub mod baseline;
mod collect;
pub mod detect;
pub mod filter;
pub mod helper_protocol;
pub mod known;
mod model;
mod owner;
mod process;
mod procnet;
#[cfg(test)]
mod testutil;
pub mod text;

pub use collect::{Collector, system_processes};
pub use model::{
    Executable, FileId, Finding, IpFamily, Owner, Process, ProcessScan, Processes, Protocol, Rule,
    Severity, Snapshot, Socket, SourceFile, SourceOutcome, SourceStatus, State, StdStreams,
    SystemProcesses,
};
