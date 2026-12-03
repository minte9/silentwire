//! `silentwire-helper`: the privileged helper of SilentWire (FR-004, ADR-0007).
//!
//! Started by the window through `pkexec` and the wrapper
//! `/usr/lib/silentwire/silentwire-helper-start`, so it begins as root. Before
//! anything else it drops to user `nobody` with only `CAP_DAC_READ_SEARCH` and
//! `CAP_SYS_PTRACE` and verifies the result (D95); started as a normal user
//! (development, tests) it skips that and runs with that user's rights. It reads
//! `/proc` and nothing else: no network, no files written, no external commands, no
//! arguments, no environment. It answers each `S` request on standard input with one
//! snapshot (see `silentwire_core::helper_protocol`) and exits on end of input, on
//! any other input, or when its output is closed.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use silentwire_core::helper_protocol::{
    EXIT_DROP_FAILED, EXIT_SELF_CHECK_FAILED, Ready, check_helper_status, ready_from_status,
};
use silentwire_helper::privileges::drop_privileges;
use silentwire_helper::serve::{End, serve};

fn own_status() -> Option<String> {
    std::fs::read_to_string("/proc/self/status").ok()
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn main() -> ExitCode {
    let Some(identity) = own_status().and_then(|status| ready_from_status(&status)) else {
        eprintln!("silentwire-helper: cannot read /proc/self/status");
        return ExitCode::from(4);
    };
    let identity: Ready = if identity.uid == 0 {
        // Started as root by pkexec: drop first, before reading any input.
        if let Err(err) = drop_privileges() {
            eprintln!("silentwire-helper: {err}");
            return exit(EXIT_DROP_FAILED);
        }
        let status = own_status().unwrap_or_default();
        if let Err(problem) = check_helper_status(&status) {
            eprintln!("silentwire-helper: self-check after the privilege drop failed: {problem}");
            return exit(EXIT_SELF_CHECK_FAILED);
        }
        match ready_from_status(&status) {
            Some(identity) => identity,
            None => {
                eprintln!("silentwire-helper: cannot read /proc/self/status");
                return ExitCode::from(4);
            }
        }
    } else {
        identity
    };
    if std::env::args_os().len() > 1 {
        eprintln!("silentwire-helper takes no arguments");
        return ExitCode::from(2);
    }
    let end = serve(
        &mut std::io::stdin().lock(),
        &mut std::io::BufWriter::new(std::io::stdout().lock()),
        Some(identity),
        || silentwire_core::system_processes(Path::new("/proc")),
    );
    match end {
        End::InputClosed => ExitCode::SUCCESS,
        End::OutputClosed => ExitCode::SUCCESS,
        End::UnexpectedInput => {
            eprintln!("silentwire-helper: unexpected input, exiting");
            ExitCode::from(2)
        }
        End::RunningAsRoot => {
            eprintln!("silentwire-helper: refusing to run with user ID 0");
            ExitCode::from(3)
        }
        End::IdentityUnknown => {
            eprintln!("silentwire-helper: cannot read /proc/self/status");
            ExitCode::from(4)
        }
    }
}
