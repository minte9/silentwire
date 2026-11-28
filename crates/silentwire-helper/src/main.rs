//! `silentwire-helper`: the privileged helper of SilentWire (FR-004, ADR-0007).
//!
//! Started by the window through `pkexec` and the wrapper
//! `/usr/lib/silentwire/silentwire-helper-start`, which runs it as user `nobody` with
//! only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. It reads `/proc` and nothing else:
//! no network, no files written, no external commands, no arguments, no environment.
//! It answers each `S` request on standard input with one snapshot (see
//! `silentwire_core::helper_protocol`) and exits on end of input, on any other input,
//! or when its output is closed.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use silentwire_core::helper_protocol::ready_from_status;
use silentwire_helper::serve::{End, serve};

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!("silentwire-helper takes no arguments");
        return ExitCode::from(2);
    }
    let identity = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| ready_from_status(&status));
    let end = serve(
        &mut std::io::stdin().lock(),
        &mut std::io::BufWriter::new(std::io::stdout().lock()),
        identity,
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
