//! "Show all processes" (FR-004, ADR-0007): the helper session, owned by the
//! collector thread.
//!
//! The window starts exactly one external program, `/usr/bin/pkexec`, with one fixed
//! argument, the installed wrapper. pkexec shows the administrator password dialog;
//! the wrapper then runs the helper, which drops to `nobody` with two read
//! capabilities (D95). The window itself never gains privileges.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use silentwire_core::helper_protocol::{
    EXIT_DROP_FAILED, EXIT_INSTALL_INCOMPLETE, EXIT_SELF_CHECK_FAILED, check_helper_status,
};
use silentwire_core::{Collector, Snapshot, SystemProcesses};
use silentwire_helper::client::{HelperError, HelperProcess};

use crate::worker::SnapshotSource;

/// The only program the window executes (ADR-0007 §8).
pub const PKEXEC: &str = "/usr/bin/pkexec";
/// The installed wrapper; the polkit policy names this exact path.
pub const WRAPPER: &str = "/usr/lib/silentwire/silentwire-helper-start";
/// Longest wait for one answer from the helper. Below the stall warning threshold
/// (6 s), so a hung helper ends the session before the window looks stalled; Stop and
/// window close wait at most this long (plus 0.5 s for the exit status).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// What the window shows about the helper. Messages contain no data from the helper
/// except, after a failed start, the first line of the start chain's error output,
/// bounded and escaped ([`HelperProcess::error_line`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HelperState {
    /// Not running; only the user's own processes are shown.
    #[default]
    Off,
    /// Started; waiting for the password dialog and the helper's start message.
    Starting,
    /// Running; processes of all users are shown.
    Active,
    /// Not running after a start attempt or a failure; the message explains why.
    Ended(String),
}

/// A user request from the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperCommand {
    /// Start the helper (asks for the administrator password).
    Start,
    /// Stop the helper.
    Stop,
}

type Launcher = Box<dyn FnMut() -> Result<HelperProcess, HelperError> + Send>;
/// Checks the started helper's process (by PID); `Err` explains what is wrong.
type Verifier = Box<dyn Fn(u32) -> Result<(), String> + Send>;

/// The helper's life cycle as seen by the collector thread.
pub struct HelperSession {
    process: Option<HelperProcess>,
    state: HelperState,
    launch: Launcher,
    verify: Verifier,
}

impl HelperSession {
    /// Session that starts the installed helper through pkexec and verifies its
    /// restricted identity from `/proc` (not from what the helper says).
    pub fn installed() -> Self {
        HelperSession::new(Box::new(launch_installed), Box::new(verify_installed))
    }

    /// Session with a custom launcher and verifier (tests).
    pub fn new(launch: Launcher, verify: Verifier) -> Self {
        HelperSession {
            process: None,
            state: HelperState::Off,
            launch,
            verify,
        }
    }

    pub fn state(&self) -> &HelperState {
        &self.state
    }

    pub fn command(&mut self, command: HelperCommand) {
        match command {
            HelperCommand::Start => {
                if matches!(self.state, HelperState::Starting | HelperState::Active) {
                    return;
                }
                match (self.launch)() {
                    Ok(process) => {
                        self.process = Some(process);
                        self.state = HelperState::Starting;
                    }
                    Err(err) => self.state = HelperState::Ended(start_failed(&err, None)),
                }
            }
            HelperCommand::Stop => {
                // Dropping closes the helper's input; it exits on its own.
                self.process = None;
                self.state = HelperState::Off;
            }
        }
    }

    /// Advances a pending start without blocking.
    pub fn poll(&mut self) {
        if self.state != HelperState::Starting {
            return;
        }
        let Some(process) = &mut self.process else {
            self.state = HelperState::Off;
            return;
        };
        match process.poll_ready() {
            Ok(Some(_)) => {
                let verified = process
                    .pid()
                    .ok_or_else(|| "process ID unknown".to_string())
                    .and_then(|pid| (self.verify)(pid));
                match verified {
                    Ok(()) => self.state = HelperState::Active,
                    Err(problem) => {
                        self.process = None;
                        self.state = HelperState::Ended(format!(
                            "The helper was stopped because it does not have the expected \
                             restricted rights ({problem}). Showing your own processes only."
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                // Wait for the error line only if the process has exited; a running
                // one (protocol error) would hold up the collector thread.
                let exited = matches!(
                    err,
                    HelperError::Exited(_) | HelperError::Cancelled | HelperError::NotAuthorized
                );
                let details = process.error_line(exited);
                self.process = None;
                self.state = HelperState::Ended(start_failed(&err, details));
            }
        }
    }

    /// The helper's processes for this snapshot, if it is active. A failure stops the
    /// helper and is reported in the state.
    pub fn request(&mut self) -> Option<SystemProcesses> {
        if self.state != HelperState::Active {
            return None;
        }
        let process = self.process.as_mut()?;
        match process.request(REQUEST_TIMEOUT) {
            Ok(system) => Some(system),
            Err(err) => {
                // No error line here: the kept line is the first of the session and
                // may be unrelated to a failure much later.
                self.process = None;
                self.state = HelperState::Ended(format!(
                    "Showing all processes stopped: {err}. Showing your own processes only."
                ));
                None
            }
        }
    }
}

/// The message for a failed start. `details`: the first error line of the start
/// chain, if any (already bounded and escaped); it names the cause when one exit
/// code covers several (pkexec's 126 and 127, also used by `sh` when `exec` fails).
fn start_failed(err: &HelperError, details: Option<String>) -> String {
    let message: String = match err {
        HelperError::Cancelled => {
            "Administrator access was not granted; showing your own processes only.".into()
        }
        HelperError::NotAuthorized => "Administrator access was not granted, or pkexec \
             failed; showing your own processes only."
            .into(),
        HelperError::Exited(Some(EXIT_INSTALL_INCOMPLETE)) => "Could not show all processes: \
             the installed helper is incomplete (reinstall SilentWire). Showing your own \
             processes only."
            .into(),
        HelperError::Exited(Some(EXIT_DROP_FAILED)) => "Could not show all processes: the \
             helper could not drop its administrator rights and stopped. Showing your own \
             processes only."
            .into(),
        HelperError::Exited(Some(EXIT_SELF_CHECK_FAILED)) => "Could not show all processes: \
             after dropping its administrator rights the helper did not have the expected \
             restricted rights and stopped. Showing your own processes only."
            .into(),
        HelperError::Spawn(std::io::ErrorKind::NotFound) => {
            return "Showing all processes is available only in the installed package.".into();
        }
        other => {
            format!("Could not show all processes: {other}. Showing your own processes only.")
        }
    };
    match details {
        Some(line) => format!("{message} Details: {line}"),
        None => message,
    }
}

fn launch_installed() -> Result<HelperProcess, HelperError> {
    // pkexec needs the wrapper to exist; checking first gives a clear message in
    // development builds instead of a pkexec error.
    if !Path::new(WRAPPER).is_file() || !Path::new(PKEXEC).is_file() {
        return Err(HelperError::Spawn(std::io::ErrorKind::NotFound));
    }
    let mut command = Command::new(PKEXEC);
    command.arg(WRAPPER);
    HelperProcess::spawn(command)
}

/// Reads the helper's identity from `/proc/<pid>/status` (world-readable) and applies
/// the same rule the helper applies to itself after its privilege drop.
fn verify_installed(pid: u32) -> Result<(), String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("status unreadable: {}", e.kind()))?;
    check_helper_status(&status)
}

/// The application's snapshot source: the collector plus the helper session.
pub struct LiveSource {
    collector: Collector,
    helper: HelperSession,
}

impl LiveSource {
    pub fn new(collector: Collector, helper: HelperSession) -> Self {
        LiveSource { collector, helper }
    }
}

impl SnapshotSource for LiveSource {
    fn snapshot(&mut self) -> Snapshot {
        self.helper.poll();
        let helper = &mut self.helper;
        self.collector.snapshot_with(|| helper.request())
    }

    fn command(&mut self, command: HelperCommand) {
        self.helper.command(command);
    }

    fn helper_state(&self) -> HelperState {
        self.helper.state().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn script(text: &'static str) -> Launcher {
        Box::new(move || {
            let mut command = Command::new("/bin/sh");
            command.arg("-c").arg(text);
            HelperProcess::spawn(command)
        })
    }

    /// Session with a fake helper whose identity is accepted.
    fn session(text: &'static str) -> HelperSession {
        HelperSession::new(script(text), Box::new(|_| Ok(())))
    }

    fn poll_until_settled(session: &mut HelperSession) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while *session.state() == HelperState::Starting && Instant::now() < deadline {
            session.poll();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    const SERVING: &str = "echo 'SWH3 READY 65534 0000000000080004'; \
        while read r; do n=$((n+1)); \
        printf 'SWH3 BEGIN %s 3 3 0 0 -\\nP 5 7 N61 U U 0\\nSWH3 END %s 1\\n' $n $n; done";

    #[test]
    fn start_becomes_active_and_requests_return_processes() {
        let mut session = session(SERVING);
        assert_eq!(session.request(), None, "inactive session gives nothing");
        session.command(HelperCommand::Start);
        assert_eq!(*session.state(), HelperState::Starting);
        poll_until_settled(&mut session);
        assert_eq!(*session.state(), HelperState::Active);
        assert_eq!(session.request().unwrap().by_inode[&5][0].pid, 7);
        session.command(HelperCommand::Stop);
        assert_eq!(*session.state(), HelperState::Off);
        assert_eq!(session.request(), None);
    }

    #[test]
    fn cancelled_authentication_is_explained() {
        let mut session = session("exit 126");
        session.command(HelperCommand::Start);
        poll_until_settled(&mut session);
        assert_eq!(
            *session.state(),
            HelperState::Ended(
                "Administrator access was not granted; showing your own processes only.".into()
            )
        );
    }

    #[test]
    fn a_failing_helper_ends_the_session_and_can_be_restarted() {
        let mut session = session("echo 'SWH3 READY 65534 0000000000080004'; read r; echo garbage");
        session.command(HelperCommand::Start);
        poll_until_settled(&mut session);
        assert_eq!(*session.state(), HelperState::Active);
        assert_eq!(session.request(), None);
        let HelperState::Ended(message) = session.state() else {
            panic!("expected ended, got {:?}", session.state())
        };
        assert!(message.starts_with("Showing all processes stopped: invalid data"));
        session.command(HelperCommand::Start);
        assert_eq!(*session.state(), HelperState::Starting);
    }

    #[test]
    fn missing_installation_is_explained() {
        let mut session = HelperSession::new(
            Box::new(|| Err(HelperError::Spawn(std::io::ErrorKind::NotFound))),
            Box::new(|_| Ok(())),
        );
        session.command(HelperCommand::Start);
        assert_eq!(
            *session.state(),
            HelperState::Ended(
                "Showing all processes is available only in the installed package.".into()
            )
        );
    }

    #[test]
    fn start_while_running_does_not_launch_twice() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let launches = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&launches);
        let mut session = HelperSession::new(
            Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut command = Command::new("/bin/sh");
                command.arg("-c").arg("sleep 5");
                HelperProcess::spawn(command)
            }),
            Box::new(|_| Ok(())),
        );
        session.command(HelperCommand::Start);
        session.command(HelperCommand::Start);
        assert_eq!(launches.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_helper_failing_verification_is_stopped() {
        let mut session = HelperSession::new(
            script(SERVING),
            Box::new(|_| Err("runs with user ID 0".into())),
        );
        session.command(HelperCommand::Start);
        poll_until_settled(&mut session);
        let HelperState::Ended(message) = session.state() else {
            panic!("expected ended, got {:?}", session.state())
        };
        assert!(message.contains("does not have the expected restricted rights"));
        assert_eq!(session.request(), None);
    }

    #[test]
    fn stop_while_starting_returns_to_off() {
        let mut session = session("sleep 30");
        session.command(HelperCommand::Start);
        assert_eq!(*session.state(), HelperState::Starting);
        session.command(HelperCommand::Stop);
        assert_eq!(*session.state(), HelperState::Off);
        session.poll();
        assert_eq!(*session.state(), HelperState::Off);
    }

    #[test]
    fn start_chain_failures_name_their_cause() {
        let ended = |text: &'static str| {
            let mut session = session(text);
            session.command(HelperCommand::Start);
            poll_until_settled(&mut session);
            session.state().clone()
        };
        // The failure of D95: pkexec's code, explained by the error line.
        assert_eq!(
            ended("echo 'setpriv: libcap-ng is too old for \"all\" caps' >&2; exit 127"),
            HelperState::Ended(
                "Administrator access was not granted, or pkexec failed; showing your own \
                 processes only. Details: setpriv: libcap-ng is too old for \"all\" caps"
                    .into()
            )
        );
        assert_eq!(
            ended("echo 'silentwire-helper: privilege drop failed at user ID: EPERM' >&2; exit 71"),
            HelperState::Ended(
                "Could not show all processes: the helper could not drop its administrator \
                 rights and stopped. Showing your own processes only. Details: \
                 silentwire-helper: privilege drop failed at user ID: EPERM"
                    .into()
            )
        );
        let HelperState::Ended(message) = ended("exit 72") else {
            panic!("expected ended")
        };
        assert!(message.contains("did not have the expected restricted rights"));
        assert!(!message.contains("Details"));
        let HelperState::Ended(message) = ended("exit 70") else {
            panic!("expected ended")
        };
        assert!(message.contains("reinstall SilentWire"));
        // 126 is also what `sh` returns when `exec` fails, so its line is shown too.
        assert_eq!(
            ended("echo 'Request dismissed' >&2; exit 126"),
            HelperState::Ended(
                "Administrator access was not granted; showing your own processes only. \
                 Details: Request dismissed"
                    .into()
            )
        );
    }

    #[test]
    fn a_failure_mid_session_shows_no_stale_error_line() {
        let mut session = session(
            "echo 'an unrelated warning at start' >&2; \
             echo 'SWH3 READY 65534 0000000000080004'; read r; exit 2",
        );
        session.command(HelperCommand::Start);
        poll_until_settled(&mut session);
        assert_eq!(session.request(), None);
        assert_eq!(
            *session.state(),
            HelperState::Ended(
                "Showing all processes stopped: the helper exited (code 2). Showing your own \
                 processes only."
                    .into()
            )
        );
    }

    #[test]
    fn a_protocol_error_at_start_does_not_wait_for_an_error_line() {
        let mut session = session("echo 'garbage'; sleep 5");
        session.command(HelperCommand::Start);
        let deadline = Instant::now() + Duration::from_secs(5);
        while *session.state() == HelperState::Starting && Instant::now() < deadline {
            let started = Instant::now();
            session.poll();
            assert!(
                started.elapsed() < Duration::from_millis(300),
                "poll blocked"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(session.state(), HelperState::Ended(_)));
    }

    #[test]
    fn other_exits_before_start_and_timeouts_are_explained() {
        let mut exited = session("exit 4");
        exited.command(HelperCommand::Start);
        poll_until_settled(&mut exited);
        assert_eq!(
            *exited.state(),
            HelperState::Ended(
                "Could not show all processes: the helper exited (code 4). \
                 Showing your own processes only."
                    .into()
            )
        );

        let mut silent = session("echo 'SWH3 READY 65534 0000000000080004'; sleep 30");
        silent.command(HelperCommand::Start);
        poll_until_settled(&mut silent);
        assert_eq!(*silent.state(), HelperState::Active);
        assert_eq!(silent.request(), None);
        assert_eq!(
            *silent.state(),
            HelperState::Ended(
                "Showing all processes stopped: the helper did not answer in time. \
                 Showing your own processes only."
                    .into()
            )
        );
    }
}
