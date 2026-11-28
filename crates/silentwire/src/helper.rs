//! "Show all processes" (FR-004, ADR-0007): the helper session, owned by the
//! collector thread.
//!
//! The window starts exactly one external program, `/usr/bin/pkexec`, with one fixed
//! argument, the installed wrapper. pkexec shows the administrator password dialog;
//! the wrapper then runs the helper as `nobody` with two read capabilities. The
//! window itself never gains privileges.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use silentwire_core::{Collector, Snapshot, SystemProcesses};
use silentwire_helper::client::{HelperError, HelperProcess};

use crate::worker::SnapshotSource;

/// The only program the window executes (ADR-0007 §8).
pub const PKEXEC: &str = "/usr/bin/pkexec";
/// The installed wrapper; the polkit policy names this exact path.
pub const WRAPPER: &str = "/usr/lib/silentwire/silentwire-helper-start";
/// Longest wait for one answer from the helper.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What the window shows about the helper. Messages contain no data from the helper.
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

/// The helper's life cycle as seen by the collector thread.
pub struct HelperSession {
    process: Option<HelperProcess>,
    state: HelperState,
    launch: Launcher,
}

impl HelperSession {
    /// Session that starts the installed helper through pkexec.
    pub fn installed() -> Self {
        HelperSession::with_launcher(Box::new(launch_installed))
    }

    /// Session with a custom launcher (tests).
    pub fn with_launcher(launch: Launcher) -> Self {
        HelperSession {
            process: None,
            state: HelperState::Off,
            launch,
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
                    Err(err) => self.state = HelperState::Ended(start_failed(&err)),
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
            Ok(Some(_)) => self.state = HelperState::Active,
            Ok(None) => {}
            Err(err) => {
                self.process = None;
                self.state = HelperState::Ended(start_failed(&err));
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
                self.process = None;
                self.state = HelperState::Ended(format!(
                    "Showing all processes stopped: {err}. Showing your own processes only."
                ));
                None
            }
        }
    }
}

fn start_failed(err: &HelperError) -> String {
    match err {
        HelperError::Cancelled | HelperError::NotAuthorized => {
            "Administrator access was not granted; showing your own processes only.".into()
        }
        HelperError::Spawn(std::io::ErrorKind::NotFound) => {
            "Showing all processes is available only in the installed package.".into()
        }
        other => {
            format!("Could not show all processes: {other}. Showing your own processes only.")
        }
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

    fn poll_until_settled(session: &mut HelperSession) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while *session.state() == HelperState::Starting && Instant::now() < deadline {
            session.poll();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    const SERVING: &str = "echo 'SWH1 READY 65534 0000000000080004'; \
        while read r; do n=$((n+1)); \
        printf 'SWH1 BEGIN %s 3 3 0 0 -\\nP 5 7 N61 U\\nSWH1 END %s 1\\n' $n $n; done";

    #[test]
    fn start_becomes_active_and_requests_return_processes() {
        let mut session = HelperSession::with_launcher(script(SERVING));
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
        let mut session = HelperSession::with_launcher(script("exit 126"));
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
        let mut session = HelperSession::with_launcher(script(
            "echo 'SWH1 READY 65534 0000000000080004'; read r; echo garbage",
        ));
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
        let mut session = HelperSession::with_launcher(Box::new(|| {
            Err(HelperError::Spawn(std::io::ErrorKind::NotFound))
        }));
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
        let mut session = HelperSession::with_launcher(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut command = Command::new("/bin/sh");
            command.arg("-c").arg("sleep 5");
            HelperProcess::spawn(command)
        }));
        session.command(HelperCommand::Start);
        session.command(HelperCommand::Start);
        assert_eq!(launches.load(Ordering::SeqCst), 1);
    }
}
