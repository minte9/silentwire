//! The window's side of the helper protocol (FR-004, ADR-0007).
//!
//! [`HelperProcess`] starts the helper with a given command (in the application:
//! `/usr/bin/pkexec <wrapper>`), reads its output on a separate thread with strict
//! line limits, and offers two non-blocking or bounded operations: waiting for the
//! start message ([`HelperProcess::poll_ready`]) and requesting one snapshot
//! ([`HelperProcess::request`]).
//!
//! Once started, the helper runs as another user, so the window cannot signal it.
//! Stopping means closing its standard input; the helper then exits after at most one
//! scan. Before the helper has announced itself, the process may still be pkexec
//! waiting for the password (real user ID: the window's user), so stopping also
//! kills it, which closes the password dialog; after the privilege change the kill
//! fails harmlessly. The process is always reaped, on a background thread if needed.
//!
//! Standard error is a pipe: a separate thread keeps its first line (bounded) and
//! discards the rest, so a failure in the start chain (pkexec, the wrapper, the
//! helper's privilege drop) can be explained ([`HelperProcess::error_line`]).

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use silentwire_core::SystemProcesses;
use silentwire_core::helper_protocol::{
    FrameDecoder, HELPER_CAPABILITIES, MAX_LINE_BYTES, ProtocolError, REQUEST, Ready, parse_ready,
};
use silentwire_core::text::escape_text;

/// Lines buffered between the reader thread and the client. The helper only writes
/// in response to requests, so this bounds memory, not throughput.
const LINE_QUEUE: usize = 256;

/// How long to wait for the exit status after the helper's output closed.
const EXIT_WAIT: Duration = Duration::from_millis(500);

/// Most bytes read for the error line from the helper's standard error.
pub const MAX_ERROR_LINE: usize = 200;
/// Most characters of the error line after escaping (escaping lengthens control
/// characters); a longer line is cut and ends with `…`.
pub const MAX_ESCAPED_ERROR_LINE: usize = 300;
/// How long [`HelperProcess::error_line`] waits for the line after the process
/// exited (the error thread may not have read it yet).
const ERROR_LINE_WAIT: Duration = Duration::from_millis(500);

/// `pkexec`: the user dismissed the authentication dialog.
const PKEXEC_DISMISSED: i32 = 126;
/// `pkexec`: not authorized, authentication failed, or another pkexec error (for
/// example no authentication agent); the error line tells them apart. The wrapper
/// and the helper use their own codes (70 to 72).
const PKEXEC_NOT_AUTHORIZED: i32 = 127;

/// Why the helper is not (or no longer) available. Messages contain no data received
/// from the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperError {
    /// The helper could not be started at all.
    Spawn(io::ErrorKind),
    /// The authentication dialog was dismissed.
    Cancelled,
    /// Authentication failed, the user is not allowed, or another pkexec error
    /// (pkexec reuses this exit code for several errors).
    NotAuthorized,
    /// The helper exited (exit code, if any).
    Exited(Option<i32>),
    /// The helper reports user ID 0: the privilege drop did not happen.
    RunsAsRoot,
    /// The helper has capabilities beyond the two it should have.
    UnexpectedCapabilities(u64),
    /// The helper sent something that violates the protocol.
    Protocol(ProtocolError),
    /// The helper did not answer in time.
    Timeout,
    /// Writing the request failed.
    Io(io::ErrorKind),
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelperError::Spawn(kind) => write!(f, "the helper could not be started ({kind})"),
            HelperError::Cancelled => f.write_str("authentication was cancelled"),
            HelperError::NotAuthorized => f.write_str(
                "authentication failed, was not allowed, or the helper could not be started",
            ),
            HelperError::Exited(Some(code)) => write!(f, "the helper exited (code {code})"),
            HelperError::Exited(None) => f.write_str("the helper was terminated"),
            HelperError::RunsAsRoot => {
                f.write_str("the helper runs with full root rights; it was stopped")
            }
            HelperError::UnexpectedCapabilities(mask) => write!(
                f,
                "the helper has unexpected capabilities ({mask:#x}); it was stopped"
            ),
            HelperError::Protocol(err) => write!(f, "invalid data from the helper: {err}"),
            HelperError::Timeout => f.write_str("the helper did not answer in time"),
            HelperError::Io(kind) => write!(f, "cannot talk to the helper ({kind})"),
        }
    }
}

impl std::error::Error for HelperError {}

/// What the reader thread delivers: a line without newline, or a line that was too
/// long (after which the thread stops).
type Line = Result<Vec<u8>, ProtocolError>;

/// A running helper process.
pub struct HelperProcess {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    lines: Receiver<Line>,
    /// The first line of standard error, sent once (or nothing if there is none).
    error_lines: Receiver<Vec<u8>>,
    error_line: Option<Option<String>>,
    ready: Option<Ready>,
    sequence: u64,
}

impl HelperProcess {
    /// Starts `command` with piped standard input, output and error. Standard error
    /// is deliberately not inherited: a window started from the desktop menu has its
    /// output connected to the system log socket, which the privileged helper must
    /// not hold. It is a pipe read by a separate thread instead (see the module
    /// documentation).
    pub fn spawn(mut command: Command) -> Result<HelperProcess, HelperError> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| HelperError::Spawn(e.kind()))?;
        let (stdin, stdout, stderr) =
            match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
                (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
                _ => {
                    reap(child);
                    return Err(HelperError::Spawn(io::ErrorKind::BrokenPipe));
                }
            };
        let (error_tx, error_lines) = mpsc::sync_channel(1);
        let error_reader = std::thread::Builder::new()
            .name("silentwire-helper-errors".into())
            .spawn(move || read_error_line(stderr, &error_tx));
        if let Err(err) = error_reader {
            drop(stdin);
            reap(child);
            return Err(HelperError::Spawn(err.kind()));
        }
        let (tx, lines) = mpsc::sync_channel(LINE_QUEUE);
        let reader = std::thread::Builder::new()
            .name("silentwire-helper-reader".into())
            .spawn(move || read_lines(stdout, &tx));
        if let Err(err) = reader {
            drop(stdin);
            reap(child);
            return Err(HelperError::Spawn(err.kind()));
        }
        Ok(HelperProcess {
            child: Some(child),
            stdin: Some(stdin),
            lines,
            error_lines,
            error_line: None,
            ready: None,
            sequence: 0,
        })
    }

    /// Checks, without blocking, whether the helper has announced itself. `Ok(None)`:
    /// still starting (for example, the password dialog is open). The identity is
    /// verified: user ID 0 or capabilities beyond the expected two are errors.
    pub fn poll_ready(&mut self) -> Result<Option<Ready>, HelperError> {
        if let Some(ready) = self.ready {
            return Ok(Some(ready));
        }
        match self.lines.try_recv() {
            Ok(Ok(line)) => {
                let ready = parse_ready(&line).map_err(HelperError::Protocol)?;
                if ready.uid == 0 {
                    return Err(HelperError::RunsAsRoot);
                }
                if ready.capabilities & !HELPER_CAPABILITIES != 0 {
                    return Err(HelperError::UnexpectedCapabilities(ready.capabilities));
                }
                self.ready = Some(ready);
                Ok(Some(ready))
            }
            Ok(Err(err)) => Err(HelperError::Protocol(err)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(self.exit_error(true)),
        }
    }

    /// The first line the start chain or the helper wrote to standard error: at most
    /// [`MAX_ERROR_LINE`] bytes read, control and invisible characters escaped, cut to
    /// [`MAX_ESCAPED_ERROR_LINE`] characters; `None` if there was none (yet).
    ///
    /// `exited`: the process has exited, so the line is complete or will be shortly;
    /// waits at most 0.5 s for it. Otherwise it does not wait (a running
    /// helper keeps standard error open). Call it only after a failure.
    pub fn error_line(&mut self, exited: bool) -> Option<String> {
        if let Some(line) = &self.error_line {
            return line.clone();
        }
        let received = if exited {
            self.error_lines.recv_timeout(ERROR_LINE_WAIT).ok()
        } else {
            self.error_lines.try_recv().ok()
        };
        let line = received
            .map(|bytes| shorten(escape_text(String::from_utf8_lossy(&bytes).trim())))
            .filter(|text| !text.is_empty());
        if line.is_some() || exited {
            self.error_line = Some(line.clone());
        }
        line
    }

    /// Process ID of the helper. pkexec and the wrapper replace themselves
    /// with the next program, so after the start message this is the helper itself;
    /// it cannot be reused while this handle exists (the process is not yet reaped).
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Requests one snapshot and waits at most `timeout` for the complete answer.
    /// Only valid after [`HelperProcess::poll_ready`] returned the identity.
    pub fn request(&mut self, timeout: Duration) -> Result<SystemProcesses, HelperError> {
        if self.ready.is_none() {
            return Err(HelperError::Protocol(ProtocolError("helper not ready")));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(HelperError::Io(io::ErrorKind::BrokenPipe))?;
        if let Err(err) = stdin.write_all(REQUEST).and_then(|()| stdin.flush()) {
            // A closed pipe means the helper exited; its exit code says more.
            return Err(match err.kind() {
                io::ErrorKind::BrokenPipe => self.exit_error(false),
                kind => HelperError::Io(kind),
            });
        }
        self.sequence += 1;
        let mut decoder = FrameDecoder::new(self.sequence);
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(remaining) {
                Ok(Ok(line)) => {
                    if let Some(system) = decoder.push_line(&line).map_err(HelperError::Protocol)? {
                        return Ok(system);
                    }
                }
                Ok(Err(err)) => return Err(HelperError::Protocol(err)),
                Err(RecvTimeoutError::Timeout) => return Err(HelperError::Timeout),
                Err(RecvTimeoutError::Disconnected) => return Err(self.exit_error(false)),
            }
        }
    }

    /// The error for a helper whose output has closed, from its exit status.
    /// `starting`: the helper had not announced itself yet, so pkexec's exit codes
    /// mean "cancelled" or "not authorized".
    fn exit_error(&mut self, starting: bool) -> HelperError {
        let status = self.child.as_mut().and_then(wait_briefly);
        let code = status.and_then(|s| s.code());
        match code {
            Some(PKEXEC_DISMISSED) if starting => HelperError::Cancelled,
            Some(PKEXEC_NOT_AUTHORIZED) if starting => HelperError::NotAuthorized,
            _ => HelperError::Exited(code),
        }
    }
}

impl Drop for HelperProcess {
    /// Closes standard input, which makes the helper exit, and reaps the process.
    /// Before the start message, also kills the process (still pkexec, owned by the
    /// window's user), so a pending password dialog closes.
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            if self.ready.is_none() {
                // Fails with EPERM once pkexec has switched to root: harmless.
                let _ = child.kill();
            }
            reap(child);
        }
    }
}

/// Reaps `child` now if it has exited, otherwise on a background thread.
fn reap(mut child: Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    // If the thread cannot be created, the child is reaped when the window exits.
    let _ = std::thread::Builder::new()
        .name("silentwire-helper-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Waits up to [`EXIT_WAIT`] for the exit status.
fn wait_briefly(child: &mut Child) -> Option<ExitStatus> {
    let deadline = Instant::now() + EXIT_WAIT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) | Err(_) => return None,
        }
    }
}

/// Cuts an escaped error line to [`MAX_ESCAPED_ERROR_LINE`] characters.
fn shorten(text: String) -> String {
    if text.chars().count() <= MAX_ESCAPED_ERROR_LINE {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_ESCAPED_ERROR_LINE - 1).collect();
    cut.push('…');
    cut
}

/// Error thread: sends the first line of standard error (without newline, at most
/// [`MAX_ERROR_LINE`] bytes), then reads and discards the rest so the writer never
/// blocks on a full pipe. Sends nothing if the output is empty.
fn read_error_line(output: impl Read, tx: &mpsc::SyncSender<Vec<u8>>) {
    let mut reader = BufReader::new(output);
    let mut line = Vec::new();
    let limit = MAX_ERROR_LINE as u64;
    if (&mut reader)
        .take(limit)
        .read_until(b'\n', &mut line)
        .is_ok()
        && !line.is_empty()
    {
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        // The receiver may be gone (helper session ended): nothing to do then.
        let _ = tx.try_send(line);
    }
    let _ = io::copy(&mut reader, &mut io::sink());
}

/// Reader thread: forwards lines (without newline) until end of output, a read
/// error, a line over the limit, or the client going away.
fn read_lines(output: impl Read, tx: &mpsc::SyncSender<Line>) {
    let mut reader = BufReader::new(output);
    loop {
        let mut line = Vec::new();
        let limit = MAX_LINE_BYTES as u64 + 1;
        match (&mut reader).take(limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let item = match line.strip_suffix(b"\n") {
            Some(content) => Ok(content.to_vec()),
            // No newline: either over the limit or the output ended mid-line.
            None => Err(ProtocolError("response line too long or incomplete")),
        };
        let stop = item.is_err();
        if tx.send(item).is_err() || stop {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake helper: a shell script given as text (protocol tests without the real
    /// helper; the real one is tested in `tests/helper_process.rs`).
    fn fake(script: &str) -> HelperProcess {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script);
        HelperProcess::spawn(command).unwrap()
    }

    fn wait_ready(helper: &mut HelperProcess) -> Result<Option<Ready>, HelperError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match helper.poll_ready() {
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => return other,
            }
        }
    }

    const READY: &str = "echo 'SWH3 READY 65534 0000000000080004'";

    #[test]
    fn pkexec_exit_codes_before_ready_mean_cancelled_or_not_authorized() {
        assert_eq!(
            wait_ready(&mut fake("exit 126")),
            Err(HelperError::Cancelled)
        );
        assert_eq!(
            wait_ready(&mut fake("exit 127")),
            Err(HelperError::NotAuthorized)
        );
        assert_eq!(
            wait_ready(&mut fake("exit 3")),
            Err(HelperError::Exited(Some(3)))
        );
    }

    #[test]
    fn identity_is_verified() {
        let root = "echo 'SWH3 READY 0 0000000000080004'; sleep 5";
        assert_eq!(wait_ready(&mut fake(root)), Err(HelperError::RunsAsRoot));
        let extra = "echo 'SWH3 READY 65534 0000000000280004'; sleep 5";
        assert_eq!(
            wait_ready(&mut fake(extra)),
            Err(HelperError::UnexpectedCapabilities(0x280004))
        );
        let fewer = "echo 'SWH3 READY 1001 0000000000000000'; sleep 5";
        assert!(matches!(wait_ready(&mut fake(fewer)), Ok(Some(_))));
        let garbage = "echo 'hello'; sleep 5";
        assert!(matches!(
            wait_ready(&mut fake(garbage)),
            Err(HelperError::Protocol(_))
        ));
    }

    #[test]
    fn request_reads_one_frame_per_request() {
        let script = format!(
            "{READY}; while read r; do n=$((n+1)); \
             printf 'SWH3 BEGIN %s 1 1 0 0 -\\nP 5 7 N61 U U 0\\nSWH3 END %s 1\\n' $n $n; done"
        );
        let mut helper = fake(&script);
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
        for _ in 0..3 {
            let system = helper.request(Duration::from_secs(5)).unwrap();
            assert_eq!(system.by_inode[&5][0].pid, 7);
        }
    }

    #[test]
    fn request_before_ready_is_refused() {
        let mut helper = fake("sleep 5");
        assert!(matches!(
            helper.request(Duration::from_secs(1)),
            Err(HelperError::Protocol(_))
        ));
    }

    #[test]
    fn slow_silent_or_exiting_helpers_are_errors() {
        let mut silent = fake(&format!("{READY}; sleep 5"));
        assert!(matches!(wait_ready(&mut silent), Ok(Some(_))));
        assert_eq!(
            silent.request(Duration::from_millis(200)),
            Err(HelperError::Timeout)
        );

        let mut exiting = fake(&format!("{READY}; read r; exit 9"));
        assert!(matches!(wait_ready(&mut exiting), Ok(Some(_))));
        assert_eq!(
            exiting.request(Duration::from_secs(5)),
            Err(HelperError::Exited(Some(9)))
        );
    }

    #[test]
    fn over_long_lines_are_rejected() {
        let script = format!(
            "{READY}; read r; head -c {} /dev/zero | tr '\\0' 'x'; echo",
            MAX_LINE_BYTES + 10
        );
        let mut helper = fake(&script);
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
        assert!(matches!(
            helper.request(Duration::from_secs(5)),
            Err(HelperError::Protocol(_))
        ));
    }

    #[test]
    fn dropping_closes_input_so_the_helper_exits() {
        let dir =
            std::env::temp_dir().join(format!("silentwire-helper-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let script = format!("{READY}; cat >/dev/null; touch '{}'", dir.display());
        let mut helper = fake(&script);
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
        drop(helper);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dir.exists(), "helper did not see end of input");
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        assert!(matches!(
            HelperProcess::spawn(Command::new("/nonexistent/silentwire-helper")),
            Err(HelperError::Spawn(io::ErrorKind::NotFound))
        ));
    }

    #[test]
    fn dropping_before_ready_kills_the_pending_start() {
        // Simulates pkexec waiting for a password: it would never exit on its own.
        let helper = fake("sleep 30");
        let pid = helper.pid().unwrap();
        let started = Instant::now();
        drop(helper);
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn writing_to_an_exited_helper_reports_its_exit_code() {
        let mut helper = fake(&format!("{READY}; exit 5"));
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
        std::thread::sleep(Duration::from_millis(200));
        assert!(matches!(
            helper.request(Duration::from_secs(5)),
            Err(HelperError::Exited(Some(5)))
        ));
    }

    #[test]
    fn the_helper_inherits_no_error_output() {
        // The script announces itself only if its standard error is a pipe (not the
        // window's own standard error, which may be the system log socket).
        let mut helper = fake(&format!(
            "case \"$(readlink /proc/$$/fd/2)\" in pipe:*) ;; *) exit 9;; esac; {READY}; sleep 5"
        ));
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
    }

    #[test]
    fn the_first_error_line_explains_a_failed_start() {
        let mut helper = fake(
            "echo 'setpriv: libcap-ng is too old for \"all\" caps' >&2; echo second >&2; exit 127",
        );
        assert_eq!(wait_ready(&mut helper), Err(HelperError::NotAuthorized));
        let first = helper.error_line(true);
        assert_eq!(
            first.as_deref(),
            Some("setpriv: libcap-ng is too old for \"all\" caps")
        );
        // Asking again gives the same answer (cached, no second line).
        assert_eq!(helper.error_line(true), first);
    }

    #[test]
    fn error_lines_are_bounded_and_escaped() {
        let mut long = fake(&format!(
            "head -c {} /dev/zero | tr '\\0' 'x' >&2; exit 71",
            MAX_ERROR_LINE + 50
        ));
        assert_eq!(wait_ready(&mut long), Err(HelperError::Exited(Some(71))));
        assert_eq!(long.error_line(true), Some("x".repeat(MAX_ERROR_LINE)));

        let mut control = fake("printf 'bad\\033[31m red\\n' >&2; exit 71");
        assert_eq!(wait_ready(&mut control), Err(HelperError::Exited(Some(71))));
        let line = control.error_line(true).unwrap();
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(line.starts_with("bad"));

        let mut silent = fake("exit 72");
        assert_eq!(wait_ready(&mut silent), Err(HelperError::Exited(Some(72))));
        assert_eq!(silent.error_line(true), None);

        // Only control characters: escaping lengthens them, the result is cut.
        let mut escaped = fake(&format!(
            "head -c {} /dev/zero | tr '\\0' '\\001' >&2; exit 71",
            MAX_ERROR_LINE
        ));
        assert_eq!(wait_ready(&mut escaped), Err(HelperError::Exited(Some(71))));
        let line = escaped.error_line(true).unwrap();
        assert_eq!(line.chars().count(), MAX_ESCAPED_ERROR_LINE);
        assert!(line.ends_with('…'));
    }

    #[test]
    fn a_running_helper_is_not_waited_for() {
        let mut helper = fake(&format!("{READY}; sleep 5"));
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
        let started = Instant::now();
        assert_eq!(helper.error_line(false), None);
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn much_error_output_does_not_block_the_helper() {
        // 1 MiB to standard error is far more than a pipe holds; the helper must still
        // get to its start message.
        let mut helper = fake(&format!("head -c 1048576 /dev/zero >&2; {READY}; sleep 5"));
        assert!(matches!(wait_ready(&mut helper), Ok(Some(_))));
    }
}
