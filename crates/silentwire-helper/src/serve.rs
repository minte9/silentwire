//! The helper's request loop, independent of real standard input and output so that
//! it can be tested.

use std::io::{BufRead, Read, Write};

use silentwire_core::SystemProcesses;
use silentwire_core::helper_protocol::{REQUEST, Ready, encode_ready, write_frame};

/// Why the loop ended.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// Standard input was closed: the window stopped the helper or exited.
    InputClosed,
    /// Writing failed: the window is gone.
    OutputClosed,
    /// Anything other than a request was received.
    UnexpectedInput,
    /// The helper has effective user ID 0: the privilege drop did not happen. It
    /// refuses to work rather than run with full root rights.
    RunningAsRoot,
    /// The helper's own identity could not be read.
    IdentityUnknown,
}

/// Announces `identity`, then answers each request with one result of `scan`.
pub fn serve(
    input: &mut impl BufRead,
    output: &mut impl Write,
    identity: Option<Ready>,
    mut scan: impl FnMut() -> SystemProcesses,
) -> End {
    let Some(identity) = identity else {
        return End::IdentityUnknown;
    };
    if identity.uid == 0 {
        return End::RunningAsRoot;
    }
    if write(output, encode_ready(identity).as_bytes()).is_err() {
        return End::OutputClosed;
    }
    let mut sequence = 0u64;
    let mut request = Vec::with_capacity(REQUEST.len());
    loop {
        request.clear();
        // Never read more than one request's length: anything else is rejected.
        match (&mut *input)
            .take(REQUEST.len() as u64)
            .read_until(b'\n', &mut request)
        {
            Ok(0) => return End::InputClosed,
            Ok(_) if request == REQUEST => {}
            Ok(_) | Err(_) => return End::UnexpectedInput,
        }
        sequence += 1;
        // Written line by line, within the window's limits (see `write_frame`).
        if write_frame(output, sequence, &scan())
            .and_then(|()| output.flush())
            .is_err()
        {
            return End::OutputClosed;
        }
    }
}

fn write(output: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    output.write_all(bytes)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use silentwire_core::helper_protocol::{FrameDecoder, parse_ready};
    use std::io::Cursor;

    const NOBODY: Ready = Ready {
        uid: 65534,
        capabilities: 0x80004,
    };

    fn run(input: &[u8], identity: Option<Ready>) -> (End, Vec<u8>, usize) {
        let mut out = Vec::new();
        let mut scans = 0;
        let end = serve(&mut Cursor::new(input), &mut out, identity, || {
            scans += 1;
            SystemProcesses::default()
        });
        (end, out, scans)
    }

    #[test]
    fn announces_itself_then_answers_each_request_until_input_closes() {
        let (end, out, scans) = run(b"S\nS\n", Some(NOBODY));
        assert_eq!(end, End::InputClosed);
        assert_eq!(scans, 2);
        let lines: Vec<&[u8]> = out.split(|&b| b == b'\n').collect();
        assert_eq!(parse_ready(lines[0]), Ok(NOBODY));
        let mut first = FrameDecoder::new(1);
        assert_eq!(first.push_line(lines[1]), Ok(None));
        assert!(first.push_line(lines[2]).unwrap().is_some());
        let mut second = FrameDecoder::new(2);
        assert_eq!(second.push_line(lines[3]), Ok(None));
        assert!(second.push_line(lines[4]).unwrap().is_some());
    }

    #[test]
    fn anything_but_a_request_ends_the_loop_without_scanning() {
        for input in [&b"X\n"[..], b"SS\n", b"S", b"s\n", b"\n", b"S\r\n"] {
            let (end, _, scans) = run(input, Some(NOBODY));
            assert_eq!(end, End::UnexpectedInput, "{input:?}");
            assert_eq!(scans, 0, "{input:?}");
        }
        // A valid request followed by garbage: one answer, then exit.
        let (end, _, scans) = run(b"S\nrm -rf /\n", Some(NOBODY));
        assert_eq!((end, scans), (End::UnexpectedInput, 1));
    }

    #[test]
    fn refuses_to_work_as_root_or_without_identity() {
        let root = Ready {
            uid: 0,
            capabilities: u64::MAX,
        };
        let (end, out, scans) = run(b"S\n", Some(root));
        assert_eq!((end, out.len(), scans), (End::RunningAsRoot, 0, 0));
        let (end, out, scans) = run(b"S\n", None);
        assert_eq!((end, out.len(), scans), (End::IdentityUnknown, 0, 0));
    }

    #[test]
    fn closed_output_ends_the_loop() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let end = serve(
            &mut Cursor::new(&b"S\n"[..]),
            &mut Closed,
            Some(NOBODY),
            SystemProcesses::default,
        );
        assert_eq!(end, End::OutputClosed);
    }
}
