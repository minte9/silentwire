//! Pipe protocol between the window and the privileged helper (FR-004, ADR-0007 §4).
//!
//! Text lines terminated by `\n`. Strings chosen by other programs (process names,
//! executable paths, failure texts) are hex-encoded, so no byte sequence can break
//! the framing.
//!
//! - Helper → window, once at start: `SWH1 READY <uid> <capeff>` (effective UID and
//!   effective capability mask in hex, from `/proc/self/status`).
//! - Window → helper, once per refresh: `S`.
//! - Helper → window, per request:
//!   - `SWH1 BEGIN <seq> <processes> <readable> <inaccessible> <vanished> <failure>`,
//!     where `<failure>` is `-` or `F<hex>`;
//!   - per process holding a network socket: `P <inode> <pid> N<hex name> <exe>`, where
//!     `<exe>` is `U` (unknown), `F<hex path>` or `D<hex path>` (deleted);
//!   - `SWH1 END <seq> <number of P lines>`.
//!
//! The window treats everything it receives as untrusted: [`FrameDecoder`] enforces
//! the line, entry and byte limits below and rejects anything malformed. Error
//! messages never contain received data.

use std::fmt;
use std::sync::Arc;

use crate::model::{Executable, Process, ProcessScan, SystemProcesses};

/// Protocol name and version, the first word of every helper control line.
pub const VERSION: &str = "SWH1";
/// The only request the helper accepts.
pub const REQUEST: &[u8] = b"S\n";
/// Longest line accepted from the helper, without the newline.
pub const MAX_LINE_BYTES: usize = 32 * 1024;
/// Most `P` lines accepted in one response.
pub const MAX_ENTRIES: usize = 200_000;
/// Most bytes accepted in one response.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Longest decoded process name (`comm` is at most 15 bytes; replacement characters
/// for invalid UTF-8 can triple that).
const MAX_NAME_BYTES: usize = 64;
/// Longest decoded executable path (`PATH_MAX`, tripled for replacement characters).
const MAX_PATH_BYTES: usize = 3 * 4096;
/// Longest decoded failure text.
const MAX_FAILURE_BYTES: usize = 1024;

/// The helper's identity, sent once when it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ready {
    /// Effective user ID.
    pub uid: u32,
    /// Effective capability mask (`CapEff`).
    pub capabilities: u64,
}

/// Bit of `CAP_DAC_READ_SEARCH` in a capability mask.
pub const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
/// Bit of `CAP_SYS_PTRACE` in a capability mask.
pub const CAP_SYS_PTRACE: u64 = 1 << 19;
/// The capabilities the helper is meant to have (ADR-0007 §3).
pub const HELPER_CAPABILITIES: u64 = CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE;

/// A protocol violation. The message is fixed text, never received data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolError(pub &'static str);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ProtocolError {}

/// Reads the effective UID and capability mask from the text of `/proc/<pid>/status`.
pub fn ready_from_status(status: &str) -> Option<Ready> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let uid = field("Uid:")?.split_whitespace().nth(1)?.parse().ok()?;
    let capabilities = u64::from_str_radix(field("CapEff:")?, 16).ok()?;
    Some(Ready { uid, capabilities })
}

/// The `READY` line, with newline.
pub fn encode_ready(ready: Ready) -> String {
    format!(
        "{VERSION} READY {} {:016x}\n",
        ready.uid, ready.capabilities
    )
}

/// Parses a `READY` line (without newline).
pub fn parse_ready(line: &[u8]) -> Result<Ready, ProtocolError> {
    let fields = fields(line, 4)?;
    let [version, kind, uid, caps] = fields.as_slice() else {
        return Err(ProtocolError("malformed start message"));
    };
    if *version != VERSION.as_bytes() || *kind != b"READY" {
        return Err(ProtocolError("unexpected start message"));
    }
    let capabilities = (caps.len() == 16)
        .then(|| hex_number(caps))
        .flatten()
        .ok_or(ProtocolError("malformed capability mask"))?;
    Ok(Ready {
        uid: decimal(uid)?,
        capabilities,
    })
}

/// One response, with newlines. Entries are sorted by inode and PID, so equal input
/// gives equal output. Over-long strings are cut at a character boundary.
pub fn encode_frame(sequence: u64, system: &SystemProcesses) -> Vec<u8> {
    let scan = &system.scan;
    let failure = match &scan.failure {
        Some(text) => format!("F{}", hex(truncated(text, MAX_FAILURE_BYTES).as_bytes())),
        None => "-".to_string(),
    };
    let mut out = format!(
        "{VERSION} BEGIN {sequence} {} {} {} {} {failure}\n",
        scan.processes, scan.readable, scan.inaccessible, scan.vanished
    )
    .into_bytes();
    let mut inodes: Vec<&u64> = system.by_inode.keys().collect();
    inodes.sort();
    let mut entries = 0usize;
    for inode in inodes {
        let Some(processes) = system.by_inode.get(inode) else {
            continue;
        };
        for process in processes {
            let exe = match &process.exe {
                Executable::Unknown => "U".to_string(),
                Executable::Path { path, deleted } => format!(
                    "{}{}",
                    if *deleted { 'D' } else { 'F' },
                    hex(truncated(path, MAX_PATH_BYTES).as_bytes())
                ),
            };
            let name = hex(truncated(&process.name, MAX_NAME_BYTES).as_bytes());
            out.extend_from_slice(format!("P {inode} {} N{name} {exe}\n", process.pid).as_bytes());
            entries += 1;
        }
    }
    out.extend_from_slice(format!("{VERSION} END {sequence} {entries}\n").as_bytes());
    out
}

/// Decodes one response line by line, enforcing the limits.
#[derive(Debug)]
pub struct FrameDecoder {
    sequence: u64,
    begun: bool,
    bytes: usize,
    entries: usize,
    system: SystemProcesses,
}

impl FrameDecoder {
    /// Decoder for the response with the given sequence number.
    pub fn new(sequence: u64) -> Self {
        FrameDecoder {
            sequence,
            begun: false,
            bytes: 0,
            entries: 0,
            system: SystemProcesses::default(),
        }
    }

    /// Takes the next line (without newline). Returns the decoded processes after the
    /// `END` line, `None` before it. After an error, the decoder must not be reused.
    pub fn push_line(&mut self, line: &[u8]) -> Result<Option<SystemProcesses>, ProtocolError> {
        if line.len() > MAX_LINE_BYTES {
            return Err(ProtocolError("response line too long"));
        }
        self.bytes = self.bytes.saturating_add(line.len() + 1);
        if self.bytes > MAX_FRAME_BYTES {
            return Err(ProtocolError("response too large"));
        }
        if !self.begun {
            self.begin(line)?;
            self.begun = true;
            return Ok(None);
        }
        if line.starts_with(b"P ") {
            self.entry(line)?;
            return Ok(None);
        }
        self.end(line)?;
        let mut system = std::mem::take(&mut self.system);
        for processes in system.by_inode.values_mut() {
            processes.sort_by_key(|p| p.pid);
            processes.dedup_by_key(|p| p.pid);
        }
        Ok(Some(system))
    }

    fn begin(&mut self, line: &[u8]) -> Result<(), ProtocolError> {
        let fields = fields(line, 8)?;
        let [
            version,
            kind,
            seq,
            processes,
            readable,
            inaccessible,
            vanished,
            failure,
        ] = fields.as_slice()
        else {
            return Err(ProtocolError("malformed response start"));
        };
        if *version != VERSION.as_bytes() || *kind != b"BEGIN" {
            return Err(ProtocolError("unexpected response start"));
        }
        if decimal::<u64>(seq)? != self.sequence {
            return Err(ProtocolError("response out of sequence"));
        }
        let failure = match *failure {
            b"-" => None,
            other => {
                let bytes = other
                    .strip_prefix(b"F")
                    .and_then(unhex)
                    .filter(|b| b.len() <= MAX_FAILURE_BYTES)
                    .ok_or(ProtocolError("malformed failure text"))?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
        };
        self.system.scan = ProcessScan {
            processes: decimal(processes)?,
            readable: decimal(readable)?,
            inaccessible: decimal(inaccessible)?,
            vanished: decimal(vanished)?,
            failure,
        };
        Ok(())
    }

    fn entry(&mut self, line: &[u8]) -> Result<(), ProtocolError> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES {
            return Err(ProtocolError("too many processes in response"));
        }
        let fields = fields(line, 5)?;
        let [_, inode, pid, name, exe] = fields.as_slice() else {
            return Err(ProtocolError("malformed process line"));
        };
        let inode: u64 = decimal(inode)?;
        let pid: u32 = decimal(pid)?;
        if inode == 0 || pid == 0 {
            return Err(ProtocolError("invalid inode or PID"));
        }
        let name = name
            .strip_prefix(b"N")
            .and_then(unhex)
            .filter(|b| b.len() <= MAX_NAME_BYTES)
            .ok_or(ProtocolError("malformed process name"))?;
        let exe = match exe.split_first() {
            Some((b'U', [])) => Executable::Unknown,
            Some((&kind @ (b'F' | b'D'), rest)) => {
                let path = unhex(rest)
                    .filter(|b| !b.is_empty() && b.len() <= MAX_PATH_BYTES)
                    .ok_or(ProtocolError("malformed executable path"))?;
                Executable::Path {
                    path: Arc::from(String::from_utf8_lossy(&path).as_ref()),
                    deleted: kind == b'D',
                }
            }
            _ => return Err(ProtocolError("malformed executable field")),
        };
        self.system
            .by_inode
            .entry(inode)
            .or_default()
            .push(Process {
                pid,
                name: String::from_utf8_lossy(&name).into_owned(),
                exe,
            });
        Ok(())
    }

    fn end(&mut self, line: &[u8]) -> Result<(), ProtocolError> {
        let fields = fields(line, 4)?;
        let [version, kind, seq, count] = fields.as_slice() else {
            return Err(ProtocolError("malformed response end"));
        };
        if *version != VERSION.as_bytes() || *kind != b"END" {
            return Err(ProtocolError("unexpected line in response"));
        }
        if decimal::<u64>(seq)? != self.sequence {
            return Err(ProtocolError("response out of sequence"));
        }
        if decimal::<usize>(count)? != self.entries {
            return Err(ProtocolError("response incomplete"));
        }
        Ok(())
    }
}

/// Splits a line at single spaces into exactly `n` non-empty fields.
fn fields(line: &[u8], n: usize) -> Result<Vec<&[u8]>, ProtocolError> {
    let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    if fields.len() != n || fields.iter().any(|f| f.is_empty()) {
        return Err(ProtocolError("wrong number of fields"));
    }
    Ok(fields)
}

/// A decimal number: ASCII digits only (no sign, no spaces), within the type's range.
fn decimal<T: std::str::FromStr>(field: &[u8]) -> Result<T, ProtocolError> {
    if field.is_empty() || field.len() > 20 || !field.iter().all(u8::is_ascii_digit) {
        return Err(ProtocolError("malformed number"));
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(ProtocolError("number out of range"))
}

fn hex_number(field: &[u8]) -> Option<u64> {
    if !field.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(field).ok()?, 16).ok()
}

/// Lowercase hex encoding.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(&digit) = DIGITS.get(usize::from(nibble)) {
                out.push(char::from(digit));
            }
        }
    }
    out
}

/// Strict lowercase hex decoding; `None` for odd length or other characters.
fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let value = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some(value(*high)? << 4 | value(*low)?))
        .collect()
}

/// `text` cut to at most `max` bytes at a character boundary.
fn truncated(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn process(pid: u32, name: &str, exe: Executable) -> Process {
        Process {
            pid,
            name: name.into(),
            exe,
        }
    }

    fn sample() -> SystemProcesses {
        let mut by_inode = HashMap::new();
        by_inode.insert(
            42,
            vec![
                process(
                    7,
                    "sshd",
                    Executable::Path {
                        path: "/usr/sbin/sshd".into(),
                        deleted: false,
                    },
                ),
                process(9, "", Executable::Unknown),
            ],
        );
        by_inode.insert(
            5,
            vec![process(
                1234,
                "a b\nEND \u{fffd}",
                Executable::Path {
                    path: "/tmp/x y\n (deleted)".into(),
                    deleted: true,
                },
            )],
        );
        SystemProcesses {
            by_inode,
            scan: ProcessScan {
                processes: 438,
                readable: 430,
                inaccessible: 3,
                vanished: 5,
                failure: Some("cannot read socket tables (tcp6: x)\n".into()),
            },
        }
    }

    fn decode(sequence: u64, bytes: &[u8]) -> Result<Option<SystemProcesses>, ProtocolError> {
        let mut decoder = FrameDecoder::new(sequence);
        let mut result = Ok(None);
        for line in bytes
            .strip_suffix(b"\n")
            .unwrap_or(bytes)
            .split(|&b| b == b'\n')
        {
            result = decoder.push_line(line);
            if !matches!(result, Ok(None)) {
                break;
            }
        }
        result
    }

    #[test]
    fn frames_round_trip_with_arbitrary_names_and_paths() {
        let system = sample();
        let bytes = encode_frame(3, &system);
        // Untrusted text never appears raw: one line per entry plus begin and end.
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 5);
        assert_eq!(decode(3, &bytes), Ok(Some(system)));
    }

    #[test]
    fn empty_frame_round_trips() {
        let system = SystemProcesses::default();
        assert_eq!(decode(1, &encode_frame(1, &system)), Ok(Some(system)));
    }

    #[test]
    fn decoder_waits_for_the_end_line() {
        let bytes = encode_frame(1, &sample());
        let mut decoder = FrameDecoder::new(1);
        let lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
        assert_eq!(decoder.push_line(lines[0]), Ok(None));
        assert_eq!(decoder.push_line(lines[1]), Ok(None));
    }

    #[test]
    fn wrong_sequence_or_version_is_rejected() {
        let bytes = encode_frame(2, &sample());
        assert!(decode(3, &bytes).is_err());
        let text = String::from_utf8(bytes).unwrap().replace("SWH1", "SWH2");
        assert!(decode(2, text.as_bytes()).is_err());
    }

    #[test]
    fn malformed_lines_are_rejected() {
        let begin = "SWH1 BEGIN 1 1 1 0 0 -";
        for bad in [
            "P 5 7 N61 U extra",
            "P 5 7 N61",
            "P 0 7 N61 U",
            "P 5 0 N61 U",
            "P 5 -7 N61 U",
            "P 5 7 N6 U",
            "P 5 7 N6G U",
            "P 5 7 NAB U",
            "P 5 7 61 U",
            "P 5 7 N61 X",
            "P 5 7 N61 F",
            "P 5 7 N61 Uz",
            "P 5  7 N61 U",
            "P 99999999999999999999999 7 N61 U",
            "SWH1 END 1 5",
            "SWH1 END 2 0",
            "garbage",
        ] {
            let frame = format!("{begin}\n{bad}\nSWH1 END 1 1\n");
            assert!(decode(1, frame.as_bytes()).is_err(), "{bad}");
        }
        for bad_begin in [
            "SWH1 BEGIN 1 1 1 0 0",
            "SWH1 BEGIN 1 1 1 0 0 Fzz",
            "SWH1 BEGIN 1 1 1 0 0 x",
            "SWH1 START 1 1 1 0 0 -",
        ] {
            assert!(decode(1, format!("{bad_begin}\nSWH1 END 1 0\n").as_bytes()).is_err());
        }
    }

    #[test]
    fn limits_are_enforced() {
        let mut decoder = FrameDecoder::new(1);
        assert!(decoder.push_line(&vec![b'P'; MAX_LINE_BYTES + 1]).is_err());

        let long_name = format!("P 5 7 N{} U", "61".repeat(MAX_NAME_BYTES + 1));
        let frame = format!("SWH1 BEGIN 1 1 1 0 0 -\n{long_name}\nSWH1 END 1 1\n");
        assert!(decode(1, frame.as_bytes()).is_err());

        let mut decoder = FrameDecoder::new(1);
        decoder.push_line(b"SWH1 BEGIN 1 1 1 0 0 -").unwrap();
        let mut result = Ok(None);
        for _ in 0..=MAX_ENTRIES {
            result = decoder.push_line(b"P 5 7 N61 U");
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(ProtocolError("too many processes in response")));
    }

    #[test]
    fn oversized_strings_are_truncated_by_the_encoder() {
        let mut system = SystemProcesses::default();
        let path: String = "é".repeat(MAX_PATH_BYTES);
        system.by_inode.insert(
            1,
            vec![process(
                2,
                &"n".repeat(100),
                Executable::Path {
                    path: path.as_str().into(),
                    deleted: false,
                },
            )],
        );
        let decoded = decode(1, &encode_frame(1, &system)).unwrap().unwrap();
        let p = &decoded.by_inode[&1][0];
        assert_eq!(p.name.len(), MAX_NAME_BYTES);
        let Executable::Path { path: got, .. } = &p.exe else {
            panic!("path expected")
        };
        assert!(got.len() <= MAX_PATH_BYTES && path.starts_with(got.as_ref()));
    }

    #[test]
    fn duplicate_pids_for_an_inode_are_merged() {
        let frame = "SWH1 BEGIN 1 1 1 0 0 -\nP 5 7 N61 U\nP 5 7 N61 U\nSWH1 END 1 2\n";
        let decoded = decode(1, frame.as_bytes()).unwrap().unwrap();
        assert_eq!(decoded.by_inode[&5].len(), 1);
    }

    #[test]
    fn ready_round_trips_and_is_parsed_from_status() {
        let ready = Ready {
            uid: 65534,
            capabilities: HELPER_CAPABILITIES,
        };
        let line = encode_ready(ready);
        assert_eq!(line, "SWH1 READY 65534 0000000000080004\n");
        assert_eq!(parse_ready(line.trim_end().as_bytes()), Ok(ready));
        for bad in [
            "SWH1 READY 65534 80004",
            "SWH1 READY x 0000000000080004",
            "SWH1 HELLO 1 0000000000080004",
            "SWH1 READY 1 000000000008000G",
        ] {
            assert!(parse_ready(bad.as_bytes()).is_err(), "{bad}");
        }
        let status = "Name:\tsilentwire-help\nUid:\t0\t65534\t65534\t65534\n\
                      CapInh:\t0000000000080004\nCapEff:\t0000000000080004\n";
        assert_eq!(ready_from_status(status), Some(ready));
        assert_eq!(ready_from_status("Uid:\t1\t1\t1\t1\n"), None);
    }
}
