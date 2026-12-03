//! Pipe protocol between the window and the privileged helper (FR-004, ADR-0007 §4).
//!
//! Text lines terminated by `\n`. Strings chosen by other programs (process names,
//! executable paths, failure texts) are hex-encoded, so no byte sequence can break
//! the framing.
//!
//! - Helper → window, once at start: `SWH3 READY <uid> <capeff>` (effective UID and
//!   effective capability mask in hex, from `/proc/self/status`).
//! - Window → helper, once per refresh: `S`.
//! - Helper → window, per request:
//!   - `SWH3 BEGIN <seq> <processes> <readable> <inaccessible> <vanished> <failure>`,
//!     where `<failure>` is `-` or `F<hex>`;
//!   - per process holding a network socket:
//!     `P <inode> <pid> N<hex name> <exe> <file> <std>`, where `<exe>` is `U`
//!     (unknown), `F<hex path>` or `D<hex path>` (deleted), `<file>` is the executable
//!     file's identity, `I<dev>:<ino>` in decimal, or `U` (unknown), and `<std>` is one
//!     digit `0`–`7`: the standard streams holding the socket (bit 0 stdin, 1 stdout,
//!     2 stderr; DET-006);
//!   - `SWH3 END <seq> <number of P lines>`.
//!
//! The window treats everything it receives as untrusted: [`FrameDecoder`] enforces
//! the line, entry and byte limits below and rejects anything malformed. Error
//! messages never contain received data.

use std::fmt;
use std::sync::Arc;

use crate::model::{Executable, FileId, Process, ProcessScan, StdStreams, SystemProcesses};

/// Protocol name and version, the first word of every helper control line.
pub const VERSION: &str = "SWH3";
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

/// The user and group ID the helper runs as: `nobody`/`nogroup`, numeric so no name
/// lookup runs as root (ADR-0007 §3).
pub const HELPER_ID: u32 = 65534;

/// Exit code of the helper: its own `/proc/self/status` cannot be read.
pub const EXIT_IDENTITY_UNKNOWN: i32 = 4;
/// Exit code of the wrapper: the helper program is missing (the start chain is
/// broken). Distinct from pkexec's 126 (dismissed) and 127 (not authorized).
pub const EXIT_INSTALL_INCOMPLETE: i32 = 70;
/// Exit code of the helper: a step of its privilege drop failed.
pub const EXIT_DROP_FAILED: i32 = 71;
/// Exit code of the helper: after the drop, its identity is not exactly the expected
/// one ([`check_helper_status`]).
pub const EXIT_SELF_CHECK_FAILED: i32 = 72;

/// Checks the text of the helper's `/proc/<pid>/status` against the restricted
/// identity of ADR-0007 §3: user and group IDs all [`HELPER_ID`], no supplementary
/// groups, permitted, effective and bounding sets exactly [`HELPER_CAPABILITIES`],
/// inheritable and ambient sets empty, and `no_new_privs`. Used by the helper on
/// itself after its privilege drop and by the window on the started helper, so both
/// apply the same rule. `Err` names the first field that does not match (fixed text
/// and numbers only).
pub fn check_helper_status(status: &str) -> Result<(), String> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
            .ok_or_else(|| format!("{name} missing"))
    };
    for name in ["Uid:", "Gid:"] {
        let ids: Vec<&str> = field(name)?.split_whitespace().collect();
        let expected = HELPER_ID.to_string();
        if ids.len() != 4 || ids.iter().any(|id| *id != expected) {
            return Err(format!("{name} is not {HELPER_ID} four times"));
        }
    }
    if !field("Groups:")?.is_empty() {
        return Err("has supplementary groups".into());
    }
    for (name, expected) in [
        ("CapInh:", 0),
        ("CapPrm:", HELPER_CAPABILITIES),
        ("CapEff:", HELPER_CAPABILITIES),
        ("CapBnd:", HELPER_CAPABILITIES),
        ("CapAmb:", 0),
    ] {
        let mask =
            u64::from_str_radix(field(name)?, 16).map_err(|_| format!("{name} unreadable"))?;
        if mask != expected {
            return Err(format!("{name} {mask:#x}, expected {expected:#x}"));
        }
    }
    if field("NoNewPrivs:")? != "1" {
        return Err("no_new_privs not set".into());
    }
    Ok(())
}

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

/// Room kept free in a response for the `BEGIN` and `END` lines.
const FRAME_OVERHEAD: usize = 4096;

/// One response, with newlines (see [`write_frame`]).
pub fn encode_frame(sequence: u64, system: &SystemProcesses) -> Vec<u8> {
    let mut out = Vec::new();
    // Writing to a Vec cannot fail.
    let _ = write_frame(&mut out, sequence, system);
    out
}

/// Writes one response line by line, without building it in memory. Entries are
/// sorted by inode and PID, so equal input gives equal output. Over-long strings are
/// cut at a character boundary. The response always stays within the receiver's
/// limits ([`MAX_ENTRIES`], [`MAX_FRAME_BYTES`]): entries beyond them are left out and
/// the cut is reported in the failure text, so the window gets partial data and a
/// warning instead of a rejected response.
pub fn write_frame(
    out: &mut impl std::io::Write,
    sequence: u64,
    system: &SystemProcesses,
) -> std::io::Result<()> {
    let mut inodes: Vec<&u64> = system.by_inode.keys().collect();
    inodes.sort();
    let entries = || {
        inodes.iter().flat_map(|inode| {
            system
                .by_inode
                .get(*inode)
                .into_iter()
                .flatten()
                .map(move |process| (**inode, process))
        })
    };

    // First pass: how many entries fit.
    let total = entries().count();
    let mut allowed = 0usize;
    let mut bytes = FRAME_OVERHEAD;
    for (inode, process) in entries() {
        let len = entry_line(inode, process).len();
        if allowed == MAX_ENTRIES || bytes + len > MAX_FRAME_BYTES {
            break;
        }
        bytes += len;
        allowed += 1;
    }

    let scan = &system.scan;
    let mut failure = scan.failure.clone();
    if allowed < total {
        let cut = format!("response limited to {allowed} of {total} process entries");
        failure = Some(match failure {
            Some(other) => format!("{cut}; {other}"),
            None => cut,
        });
    }
    let failure = match &failure {
        Some(text) => format!("F{}", hex(truncated(text, MAX_FAILURE_BYTES).as_bytes())),
        None => "-".to_string(),
    };
    writeln!(
        out,
        "{VERSION} BEGIN {sequence} {} {} {} {} {failure}",
        scan.processes, scan.readable, scan.inaccessible, scan.vanished
    )?;
    for (inode, process) in entries().take(allowed) {
        out.write_all(entry_line(inode, process).as_bytes())?;
    }
    writeln!(out, "{VERSION} END {sequence} {allowed}")
}

/// One `P` line, with newline.
fn entry_line(inode: u64, process: &Process) -> String {
    let exe = match &process.exe {
        Executable::Unknown => "U".to_string(),
        Executable::Path { path, deleted } => format!(
            "{}{}",
            if *deleted { 'D' } else { 'F' },
            hex(truncated(path, MAX_PATH_BYTES).as_bytes())
        ),
    };
    let name = hex(truncated(&process.name, MAX_NAME_BYTES).as_bytes());
    let file = match process.exe_file {
        Some(FileId { dev, ino }) => format!("I{dev}:{ino}"),
        None => "U".to_string(),
    };
    format!(
        "P {inode} {} N{name} {exe} {file} {}\n",
        process.pid,
        process.std_streams.bits()
    )
}

/// Decodes one response line by line, enforcing the limits.
#[derive(Debug)]
pub struct FrameDecoder {
    sequence: u64,
    begun: bool,
    finished: bool,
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
            finished: false,
            bytes: 0,
            entries: 0,
            system: SystemProcesses::default(),
        }
    }

    /// Takes the next line (without newline). Returns the decoded processes after the
    /// `END` line, `None` before it. After an error or the `END` line, every further
    /// line is an error.
    pub fn push_line(&mut self, line: &[u8]) -> Result<Option<SystemProcesses>, ProtocolError> {
        if self.finished {
            return Err(ProtocolError("data after the end of the response"));
        }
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
        self.finished = true;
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
        let fields = fields(line, 7)?;
        let [_, inode, pid, name, exe, file, std] = fields.as_slice() else {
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
        let exe_file = match *file {
            b"U" => None,
            [b'I', rest @ ..] => {
                let mut parts = rest.splitn(2, |&b| b == b':');
                let (Some(dev), Some(ino)) = (parts.next(), parts.next()) else {
                    return Err(ProtocolError("malformed file identity"));
                };
                Some(FileId {
                    dev: decimal(dev)?,
                    ino: decimal(ino)?,
                })
            }
            _ => return Err(ProtocolError("malformed file identity")),
        };
        let std_streams = match *std {
            [digit @ b'0'..=b'7'] => StdStreams::from_bits(digit - b'0'),
            _ => None,
        }
        .ok_or(ProtocolError("malformed standard streams"))?;
        self.system
            .by_inode
            .entry(inode)
            .or_default()
            .push(Process {
                pid,
                name: String::from_utf8_lossy(&name).into_owned(),
                exe,
                exe_file,
                std_streams,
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
            std_streams: Default::default(),
            exe,
            exe_file: Some(FileId {
                dev: 2049,
                ino: u64::MAX,
            }),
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
                Process {
                    exe_file: Some(FileId { dev: 0, ino: 1 }),
                    ..process(9, "", Executable::Unknown)
                },
                Process {
                    exe_file: None,
                    std_streams: StdStreams {
                        stdin: true,
                        stdout: false,
                        stderr: true,
                    },
                    ..process(11, "x", Executable::Unknown)
                },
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
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 6);
        assert_eq!(decode(3, &bytes), Ok(Some(system)));
    }

    #[test]
    fn every_standard_stream_combination_round_trips() {
        for bits in 0..=7u8 {
            let streams = StdStreams::from_bits(bits).unwrap();
            assert_eq!(streams.bits(), bits);
            let mut system = SystemProcesses::default();
            system.by_inode.insert(
                5,
                vec![Process {
                    std_streams: streams,
                    ..process(7, "sh", Executable::Unknown)
                }],
            );
            let bytes = encode_frame(1, &system);
            assert!(String::from_utf8_lossy(&bytes).contains(&format!(" {bits}\n")));
            assert_eq!(decode(1, &bytes), Ok(Some(system)));
        }
        assert_eq!(StdStreams::from_bits(8), None);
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
        let text = String::from_utf8(bytes).unwrap().replace("SWH3", "SWH2"); // the previous version is refused
        assert!(decode(2, text.as_bytes()).is_err());
    }

    #[test]
    fn malformed_lines_are_rejected() {
        let begin = "SWH3 BEGIN 1 1 1 0 0 -";
        for bad in [
            "P 5 7 N61 U U 0 extra",
            "P 5 7 N61 U U",
            "P 5 7 N61 U U 8",
            "P 5 7 N61 U U 9",
            "P 5 7 N61 U U 00",
            "P 5 7 N61 U U x",
            "P 5 7 N61 U U -1",
            "P 5 7 N61 U X 0",
            "P 5 7 N61 U S 0",
            "P 5 7 N61 U I 0",
            "P 5 7 N61 U I1 0",
            "P 5 7 N61 U I1: 0",
            "P 5 7 N61 U I:1 0",
            "P 5 7 N61 U I1:x 0",
            "P 5 7 N61 U I1:2:3 0",
            "P 5 7 N61 U I-1:2 0",
            "P 5 7 N61 U i1:2 0",
            "P 0 7 N61 U U 0",
            "P 5 0 N61 U U 0",
            "P 5 -7 N61 U U 0",
            "P 5 7 N6 U U 0",
            "P 5 7 N6G U U 0",
            "P 5 7 NAB U U 0",
            "P 5 7 61 U U 0",
            "P 5 7 N61 X U 0",
            "P 5 7 N61 F U 0",
            "P 5 7 N61 Uz U 0",
            "P 5  7 N61 U U 0",
            "P 99999999999999999999999 7 N61 U U 0",
            "SWH3 END 1 5",
            "SWH3 END 2 0",
            "garbage",
        ] {
            let frame = format!("{begin}\n{bad}\nSWH3 END 1 1\n");
            assert!(decode(1, frame.as_bytes()).is_err(), "{bad}");
        }
        for bad_begin in [
            "SWH3 BEGIN 1 1 1 0 0",
            "SWH3 BEGIN 1 1 1 0 0 Fzz",
            "SWH3 BEGIN 1 1 1 0 0 x",
            "SWH3 START 1 1 1 0 0 -",
        ] {
            assert!(decode(1, format!("{bad_begin}\nSWH3 END 1 0\n").as_bytes()).is_err());
        }
    }

    #[test]
    fn limits_are_enforced() {
        let mut decoder = FrameDecoder::new(1);
        assert!(decoder.push_line(&vec![b'P'; MAX_LINE_BYTES + 1]).is_err());

        let long_name = format!("P 5 7 N{} U U 0", "61".repeat(MAX_NAME_BYTES + 1));
        let frame = format!("SWH3 BEGIN 1 1 1 0 0 -\n{long_name}\nSWH3 END 1 1\n");
        assert!(decode(1, frame.as_bytes()).is_err());

        let mut decoder = FrameDecoder::new(1);
        decoder.push_line(b"SWH3 BEGIN 1 1 1 0 0 -").unwrap();
        let mut result = Ok(None);
        for _ in 0..=MAX_ENTRIES {
            result = decoder.push_line(b"P 5 7 N61 U U 0");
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
        let frame = "SWH3 BEGIN 1 1 1 0 0 -\nP 5 7 N61 U I1:2 0\nP 5 7 N61 U U 0\nSWH3 END 1 2\n";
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
        assert_eq!(line, "SWH3 READY 65534 0000000000080004\n");
        assert_eq!(parse_ready(line.trim_end().as_bytes()), Ok(ready));
        for bad in [
            "SWH3 READY 65534 80004",
            "SWH3 READY x 0000000000080004",
            "SWH3 HELLO 1 0000000000080004",
            "SWH3 READY 1 000000000008000G",
        ] {
            assert!(parse_ready(bad.as_bytes()).is_err(), "{bad}");
        }
        let status = "Name:\tsilentwire-help\nUid:\t0\t65534\t65534\t65534\n\
                      CapInh:\t0000000000080004\nCapEff:\t0000000000080004\n";
        assert_eq!(ready_from_status(status), Some(ready));
        assert_eq!(ready_from_status("Uid:\t1\t1\t1\t1\n"), None);
    }

    #[test]
    fn encoder_stays_within_the_entry_limit_and_reports_the_cut() {
        let mut system = SystemProcesses::default();
        let many: Vec<Process> = (1..=(MAX_ENTRIES as u32 + 5))
            .map(|pid| process(pid, "w", Executable::Unknown))
            .collect();
        system.by_inode.insert(9, many);
        let decoded = decode(1, &encode_frame(1, &system)).unwrap().unwrap();
        assert_eq!(decoded.by_inode[&9].len(), MAX_ENTRIES);
        let failure = decoded.scan.failure.unwrap();
        assert!(
            failure.starts_with(&format!(
                "response limited to {MAX_ENTRIES} of {} process entries",
                MAX_ENTRIES + 5
            )),
            "{failure}"
        );
    }

    #[test]
    fn encoder_stays_within_the_byte_limit() {
        // Long paths reach the byte limit long before the entry limit.
        let path: String = "/".to_string() + &"p".repeat(4000);
        let mut system = SystemProcesses::default();
        let many: Vec<Process> = (1..=5000)
            .map(|pid| {
                process(
                    pid,
                    "w",
                    Executable::Path {
                        path: path.as_str().into(),
                        deleted: false,
                    },
                )
            })
            .collect();
        system.by_inode.insert(9, many);
        let bytes = encode_frame(1, &system);
        assert!(bytes.len() <= MAX_FRAME_BYTES);
        let decoded = decode(1, &bytes).unwrap().unwrap();
        assert!(decoded.by_inode[&9].len() < 5000);
        assert!(
            decoded
                .scan
                .failure
                .unwrap()
                .starts_with("response limited to")
        );
    }

    #[test]
    fn decoder_rejects_oversized_responses_and_data_after_the_end() {
        let mut decoder = FrameDecoder::new(1);
        decoder.push_line(b"SWH3 BEGIN 1 1 1 0 0 -").unwrap();
        let line = format!("P 5 7 N61 F{} U 0", "61".repeat(MAX_PATH_BYTES));
        let mut result = Ok(None);
        for _ in 0..(MAX_FRAME_BYTES / line.len() + 2) {
            result = decoder.push_line(line.as_bytes());
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(ProtocolError("response too large")));

        let mut decoder = FrameDecoder::new(1);
        decoder.push_line(b"SWH3 BEGIN 1 1 1 0 0 -").unwrap();
        assert!(decoder.push_line(b"SWH3 END 1 0").unwrap().is_some());
        assert!(decoder.push_line(b"SWH3 END 1 0").is_err());
    }

    const HELPER_STATUS: &str = "Name:\tsilentwire-help\nUid:\t65534\t65534\t65534\t65534\n\
        Gid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000080004\nCapEff:\t0000000000080004\nCapBnd:\t0000000000080004\n\
        CapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";

    #[test]
    fn helper_status_must_match_the_restricted_identity_exactly() {
        assert_eq!(check_helper_status(HELPER_STATUS), Ok(()));
        for (from, to) in [
            ("Uid:\t65534\t65534", "Uid:\t0\t65534"),
            (
                "Uid:\t65534\t65534\t65534\t65534",
                "Uid:\t65534\t65534\t65534\t0",
            ),
            (
                "Uid:\t65534\t65534\t65534\t65534",
                "Uid:\t65534\t65534\t65534",
            ),
            (
                "Uid:\t65534\t65534\t65534\t65534",
                "Uid:\t1001\t1001\t1001\t1001",
            ),
            (
                "Gid:\t65534\t65534\t65534\t65534",
                "Gid:\t65534\t0\t65534\t65534",
            ),
            ("Groups:\t", "Groups:\t0"),
            ("CapInh:\t0000000000000000", "CapInh:\t0000000000080004"),
            ("CapPrm:\t0000000000080004", "CapPrm:\t0000000000080005"),
            ("CapEff:\t0000000000080004", "CapEff:\t0000000000000000"),
            ("CapEff:\t0000000000080004", "CapEff:\t0000000000280004"),
            ("CapBnd:\t0000000000080004", "CapBnd:\t000001ffffffffff"),
            // Capabilities 38 to 40, unknown to older libraries, must be gone too.
            ("CapBnd:\t0000000000080004", "CapBnd:\t0000004000080004"),
            ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000080004"),
            ("CapAmb:\t0000000000000000", "CapAmb:\tzz"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("NoNewPrivs:\t1\n", ""),
            ("Groups:\t\n", ""),
        ] {
            let status = HELPER_STATUS.replacen(from, to, 1);
            assert_ne!(status, HELPER_STATUS, "test case does not apply: {from:?}");
            assert!(check_helper_status(&status).is_err(), "{to:?}");
        }
    }
}
