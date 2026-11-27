//! Parser for the kernel socket tables `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! This module performs no I/O. Each line after the header has the form
//!
//! ```text
//!   sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode ...
//!    0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 38471 ...
//! ```
//!
//! Addresses are hexadecimal 32-bit words printed in the kernel's native byte order
//! (one word for IPv4, four for IPv6); ports are hexadecimal in network order.
//!
//! TCP lines for kernel *timewait minisockets* have exactly 12 fields and report UID 0
//! and inode 0. They represent TIME_WAIT sockets and orphaned FIN-WAIT-2 sockets (the
//! application already closed them); they have no owner. Request sockets (SYN-RECV)
//! also have 12 fields but report the listener's UID.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::model::{IpFamily, State};

/// A socket record as read from a table, before owner resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawSocket {
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: State,
    pub uid: u32,
    pub inode: u64,
    /// `true` for kernel timewait minisockets, which have no owner.
    pub timewait: bool,
}

/// Result of parsing one table.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedTable {
    pub sockets: Vec<RawSocket>,
    /// Number of non-empty, non-header lines that could not be parsed.
    pub parse_errors: usize,
}

// Whitespace-separated field positions within a line.
const FIELD_LOCAL: usize = 1;
const FIELD_REMOTE: usize = 2;
const FIELD_STATE: usize = 3;
const FIELD_UID: usize = 7;
const FIELD_INODE: usize = 9;

/// Number of fields in a timewait-minisocket line (`get_timewait4_sock` and v6).
const TIMEWAIT_FIELD_COUNT: usize = 12;

/// Parses the full contents of one table.
///
/// The header line and blank lines are skipped. Malformed lines are skipped and
/// counted; they never abort parsing of the remaining lines.
pub(crate) fn parse_table(text: &str, family: IpFamily) -> ParsedTable {
    let mut table = ParsedTable::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("sl ") {
            continue;
        }
        match parse_line(trimmed, family) {
            Some(socket) => table.sockets.push(socket),
            None => table.parse_errors += 1,
        }
    }
    table
}

/// Parses one data line; `None` if it is malformed.
fn parse_line(line: &str, family: IpFamily) -> Option<RawSocket> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let local = parse_endpoint(fields.get(FIELD_LOCAL)?, family)?;
    let remote = parse_endpoint(fields.get(FIELD_REMOTE)?, family)?;
    let state_code = parse_hex_u8(fields.get(FIELD_STATE)?)?;
    let uid = strict_decimal(fields.get(FIELD_UID)?)?
        .parse::<u32>()
        .ok()?;
    let inode = strict_decimal(fields.get(FIELD_INODE)?)?
        .parse::<u64>()
        .ok()?;
    let state = State::from_code(state_code);
    let timewait = state == State::TimeWait
        || (state == State::FinWait2 && fields.len() == TIMEWAIT_FIELD_COUNT);

    let remote = if remote.ip().is_unspecified() && remote.port() == 0 {
        None
    } else {
        Some(remote)
    };
    Some(RawSocket {
        local,
        remote,
        state,
        uid,
        inode,
        timewait,
    })
}

/// Parses `ADDRESS:PORT` in kernel hexadecimal notation.
fn parse_endpoint(field: &str, family: IpFamily) -> Option<SocketAddr> {
    let (addr_hex, port_hex) = field.split_once(':')?;
    let ip = match family {
        IpFamily::V4 => IpAddr::V4(parse_ipv4(addr_hex)?),
        IpFamily::V6 => IpAddr::V6(parse_ipv6(addr_hex)?),
    };
    if port_hex.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(strict_hex(port_hex)?, 16).ok()?;
    Some(SocketAddr::new(ip, port))
}

/// Decodes one 8-digit hexadecimal word printed in native byte order.
fn parse_word(hex: &str) -> Option<[u8; 4]> {
    if hex.len() != 8 {
        return None;
    }
    let value = u32::from_str_radix(strict_hex(hex)?, 16).ok()?;
    Some(value.to_ne_bytes())
}

fn parse_ipv4(hex: &str) -> Option<Ipv4Addr> {
    parse_word(hex).map(Ipv4Addr::from)
}

fn parse_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (chunk, out) in hex.as_bytes().chunks(8).zip(bytes.chunks_mut(4)) {
        let word = parse_word(std::str::from_utf8(chunk).ok()?)?;
        out.copy_from_slice(&word);
    }
    Some(Ipv6Addr::from(bytes))
}

fn parse_hex_u8(hex: &str) -> Option<u8> {
    if hex.len() != 2 {
        return None;
    }
    u8::from_str_radix(strict_hex(hex)?, 16).ok()
}

/// Returns the input only if it consists solely of ASCII decimal digits.
///
/// `str::parse` alone would also accept a leading `+`.
fn strict_decimal(s: &str) -> Option<&str> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(s)
}

/// Returns the input only if it consists solely of ASCII hexadecimal digits.
///
/// `from_str_radix` alone would also accept a leading `+`.
fn strict_hex(s: &str) -> Option<&str> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    fn line(local: &str, remote: &str, state: &str, uid: &str, inode: &str) -> String {
        format!(
            "   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {inode} 1 0000000000000000 100 0 0 10 0"
        )
    }

    fn v4(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn decodes_ipv4_in_native_byte_order() {
        // These hexadecimal fixtures assume a little-endian host, as on x86_64.
        assert_eq!(parse_ipv4("0100007F"), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_ipv4("0A0200C0"), Some(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(parse_ipv4("00000000"), Some(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn decodes_ipv6_words_in_native_byte_order() {
        let cases = [
            ("00000000000000000000000001000000", "::1"),
            ("00000000000000000000000000000000", "::"),
            ("B80D0120000000000000000001000000", "2001:db8::1"),
            ("0000000000000000FFFF00000A0200C0", "::ffff:192.0.2.10"),
        ];
        for (hex, expected) in cases {
            assert_eq!(
                parse_ipv6(hex),
                Some(expected.parse().unwrap()),
                "hex {hex}"
            );
        }
    }

    #[test]
    fn decodes_ports_in_network_order() {
        assert_eq!(
            parse_endpoint("0100007F:0035", IpFamily::V4),
            Some(v4("127.0.0.1:53"))
        );
        assert_eq!(
            parse_endpoint("0100007F:FFFF", IpFamily::V4),
            Some(v4("127.0.0.1:65535"))
        );
    }

    #[test]
    fn parses_listening_tcp_socket_without_remote() {
        let text = format!(
            "{TCP_HEADER}\n{}\n",
            line("0100007F:0277", "00000000:0000", "0A", "0", "48505")
        );
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.parse_errors, 0);
        assert_eq!(
            table.sockets,
            vec![RawSocket {
                local: v4("127.0.0.1:631"),
                remote: None,
                state: State::Listen,
                uid: 0,
                inode: 48505,
                timewait: false,
            }]
        );
    }

    #[test]
    fn parses_established_socket_with_remote() {
        let text = line("0A0200C0:AD21", "076433C6:01BB", "01", "1000", "777");
        let table = parse_table(&text, IpFamily::V4);
        let socket = &table.sockets[0];
        assert_eq!(socket.local, v4("192.0.2.10:44321"));
        assert_eq!(socket.remote, Some(v4("198.51.100.7:443")));
        assert_eq!(socket.state, State::Established);
        assert_eq!(socket.uid, 1000);
    }

    #[test]
    fn unspecified_ipv6_remote_is_none() {
        let text = line(
            "00000000000000000000000001000000:0277",
            "00000000000000000000000000000000:0000",
            "0A",
            "0",
            "1",
        );
        let table = parse_table(&text, IpFamily::V6);
        assert_eq!(table.sockets[0].remote, None);
        assert_eq!(table.sockets[0].local, "[::1]:631".parse().unwrap());
    }

    #[test]
    fn remote_with_unspecified_address_but_nonzero_port_is_kept() {
        let text = line("0100007F:0035", "00000000:0035", "07", "0", "1");
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.sockets[0].remote, Some(v4("0.0.0.0:53")));
    }

    #[test]
    fn unknown_state_code_is_preserved() {
        let text = line("0100007F:0035", "00000000:0000", "1F", "0", "1");
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.parse_errors, 0);
        assert_eq!(table.sockets[0].state, State::Unknown(0x1F));
    }

    #[test]
    fn header_blank_lines_and_trailing_whitespace_are_ignored() {
        let text = format!(
            "{TCP_HEADER}   \n\n{}   \n\n",
            line("0100007F:0035", "00000000:0000", "0A", "0", "1")
        );
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.sockets.len(), 1);
        assert_eq!(table.parse_errors, 0);
    }

    #[test]
    fn empty_input_yields_empty_table() {
        assert_eq!(parse_table("", IpFamily::V4), ParsedTable::default());
        assert_eq!(
            parse_table(TCP_HEADER, IpFamily::V6),
            ParsedTable::default()
        );
    }

    #[test]
    fn malformed_lines_are_counted_and_skipped() {
        let good = line("0100007F:0035", "00000000:0000", "0A", "0", "1");
        let malformed = [
            "   0: 0100007F:0035".to_string(), // too few fields
            line("0100007G:0035", "00000000:0000", "0A", "0", "1"), // non-hex
            line("+100007F:0035", "00000000:0000", "0A", "0", "1"), // sign
            line("100007F:0035", "00000000:0000", "0A", "0", "1"), // short address
            line("0100007F:035", "00000000:0000", "0A", "0", "1"), // short port
            line("0100007F0035", "00000000:0000", "0A", "0", "1"), // no colon
            line("0100007F:0035", "00000000:0000", "A", "0", "1"), // short state
            line("0100007F:0035", "00000000:0000", "0A", "-1", "1"), // negative uid
            line("0100007F:0035", "00000000:0000", "0A", "4294967296", "1"), // uid overflow
            line(
                "0100007F:0035",
                "00000000:0000",
                "0A",
                "0",
                "18446744073709551616",
            ), // inode overflow
            line("0100007F:0035", "00000000:0000", "0A", "0", "x"), // bad inode
            line("0100007F:0035", "00000000:0000", "0A", "+5", "1"), // signed uid
            line("€€€€€€€€:0035", "00000000:0000", "0A", "0", "1"), // non-ASCII
        ];
        let mut text = good.clone();
        for bad in &malformed {
            text.push('\n');
            text.push_str(bad);
        }
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.sockets.len(), 1);
        assert_eq!(table.parse_errors, malformed.len());
    }

    #[test]
    fn ipv4_address_in_ipv6_table_is_rejected() {
        let text = line("0100007F:0035", "00000000:0000", "0A", "0", "1");
        let table = parse_table(&text, IpFamily::V6);
        assert_eq!(table.sockets.len(), 0);
        assert_eq!(table.parse_errors, 1);
    }

    #[test]
    fn non_ascii_ipv6_address_does_not_panic() {
        // 32 bytes long, but multi-byte characters straddle the 8-byte word boundaries.
        let addr = "€€€€€€€€€€00";
        assert_eq!(addr.len(), 32);
        assert_eq!(parse_ipv6(addr), None);
        let text = line(
            &format!("{addr}:0035"),
            "00000000000000000000000000000000:0000",
            "0A",
            "0",
            "1",
        );
        assert_eq!(parse_table(&text, IpFamily::V6).parse_errors, 1);
    }

    /// A kernel timewait-minisocket line (12 fields), as printed by `get_timewait4_sock`.
    fn tw_line(local: &str, remote: &str, state: &str) -> String {
        format!(
            "   7: {local} {remote} {state} 00000000:00000000 03:00000A1C 00000000     0        0 0 3 0000000000000000"
        )
    }

    #[test]
    fn timewait_minisockets_are_flagged() {
        let text = [
            tw_line("0100007F:C738", "0100007F:01BB", "06"), // TIME_WAIT
            tw_line("0100007F:C739", "0100007F:01BB", "05"), // orphaned FIN-WAIT-2
        ]
        .join("\n");
        let table = parse_table(&text, IpFamily::V4);
        assert_eq!(table.parse_errors, 0);
        assert_eq!(table.sockets.len(), 2);
        assert!(table.sockets.iter().all(|s| s.timewait));
    }

    #[test]
    fn full_sockets_and_request_sockets_are_not_timewait() {
        // Full FIN-WAIT-2 socket still held by an application (17 fields).
        let full = line("0100007F:C739", "0100007F:01BB", "05", "1000", "555");
        // Request socket (12 fields) reports the listener's UID.
        let request = "   1: 0100007F:01BB 0100007F:C73A 03 00000000:00000000 01:00000064 00000000  1000        0 0 1 0000000000000000";
        let table = parse_table(&format!("{full}\n{request}"), IpFamily::V4);
        assert_eq!(table.parse_errors, 0);
        assert_eq!(table.sockets.len(), 2);
        assert!(table.sockets.iter().all(|s| !s.timewait));
        assert_eq!(table.sockets[1].uid, 1000);
    }
}
