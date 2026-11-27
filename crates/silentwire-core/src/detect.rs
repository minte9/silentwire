//! Suspicious activity detection (FR-003).
//!
//! Pure rules over a complete snapshot, run on the collector thread after process
//! attribution. Each rule adds [`Finding`]s to the affected sockets. Detection never
//! changes anything on the system. Findings are hints for review, not verdicts.
//!
//! Explanations contain raw values (process names, paths) and must be escaped by
//! display layers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{
    Executable, Finding, Process, Processes, Protocol, Rule, Severity, Snapshot, Socket, State,
};

/// DET-001: temporary directories (the directory itself and everything below it).
pub const TEMP_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// DET-004: remote ports considered common.
pub const COMMON_PORTS: [u16; 11] = [22, 53, 80, 443, 853, 993, 995, 465, 587, 123, 5353];

/// DET-005: a process with established connections to more than this many distinct
/// remote addresses is flagged.
pub const MANY_REMOTES_THRESHOLD: usize = 50;

/// Runs every rule and stores the findings in each socket (most severe first).
pub fn detect(snapshot: &mut Snapshot) {
    let remotes = distinct_remotes_per_process(&snapshot.sockets);
    for socket in &mut snapshot.sockets {
        let mut findings = Vec::new();
        if let Processes::Observed(list) = &socket.processes {
            for process in list {
                findings.extend(det001_temp_dir(process));
                findings.extend(det002_deleted(process));
                if socket.state == State::Established
                    && let Some(count) = remotes.get(&process.pid)
                {
                    findings.extend(det005_many_remotes(process, *count));
                }
            }
        }
        findings.extend(det003_listens_everywhere(socket));
        findings.extend(det004_uncommon_public_port(socket));
        findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
        socket.findings = findings;
    }
}

fn process_label(process: &Process) -> String {
    format!("Process `{}` (PID {})", process.name, process.pid)
}

/// Returns the temporary directory containing `path`, if any.
fn temp_dir_of(path: &str) -> Option<&'static str> {
    TEMP_DIRS.into_iter().find(|dir| {
        path.strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// DET-001 (Warning): executable in a temporary directory.
pub fn det001_temp_dir(process: &Process) -> Option<Finding> {
    let Executable::Path { path, .. } = &process.exe else {
        return None;
    };
    temp_dir_of(path).map(|_| Finding {
        rule: Rule::Det001,
        severity: Severity::Warning,
        explanation: format!(
            "{} runs from `{path}`. Programs in temporary directories are a common sign \
             of downloaded or dropped code.",
            process_label(process)
        ),
    })
}

/// DET-002 (Warning): executable deleted while running.
pub fn det002_deleted(process: &Process) -> Option<Finding> {
    match &process.exe {
        Executable::Path {
            path,
            deleted: true,
        } => Some(Finding {
            rule: Rule::Det002,
            severity: Severity::Warning,
            explanation: format!(
                "{} is running from a file that no longer exists on disk (`{path} (deleted)`).",
                process_label(process)
            ),
        }),
        _ => None,
    }
}

/// DET-003 (Info): TCP listener on all interfaces.
pub fn det003_listens_everywhere(socket: &Socket) -> Option<Finding> {
    if socket.protocol != Protocol::Tcp
        || socket.state != State::Listen
        || !socket.local.ip().is_unspecified()
    {
        return None;
    }
    let who = match &socket.processes {
        Processes::Observed(list) => list
            .first()
            .map_or_else(|| "A program".to_string(), process_label),
        _ => "A program".to_string(),
    };
    Some(Finding {
        rule: Rule::Det003,
        severity: Severity::Info,
        explanation: format!(
            "{who} listens on port {} on all network interfaces. It may be reachable from \
             other machines on the network, unless a firewall blocks it.",
            socket.local.port()
        ),
    })
}

/// DET-004 (Info): established connection to a public address on an uncommon port.
pub fn det004_uncommon_public_port(socket: &Socket) -> Option<Finding> {
    let remote = socket.remote?;
    if socket.state != State::Established
        || !is_public(remote.ip())
        || COMMON_PORTS.contains(&remote.port())
    {
        return None;
    }
    let who = match &socket.processes {
        Processes::Observed(list) => list
            .first()
            .map_or_else(|| "A process".to_string(), process_label),
        _ => "A process".to_string(),
    };
    Some(Finding {
        rule: Rule::Det004,
        severity: Severity::Info,
        explanation: format!(
            "{who} is connected to {} on port {}, which is not a commonly used service port.",
            remote.ip().to_canonical(),
            remote.port()
        ),
    })
}

/// DET-005 (Warning): a process connected to more than the threshold of distinct
/// remote addresses.
pub fn det005_many_remotes(process: &Process, distinct_remotes: usize) -> Option<Finding> {
    (distinct_remotes > MANY_REMOTES_THRESHOLD).then(|| Finding {
        rule: Rule::Det005,
        severity: Severity::Warning,
        explanation: format!(
            "{} is connected to {distinct_remotes} different remote addresses.",
            process_label(process)
        ),
    })
}

/// Number of distinct remote IP addresses of established connections, per PID of the
/// observed processes. IPv4-mapped addresses count as their IPv4 address.
fn distinct_remotes_per_process(sockets: &[Socket]) -> HashMap<u32, usize> {
    let mut per_pid: HashMap<u32, HashSet<IpAddr>> = HashMap::new();
    for socket in sockets {
        let (State::Established, Some(remote), Processes::Observed(list)) =
            (socket.state, socket.remote, &socket.processes)
        else {
            continue;
        };
        for process in list {
            per_pid
                .entry(process.pid)
                .or_default()
                .insert(remote.ip().to_canonical());
        }
    }
    per_pid
        .into_iter()
        .map(|(pid, ips)| (pid, ips.len()))
        .collect()
}

/// `true` unless the address is loopback, private, link-local, shared (CGNAT),
/// multicast or unspecified (FR-003). IPv4-mapped addresses are judged as IPv4.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (b & 0xC0) == 64; // 100.64.0.0/10
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || shared
        || ip.is_multicast()
        || ip.is_unspecified())
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    let unique_local = (first & 0xFE00) == 0xFC00; // fc00::/7
    let link_local = (first & 0xFFC0) == 0xFE80; // fe80::/10
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || unique_local || link_local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{IpFamily, Owner, ProcessScan};

    fn proc_with(pid: u32, exe: Executable) -> Process {
        Process {
            pid,
            name: "x".into(),
            exe,
        }
    }

    fn path(p: &str, deleted: bool) -> Executable {
        Executable::Path {
            path: p.into(),
            deleted,
        }
    }

    fn sock(
        protocol: Protocol,
        state: State,
        local: &str,
        remote: Option<&str>,
        processes: Processes,
    ) -> Socket {
        let local: std::net::SocketAddr = local.parse().unwrap();
        Socket {
            protocol,
            family: if local.is_ipv4() {
                IpFamily::V4
            } else {
                IpFamily::V6
            },
            local,
            remote: remote.map(|r| r.parse().unwrap()),
            state,
            owner: Owner::Known {
                uid: 1000,
                username: Some("alice".into()),
            },
            inode: Some(1),
            processes,
            findings: vec![],
        }
    }

    #[test]
    fn det001_matches_temp_directories_only() {
        for p in ["/tmp/x", "/tmp/a/b/x", "/var/tmp/x", "/dev/shm/x"] {
            assert!(
                det001_temp_dir(&proc_with(1, path(p, false))).is_some(),
                "{p}"
            );
        }
        for p in [
            "/tmpfoo/x",
            "/var/tmpx/y",
            "/usr/bin/tmp",
            "/home/a/tmp/x",
            "tmp/x",
            "/tmp",
        ] {
            assert!(
                det001_temp_dir(&proc_with(1, path(p, false))).is_none(),
                "{p}"
            );
        }
        assert!(det001_temp_dir(&proc_with(1, Executable::Unknown)).is_none());
    }

    #[test]
    fn det001_explanation() {
        let f = det001_temp_dir(&Process {
            pid: 1234,
            name: "x".into(),
            exe: path("/tmp/x", false),
        })
        .unwrap();
        assert_eq!(f.rule, Rule::Det001);
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(
            f.explanation,
            "Process `x` (PID 1234) runs from `/tmp/x`. Programs in temporary directories \
             are a common sign of downloaded or dropped code."
        );
    }

    #[test]
    fn det002_deleted_executables() {
        let f = det002_deleted(&proc_with(7, path("/usr/bin/x", true))).unwrap();
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(
            f.explanation,
            "Process `x` (PID 7) is running from a file that no longer exists on disk \
             (`/usr/bin/x (deleted)`)."
        );
        assert!(det002_deleted(&proc_with(7, path("/memfd:payload", true))).is_some());
        assert!(det002_deleted(&proc_with(7, path("/usr/bin/x", false))).is_none());
        assert!(det002_deleted(&proc_with(7, Executable::Unknown)).is_none());
    }

    #[test]
    fn det003_tcp_listeners_on_all_interfaces_only() {
        let listen = |local: &str| {
            sock(
                Protocol::Tcp,
                State::Listen,
                local,
                None,
                Processes::Unobserved,
            )
        };
        assert!(det003_listens_everywhere(&listen("0.0.0.0:8080")).is_some());
        assert!(det003_listens_everywhere(&listen("[::]:8080")).is_some());
        assert!(det003_listens_everywhere(&listen("127.0.0.1:8080")).is_none());
        assert!(det003_listens_everywhere(&listen("192.0.2.1:8080")).is_none());
        let udp = sock(
            Protocol::Udp,
            State::Close,
            "0.0.0.0:5353",
            None,
            Processes::Unobserved,
        );
        assert!(det003_listens_everywhere(&udp).is_none());
        let f = det003_listens_everywhere(&listen("0.0.0.0:8080")).unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(
            f.explanation,
            "A program listens on port 8080 on all network interfaces. It may be reachable \
             from other machines on the network, unless a firewall blocks it."
        );
    }

    #[test]
    fn non_public_ranges_including_both_ends() {
        for ip in [
            "127.0.0.1",
            "127.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::",
            "fdff:ffff::1",
            "fe80::",
            "febf:ffff::1",
            "ff02::1",
            "::ffff:192.168.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must not be public");
        }
        for ip in [
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "203.0.113.5",
            "2001:db8::1",
            "2a00::1",
            "fec0::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be public");
        }
    }

    #[test]
    fn det004_uncommon_ports_on_public_addresses() {
        let est = |remote: &str| {
            sock(
                Protocol::Tcp,
                State::Established,
                "192.0.2.10:40000",
                Some(remote),
                Processes::Unobserved,
            )
        };
        let f = det004_uncommon_public_port(&est("203.0.113.5:4444")).unwrap();
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(
            f.explanation,
            "A process is connected to 203.0.113.5 on port 4444, which is not a commonly \
             used service port."
        );
        for port in COMMON_PORTS {
            assert!(det004_uncommon_public_port(&est(&format!("203.0.113.5:{port}"))).is_none());
        }
        assert!(
            det004_uncommon_public_port(&est("172.21.0.6:8083")).is_none(),
            "Docker"
        );
        assert!(
            det004_uncommon_public_port(&est("192.168.0.178:8009")).is_none(),
            "LAN"
        );
        assert!(det004_uncommon_public_port(&est("[::ffff:203.0.113.5]:4444")).is_some());
        let mut listening = est("203.0.113.5:4444");
        listening.state = State::TimeWait;
        assert!(det004_uncommon_public_port(&listening).is_none());
    }

    #[test]
    fn det005_threshold_is_more_than_fifty() {
        let p = proc_with(9, Executable::Unknown);
        assert!(det005_many_remotes(&p, 50).is_none());
        let f = det005_many_remotes(&p, 51).unwrap();
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(
            f.explanation,
            "Process `x` (PID 9) is connected to 51 different remote addresses."
        );
    }

    fn snapshot(sockets: Vec<Socket>) -> Snapshot {
        Snapshot {
            sockets,
            sources: vec![],
            process_scan: ProcessScan::default(),
        }
    }

    #[test]
    fn detect_counts_distinct_remotes_per_process_over_established_sockets() {
        let p = proc_with(42, Executable::Unknown);
        let mut sockets: Vec<Socket> = (0..51)
            .map(|i| {
                sock(
                    Protocol::Tcp,
                    State::Established,
                    &format!("192.0.2.10:{}", 40000 + i),
                    Some(&format!("198.51.100.{}:443", i + 1)),
                    Processes::Observed(vec![p.clone()]),
                )
            })
            .collect();
        // A duplicate remote and a non-established socket do not add addresses.
        sockets.push(sock(
            Protocol::Tcp,
            State::Established,
            "192.0.2.10:39999",
            Some("198.51.100.1:443"),
            Processes::Observed(vec![p.clone()]),
        ));
        let mut snap = snapshot(sockets);
        detect(&mut snap);
        assert!(snap.sockets.iter().all(|s| {
            s.findings.iter().any(|f| {
                f.rule == Rule::Det005 && f.explanation.contains("51 different remote addresses")
            })
        }));

        // With only 50 distinct addresses nothing is flagged.
        // Drop the first socket and the duplicate: 50 distinct addresses remain.
        let mut snap = snapshot(snap.sockets.into_iter().skip(1).take(50).collect());
        detect(&mut snap);
        assert!(snap.sockets.iter().all(|s| s.findings.is_empty()));
    }

    #[test]
    fn unknown_processes_are_never_flagged_by_process_rules() {
        for processes in [Processes::Unobserved, Processes::NotAttributable] {
            let mut snap = snapshot(vec![sock(
                Protocol::Tcp,
                State::Established,
                "192.0.2.10:40000",
                Some("198.51.100.7:443"),
                processes,
            )]);
            detect(&mut snap);
            assert!(snap.sockets[0].findings.is_empty());
        }
    }

    #[test]
    fn findings_are_ordered_most_severe_first() {
        let p = proc_with(5, path("/tmp/x", false));
        let mut snap = snapshot(vec![sock(
            Protocol::Tcp,
            State::Established,
            "192.0.2.10:40000",
            Some("203.0.113.5:4444"),
            Processes::Observed(vec![p]),
        )]);
        detect(&mut snap);
        let severities: Vec<Severity> = snap.sockets[0]
            .findings
            .iter()
            .map(|f| f.severity)
            .collect();
        assert_eq!(severities, vec![Severity::Warning, Severity::Info]);
    }
}
