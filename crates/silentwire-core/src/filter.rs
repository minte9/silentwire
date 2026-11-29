//! Connection filtering (FR-002).
//!
//! A [`FilterKey`] is built once per socket (lower-cased search text and the fields the
//! checkboxes filter on). A [`Filter`] holds the user's choices; [`Filter::matches`]
//! is a cheap pure check, so filtering can be re-run immediately whenever the user
//! changes a filter or a new snapshot arrives.

use std::net::IpAddr;

use crate::model::{IpFamily, Owner, Processes, Protocol, Socket, State};
use crate::text::{display_name, fold_case, strip_invisible};

/// State groups offered by the state filter; one per label the user sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateCategory {
    /// ESTAB.
    Established,
    /// LISTEN.
    Listen,
    /// TIME-WAIT.
    TimeWait,
    /// UNCONN (unconnected UDP, closed TCP).
    Unconnected,
    /// SYN-SENT.
    SynSent,
    /// SYN-RECV (including new request sockets).
    SynRecv,
    /// FIN-WAIT-1.
    FinWait1,
    /// FIN-WAIT-2.
    FinWait2,
    /// CLOSE-WAIT.
    CloseWait,
    /// LAST-ACK.
    LastAck,
    /// CLOSING.
    Closing,
    /// Unrecognised state codes.
    Other,
}

impl StateCategory {
    /// All categories, in the order shown to the user.
    pub const ALL: [StateCategory; 12] = [
        StateCategory::Established,
        StateCategory::Listen,
        StateCategory::TimeWait,
        StateCategory::Unconnected,
        StateCategory::SynSent,
        StateCategory::SynRecv,
        StateCategory::FinWait1,
        StateCategory::FinWait2,
        StateCategory::CloseWait,
        StateCategory::LastAck,
        StateCategory::Closing,
        StateCategory::Other,
    ];

    /// The category of a socket state.
    pub fn of(state: State) -> StateCategory {
        match state {
            State::Established => StateCategory::Established,
            State::Listen => StateCategory::Listen,
            State::TimeWait => StateCategory::TimeWait,
            State::Close => StateCategory::Unconnected,
            State::SynSent => StateCategory::SynSent,
            State::SynRecv | State::NewSynRecv => StateCategory::SynRecv,
            State::FinWait1 => StateCategory::FinWait1,
            State::FinWait2 => StateCategory::FinWait2,
            State::CloseWait => StateCategory::CloseWait,
            State::LastAck => StateCategory::LastAck,
            State::Closing => StateCategory::Closing,
            State::Unknown(_) => StateCategory::Other,
        }
    }

    /// Label as shown in the state column (`other` for unrecognised codes).
    pub fn label(self) -> &'static str {
        match self {
            StateCategory::Established => "ESTAB",
            StateCategory::Listen => "LISTEN",
            StateCategory::TimeWait => "TIME-WAIT",
            StateCategory::Unconnected => "UNCONN",
            StateCategory::SynSent => "SYN-SENT",
            StateCategory::SynRecv => "SYN-RECV",
            StateCategory::FinWait1 => "FIN-WAIT-1",
            StateCategory::FinWait2 => "FIN-WAIT-2",
            StateCategory::CloseWait => "CLOSE-WAIT",
            StateCategory::LastAck => "LAST-ACK",
            StateCategory::Closing => "CLOSING",
            StateCategory::Other => "other",
        }
    }

    /// Position in [`StateCategory::ALL`]; exhaustive, so a new category cannot be
    /// mapped to another category's slot by accident.
    fn index(self) -> usize {
        match self {
            StateCategory::Established => 0,
            StateCategory::Listen => 1,
            StateCategory::TimeWait => 2,
            StateCategory::Unconnected => 3,
            StateCategory::SynSent => 4,
            StateCategory::SynRecv => 5,
            StateCategory::FinWait1 => 6,
            StateCategory::FinWait2 => 7,
            StateCategory::CloseWait => 8,
            StateCategory::LastAck => 9,
            StateCategory::Closing => 10,
            StateCategory::Other => 11,
        }
    }
}

/// The values of one socket that filters look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterKey {
    protocol: Protocol,
    family: IpFamily,
    state: StateCategory,
    loopback: bool,
    /// `true` if detection produced at least one finding (FR-003).
    flagged: bool,
    /// Case-folded search text, values separated by newlines (see
    /// [`FilterKey::from_socket`]).
    text: String,
}

impl FilterKey {
    /// Builds the key for a socket. Searchable values: process names and PIDs, user
    /// name and UID, local and remote address with port.
    ///
    /// Each name is included in three forms, so a search finds it however the user
    /// types it: as reported by the system, as displayed (escaped, see
    /// [`display_name`]), and with invisible characters removed. Each process is also
    /// included as displayed in the table, `name (pid)`.
    pub fn from_socket(socket: &Socket) -> FilterKey {
        let mut parts: Vec<String> = Vec::new();
        let name_forms = |parts: &mut Vec<String>, name: &str| {
            parts.push(name.to_string());
            parts.push(display_name(name));
            parts.push(strip_invisible(name));
        };
        if let Processes::Observed(list) = &socket.processes {
            for process in list {
                name_forms(&mut parts, &process.name);
                parts.push(process.pid.to_string());
                parts.push(format!("{} ({})", display_name(&process.name), process.pid));
            }
        }
        if let Owner::Known { uid, username } = &socket.owner {
            if let Some(name) = username {
                name_forms(&mut parts, name);
            }
            parts.push(uid.to_string());
        }
        parts.push(socket.local.to_string());
        if let Some(remote) = socket.remote {
            parts.push(remote.to_string());
        }
        FilterKey {
            protocol: socket.protocol,
            family: socket.family,
            state: StateCategory::of(socket.state),
            loopback: is_loopback(socket.local.ip()),
            flagged: !socket.findings.is_empty(),
            text: fold_case(&parts.join("\n")),
        }
    }
}

/// Loopback, including IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1`).
fn is_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// The user's filter choices. The default matches every connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Show TCP sockets.
    pub tcp: bool,
    /// Show UDP sockets.
    pub udp: bool,
    /// Show IPv4 sockets.
    pub ipv4: bool,
    /// Show IPv6 sockets.
    pub ipv6: bool,
    /// Show loopback connections.
    pub show_loopback: bool,
    /// Show only connections with detection findings (FR-003).
    pub flagged_only: bool,
    states: [bool; StateCategory::ALL.len()],
    search: String,
}

impl Default for Filter {
    fn default() -> Self {
        Filter {
            tcp: true,
            udp: true,
            ipv4: true,
            ipv6: true,
            show_loopback: true,
            flagged_only: false,
            states: [true; StateCategory::ALL.len()],
            search: String::new(),
        }
    }
}

impl Filter {
    /// Whether sockets in this state category are shown.
    pub fn state_shown(&self, category: StateCategory) -> bool {
        self.states.get(category.index()).copied().unwrap_or(true)
    }

    /// Shows or hides a state category.
    pub fn set_state_shown(&mut self, category: StateCategory, shown: bool) {
        if let Some(slot) = self.states.get_mut(category.index()) {
            *slot = shown;
        }
    }

    /// Number of state categories shown.
    pub fn states_shown(&self) -> usize {
        self.states.iter().filter(|&&s| s).count()
    }

    /// Sets the free-text search. Matching ignores case and surrounding spaces; an
    /// empty search matches everything.
    pub fn set_search(&mut self, text: &str) {
        self.search = fold_case(text.trim());
    }

    /// `true` if this filter hides nothing.
    pub fn is_default(&self) -> bool {
        *self == Filter::default()
    }

    /// Whether a socket passes every filter (AND).
    pub fn matches(&self, key: &FilterKey) -> bool {
        let protocol = match key.protocol {
            Protocol::Tcp => self.tcp,
            Protocol::Udp => self.udp,
        };
        let family = match key.family {
            IpFamily::V4 => self.ipv4,
            IpFamily::V6 => self.ipv6,
        };
        protocol
            && family
            && self.state_shown(key.state)
            && (self.show_loopback || !key.loopback)
            && (!self.flagged_only || key.flagged)
            && (self.search.is_empty() || key.text.contains(&self.search))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Process;

    fn socket(protocol: Protocol, family: IpFamily, local: &str, state: State) -> Socket {
        Socket {
            protocol,
            family,
            local: local.parse().unwrap(),
            remote: Some("198.51.100.7:8443".parse().unwrap()),
            state,
            owner: Owner::Known {
                uid: 1001,
                username: Some("Catalin".into()),
            },
            inode: Some(1),
            processes: Processes::Observed(vec![Process {
                pid: 9475,
                name: "Chrome".into(),
                std_streams: Default::default(),
                exe_file: None,
                exe: crate::model::Executable::Unknown,
            }]),
            findings: vec![],
        }
    }

    fn tcp4(local: &str) -> FilterKey {
        FilterKey::from_socket(&socket(
            Protocol::Tcp,
            IpFamily::V4,
            local,
            State::Established,
        ))
    }

    #[test]
    fn default_filter_matches_everything() {
        let filter = Filter::default();
        assert!(filter.is_default());
        for state in [State::Listen, State::TimeWait, State::Unknown(99)] {
            for (protocol, family, local) in [
                (Protocol::Tcp, IpFamily::V4, "127.0.0.1:1"),
                (Protocol::Udp, IpFamily::V6, "[::1]:1"),
            ] {
                assert!(filter.matches(&FilterKey::from_socket(&socket(
                    protocol, family, local, state
                ))));
            }
        }
    }

    #[test]
    fn protocol_and_ip_version_filters() {
        let udp6 = FilterKey::from_socket(&socket(
            Protocol::Udp,
            IpFamily::V6,
            "[2001:db8::1]:53",
            State::Close,
        ));
        let filter = Filter {
            udp: false,
            ..Filter::default()
        };
        assert!(!filter.matches(&udp6));
        assert!(filter.matches(&tcp4("192.0.2.1:1")));
        let mut filter = Filter {
            ipv6: false,
            ..Filter::default()
        };
        assert!(!filter.matches(&udp6));
        filter.ipv4 = false;
        assert!(!filter.matches(&tcp4("192.0.2.1:1")));
    }

    #[test]
    fn state_filter_covers_every_state() {
        for (state, category) in [
            (State::Established, StateCategory::Established),
            (State::Listen, StateCategory::Listen),
            (State::TimeWait, StateCategory::TimeWait),
            (State::Close, StateCategory::Unconnected),
            (State::SynSent, StateCategory::SynSent),
            (State::SynRecv, StateCategory::SynRecv),
            (State::NewSynRecv, StateCategory::SynRecv),
            (State::FinWait1, StateCategory::FinWait1),
            (State::FinWait2, StateCategory::FinWait2),
            (State::CloseWait, StateCategory::CloseWait),
            (State::LastAck, StateCategory::LastAck),
            (State::Closing, StateCategory::Closing),
            (State::Unknown(42), StateCategory::Other),
        ] {
            let key =
                FilterKey::from_socket(&socket(Protocol::Tcp, IpFamily::V4, "192.0.2.1:1", state));
            let mut filter = Filter::default();
            filter.set_state_shown(category, false);
            assert!(!filter.matches(&key), "{state:?}");
            assert_eq!(filter.states_shown(), 11);
            filter.set_state_shown(category, true);
            assert!(filter.matches(&key), "{state:?}");
        }
    }

    #[test]
    fn state_labels_match_the_state_column_for_every_state() {
        for code in 1..=12u8 {
            let state = State::from_code(code);
            assert_eq!(StateCategory::of(state).label(), state.label(), "{state:?}");
        }
        assert_eq!(StateCategory::of(State::Unknown(99)), StateCategory::Other);
    }

    #[test]
    fn state_indices_follow_the_display_order() {
        for (i, category) in StateCategory::ALL.iter().enumerate() {
            assert_eq!(category.index(), i, "{category:?}");
        }
    }

    #[test]
    fn loopback_filter_includes_ipv4_ipv6_and_mapped_loopback() {
        let filter = Filter {
            show_loopback: false,
            ..Filter::default()
        };
        for local in ["127.0.0.1:631", "127.0.0.53:53"] {
            assert!(!filter.matches(&tcp4(local)), "{local}");
        }
        for local in ["[::1]:631", "[::ffff:127.0.0.1]:631"] {
            let key =
                FilterKey::from_socket(&socket(Protocol::Tcp, IpFamily::V6, local, State::Listen));
            assert!(!filter.matches(&key), "{local}");
        }
        assert!(filter.matches(&tcp4("192.0.2.1:1")));
    }

    #[test]
    fn search_covers_every_listed_field_case_insensitively() {
        let key = tcp4("192.0.2.10:44321");
        for text in [
            "chrom",
            "CHROME",
            "9475",
            "catalin",
            "CATA",
            "1001",
            "192.0.2.",
            ":44321",
            "198.51.100.7",
            ":8443",
            "chrome (9475)",
            "  chrome  ",
        ] {
            let mut filter = Filter::default();
            filter.set_search(text);
            assert!(filter.matches(&key), "{text:?} should match");
        }
        for text in ["firefox", "1002", "10.0.0.1", ":8080", "chrome (1)"] {
            let mut filter = Filter::default();
            filter.set_search(text);
            assert!(!filter.matches(&key), "{text:?} should not match");
        }
    }

    #[test]
    fn empty_or_whitespace_search_matches_everything() {
        let mut filter = Filter::default();
        filter.set_search("   ");
        assert!(filter.is_default());
        assert!(filter.matches(&tcp4("192.0.2.1:1")));
    }

    #[test]
    fn non_ascii_names_are_matched_case_insensitively() {
        let mut s = socket(Protocol::Tcp, IpFamily::V4, "192.0.2.1:1", State::Listen);
        s.processes = Processes::Observed(vec![Process {
            pid: 5,
            name: "Ελληνικά".into(),
            std_streams: Default::default(),
            exe_file: None,
            exe: crate::model::Executable::Unknown,
        }]);
        let mut filter = Filter::default();
        filter.set_search("ελλην");
        assert!(filter.matches(&FilterKey::from_socket(&s)));
    }

    #[test]
    fn unknown_owner_and_process_are_not_searchable_values() {
        let mut s = socket(Protocol::Tcp, IpFamily::V4, "192.0.2.1:1", State::TimeWait);
        s.owner = Owner::Unknown;
        s.processes = Processes::NotAttributable;
        let key = FilterKey::from_socket(&s);
        let mut filter = Filter::default();
        filter.set_search("1001");
        assert!(!filter.matches(&key));
        filter.set_search("192.0.2.1");
        assert!(filter.matches(&key));
    }

    #[test]
    fn filters_combine_with_and() {
        let mut filter = Filter::default();
        filter.set_search("chrome");
        filter.show_loopback = false;
        assert!(filter.matches(&tcp4("192.0.2.1:1")));
        assert!(!filter.matches(&tcp4("127.0.0.1:1")));
        filter.tcp = false;
        assert!(!filter.matches(&tcp4("192.0.2.1:1")));
    }

    fn named(name: &str) -> FilterKey {
        let mut s = socket(Protocol::Tcp, IpFamily::V4, "192.0.2.1:1", State::Listen);
        s.processes = Processes::Observed(vec![Process {
            pid: 77,
            name: name.into(),
            std_streams: Default::default(),
            exe_file: None,
            exe: crate::model::Executable::Unknown,
        }]);
        FilterKey::from_socket(&s)
    }

    fn finds(key: &FilterKey, search: &str) -> bool {
        let mut filter = Filter::default();
        filter.set_search(search);
        filter.matches(key)
    }

    #[test]
    fn names_with_hidden_characters_are_found_by_plain_and_displayed_text() {
        let key = named("cur\u{200B}l");
        assert!(finds(&key, "curl"), "invisible character removed");
        assert!(finds(&key, "cur\\u{200b}l"), "as displayed");
        let key = named("a\\b");
        assert!(finds(&key, "a\\b"));
        assert!(finds(&key, "a\\\\b"), "as displayed");
        let key = named("x,y");
        assert!(finds(&key, "x,y"));
        assert!(finds(&key, "x\\u{2c}y"), "as displayed");
        let key = named("sshd ");
        assert!(finds(&key, "sshd"));
        assert!(finds(&key, "sshd\\u{20}"), "as displayed");
    }

    #[test]
    fn upper_case_greek_search_matches_regardless_of_final_sigma() {
        let key = named("ΟΔΥΣΣΕΑΣ");
        assert!(finds(&key, "ΟΔΥΣ"));
        assert!(finds(&key, "οδυσ"));
    }

    #[test]
    fn flagged_only_shows_connections_with_findings() {
        let plain = tcp4("192.0.2.1:1");
        let mut s = socket(Protocol::Tcp, IpFamily::V4, "192.0.2.1:2", State::Listen);
        s.findings = vec![crate::model::Finding {
            rule: crate::model::Rule::Det003,
            severity: crate::model::Severity::Info,
            explanation: "x".into(),
        }];
        let flagged = FilterKey::from_socket(&s);
        let mut filter = Filter::default();
        assert!(filter.matches(&plain) && filter.matches(&flagged));
        filter.flagged_only = true;
        assert!(!filter.is_default());
        assert!(!filter.matches(&plain));
        assert!(filter.matches(&flagged));
        filter.tcp = false;
        assert!(!filter.matches(&flagged), "combined with AND");
    }
}
