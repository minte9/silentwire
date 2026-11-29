//! Descriptions of known processes (FR-005).
//!
//! A fixed, built-in list of common Ubuntu programs. A process is recognised by its
//! name (`comm`). Its description counts as verified only when, in addition, its
//! executable path matches one of the entry's expected paths and the running file is
//! the very file found at that path on this system (same device and inode, D66).
//! Any program can choose its own name, and inside another mount namespace (a
//! container, or one a user created) the same path text can name a different file.
//! The list is data in the program; besides the processes' own data, only the
//! identity (`stat`) of matching expected files is read. No network (D8).

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

use crate::model::{Executable, FileId, Process};
use crate::text::quoted_path;

/// A program in the built-in list.
#[derive(Debug, PartialEq, Eq)]
pub struct KnownProcess {
    /// Process name as the kernel reports it (`comm`, at most 15 bytes).
    pub name: &'static str,
    /// Expected executable paths. A `*` segment matches exactly one path segment
    /// (snap revision numbers); there are no other wildcards.
    pub paths: &'static [&'static str],
    /// Plain-language description (what it does, what its typical ports mean).
    pub description: &'static str,
}

/// How a process matched the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recognition {
    /// Name and path match, and the running file is the file at that path.
    Verified(&'static KnownProcess),
    /// The name matches, but the executable path or file is not readable.
    NameOnly(&'static KnownProcess),
    /// Name and path match, but the file was replaced or removed while the process
    /// runs (usually an update), so it cannot be compared.
    Replaced(&'static KnownProcess),
    /// Name and path match, but the running file is not the file at that path on
    /// this system (for example inside a container).
    DifferentFile(&'static KnownProcess),
    /// Name and path match, but the file at that path on this system cannot be read
    /// for comparison (e.g. it no longer exists).
    NotComparable(&'static KnownProcess),
    /// The name matches, but the executable runs from somewhere else.
    UnexpectedPath {
        /// The entry whose name matched.
        entry: &'static KnownProcess,
        /// The actual executable path (untrusted).
        path: Arc<str>,
    },
}

/// Finds the identity of the file at a path, `None` if it does not exist.
type Lookup = Box<dyn Fn(&str) -> Option<FileId>>;

/// Identities of expected files on this system, looked up once per path. Create one
/// per snapshot, so that updated files are seen at the next refresh.
pub struct FileIds {
    lookup: Lookup,
    cache: HashMap<Arc<str>, Option<FileId>>,
}

impl FileIds {
    /// Looks files up with `stat` in SilentWire's own mount namespace.
    pub fn new() -> FileIds {
        FileIds::with_lookup(|path| {
            std::fs::metadata(path).ok().map(|m| FileId {
                dev: m.dev(),
                ino: m.ino(),
            })
        })
    }

    /// Uses `lookup` instead of the file system (tests).
    pub fn with_lookup(lookup: impl Fn(&str) -> Option<FileId> + 'static) -> FileIds {
        FileIds {
            lookup: Box::new(lookup),
            cache: HashMap::new(),
        }
    }

    fn get(&mut self, path: &Arc<str>) -> Option<FileId> {
        if let Some(id) = self.cache.get(path) {
            return *id;
        }
        let id = (self.lookup)(path);
        self.cache.insert(Arc::clone(path), id);
        id
    }
}

impl Default for FileIds {
    fn default() -> FileIds {
        FileIds::new()
    }
}

/// Recognises `process`, or `None` if its name is not in the list. Only a path that
/// matches an expected pattern is looked up in `files`.
pub fn recognize(process: &Process, files: &mut FileIds) -> Option<Recognition> {
    // Shared with DET-009, so the hover text and the finding always agree.
    if let Some((entry, path)) = unexpected_location(process) {
        return Some(Recognition::UnexpectedPath {
            entry,
            path: Arc::clone(path),
        });
    }
    let entry = entry_for(process)?;
    let Executable::Path { path, deleted } = &process.exe else {
        return Some(Recognition::NameOnly(entry));
    };
    let running = process.exe_file;
    if *deleted {
        // A program updated in place stays on the same file system; one deleted on
        // another (e.g. a tmpfs in a user's own namespace) is a different file.
        let other_device = match (running, files.get(path)) {
            (Some(running), Some(current)) => running.dev != current.dev,
            _ => false,
        };
        return Some(if other_device {
            Recognition::DifferentFile(entry)
        } else {
            Recognition::Replaced(entry)
        });
    }
    let Some(running) = running else {
        return Some(Recognition::NameOnly(entry));
    };
    Some(match files.get(path) {
        Some(current) if current == running => Recognition::Verified(entry),
        Some(_) => Recognition::DifferentFile(entry),
        None => Recognition::NotComparable(entry),
    })
}

/// The listed program whose name `process` has, with the process's executable path,
/// if that path is none of the program's expected paths (DET-009, the
/// [`Recognition::UnexpectedPath`] case). Compares paths only, without `stat`.
pub fn unexpected_location(process: &Process) -> Option<(&'static KnownProcess, &Arc<str>)> {
    let entry = entry_for(process)?;
    let Executable::Path { path, .. } = &process.exe else {
        return None;
    };
    (!entry.paths.iter().any(|p| path_matches(p, path))).then_some((entry, path))
}

/// The list entry for the process name (exact, case-sensitive).
fn entry_for(process: &Process) -> Option<&'static KnownProcess> {
    KNOWN_PROCESSES.iter().find(|k| k.name == process.name)
}

/// The expected paths of `entry` for display: "`/a` or `/b`" (constants, no escaping
/// needed).
pub fn expected_paths(entry: &KnownProcess) -> String {
    let quoted: Vec<String> = entry.paths.iter().map(|p| format!("`{p}`")).collect();
    quoted.join(" or ")
}

/// `true` if `path` matches an expected path of any known program. The process scan
/// reads the running file's identity only for such paths.
pub(crate) fn is_expected_path(path: &str) -> bool {
    KNOWN_PROCESSES
        .iter()
        .any(|k| k.paths.iter().any(|p| path_matches(p, path)))
}

/// Hover text for a recognition, ready for display: the actual path is escaped and
/// shortened; everything else is constant text.
pub fn explanation(recognition: &Recognition) -> String {
    let qualified = |entry: &KnownProcess, qualifier: &str| {
        format!("{} ({qualifier}): {}", entry.name, entry.description)
    };
    match *recognition {
        Recognition::Verified(entry) => format!("{}: {}", entry.name, entry.description),
        Recognition::NameOnly(entry) => qualified(entry, "identified by name only, not verified"),
        Recognition::Replaced(entry) => qualified(
            entry,
            "not verified: its program file was replaced or removed while it runs, \
             usually by an update; restarting it runs the current file",
        ),
        Recognition::NotComparable(entry) => qualified(
            entry,
            "not verified: the file at this path on this system could not be read for \
             comparison",
        ),
        Recognition::DifferentFile(entry) => qualified(
            entry,
            "not verified: it runs a different file than the one at this path on this \
             system, for example inside a container",
        ),
        Recognition::UnexpectedPath { entry, ref path } => {
            format!(
                "{}: unexpected location {} (expected {}). This can be a separate \
                 installation or a program using a familiar name.",
                entry.name,
                quoted_path(path),
                expected_paths(entry)
            )
        }
    }
}

/// `true` if `path` matches `pattern` segment by segment; a `*` segment matches one
/// non-empty segment other than `.` and `..`.
fn path_matches(pattern: &str, path: &str) -> bool {
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) => {
                let ok = if p == "*" {
                    !s.is_empty() && s != "." && s != ".."
                } else {
                    p == s
                };
                if !ok {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

const FIREFOX: &[&str] = &[
    "/usr/lib/firefox/firefox",
    "/snap/firefox/*/usr/lib/firefox/firefox",
];

/// The built-in list (M8 plan §4).
pub const KNOWN_PROCESSES: &[KnownProcess] = &[
    KnownProcess {
        name: "systemd",
        paths: &["/lib/systemd/systemd", "/usr/lib/systemd/systemd"],
        description: "Service manager. Holds listening sockets for socket-activated services \
            and starts the service on the first connection.",
    },
    KnownProcess {
        name: "avahi-daemon",
        paths: &["/usr/sbin/avahi-daemon"],
        description: "Local network discovery (mDNS/DNS-SD, like Apple Bonjour): resolves \
            .local names and finds printers, scanners and media devices. UDP 5353 is the mDNS \
            port; a random UDP port carries its own queries.",
    },
    KnownProcess {
        name: "systemd-resolve",
        paths: &[
            "/lib/systemd/systemd-resolved",
            "/usr/lib/systemd/systemd-resolved",
        ],
        description: "Local DNS resolver. Programs send name lookups to 127.0.0.53:53; it \
            forwards them to your network's DNS servers.",
    },
    KnownProcess {
        name: "NetworkManager",
        paths: &["/usr/sbin/NetworkManager"],
        description: "Manages network connections (Wi-Fi, Ethernet, VPN). UDP 68 to 67 is \
            DHCP: obtaining or renewing this computer's IP address from the router.",
    },
    KnownProcess {
        name: "dhclient",
        paths: &["/sbin/dhclient", "/usr/sbin/dhclient"],
        description: "DHCP client: obtains this computer's IP address from the router \
            (UDP 68 and 67).",
    },
    KnownProcess {
        name: "systemd-network",
        paths: &[
            "/lib/systemd/systemd-networkd",
            "/usr/lib/systemd/systemd-networkd",
        ],
        description: "Network configuration service (mostly on servers); may run DHCP \
            (UDP 68).",
    },
    KnownProcess {
        name: "dnsmasq",
        paths: &["/usr/sbin/dnsmasq"],
        description: "Small DNS and DHCP server, usually started by NetworkManager, libvirt \
            or LXD for a hotspot or virtual machines.",
    },
    KnownProcess {
        name: "systemd-timesyn",
        paths: &[
            "/lib/systemd/systemd-timesyncd",
            "/usr/lib/systemd/systemd-timesyncd",
        ],
        description: "Keeps the clock correct using NTP time servers (UDP 123), \
            ntp.ubuntu.com by default.",
    },
    KnownProcess {
        name: "chronyd",
        paths: &["/usr/sbin/chronyd"],
        description: "Keeps the clock correct using NTP time servers (UDP 123); may also \
            listen on UDP 323 on loopback for its control tool.",
    },
    KnownProcess {
        name: "ntpd",
        paths: &["/usr/sbin/ntpd"],
        description: "Keeps the clock correct using NTP time servers (UDP 123).",
    },
    KnownProcess {
        name: "cupsd",
        paths: &["/usr/sbin/cupsd"],
        description: "Printing system. Normally listens on TCP 631 on loopback only (the \
            local printer web interface).",
    },
    KnownProcess {
        name: "cups-browsed",
        paths: &["/usr/sbin/cups-browsed"],
        description: "Finds printers shared on the local network and adds them to the \
            printing system; listens on UDP 631.",
    },
    KnownProcess {
        name: "sshd",
        paths: &["/usr/sbin/sshd"],
        description: "OpenSSH server: allows remote logins on TCP 22. Present only if \
            openssh-server is installed.",
    },
    KnownProcess {
        name: "rpcbind",
        paths: &["/sbin/rpcbind", "/usr/sbin/rpcbind"],
        description: "Maps RPC services to ports (port 111), needed for NFS file sharing.",
    },
    KnownProcess {
        name: "smbd",
        paths: &["/usr/sbin/smbd"],
        description: "Samba file and printer sharing with Windows computers (TCP 445 and \
            139).",
    },
    KnownProcess {
        name: "nmbd",
        paths: &["/usr/sbin/nmbd"],
        description: "Samba name service for Windows network browsing (UDP 137 and 138).",
    },
    KnownProcess {
        name: "snapd",
        // snapd re-executes itself from the snapd or core snap when that is newer.
        paths: &[
            "/usr/lib/snapd/snapd",
            "/snap/snapd/*/usr/lib/snapd/snapd",
            "/snap/core/*/usr/lib/snapd/snapd",
        ],
        description: "Snap package service: checks for and downloads snap updates from the \
            Snap Store over HTTPS.",
    },
    KnownProcess {
        name: "packagekitd",
        paths: &[
            "/usr/lib/packagekit/packagekitd",
            "/usr/libexec/packagekitd",
        ],
        description: "Software update backend for Ubuntu Software and Software Updater; \
            downloads package lists and updates.",
    },
    KnownProcess {
        name: "fwupd",
        paths: &["/usr/libexec/fwupd/fwupd", "/usr/lib/fwupd/fwupd"],
        description: "Firmware update service; downloads firmware information from the \
            Linux Vendor Firmware Service (LVFS).",
    },
    KnownProcess {
        name: "geoclue",
        paths: &["/usr/libexec/geoclue", "/usr/lib/geoclue-2.0/geoclue"],
        description: "Location service for applications; may contact an online Wi-Fi \
            location service.",
    },
    KnownProcess {
        name: "goa-daemon",
        paths: &[
            "/usr/libexec/goa-daemon",
            "/usr/lib/gnome-online-accounts/goa-daemon",
        ],
        description: "GNOME Online Accounts: keeps signed-in accounts (Google, Microsoft, \
            Nextcloud and others) connected.",
    },
    KnownProcess {
        name: "gnome-shell",
        paths: &["/usr/bin/gnome-shell"],
        description: "The desktop itself. Its network use comes from extensions, weather \
            and similar features.",
    },
    KnownProcess {
        name: "dockerd",
        paths: &["/usr/bin/dockerd", "/snap/docker/*/bin/dockerd"],
        description: "Docker engine: runs containers and downloads images from registries.",
    },
    KnownProcess {
        name: "docker-proxy",
        paths: &[
            "/usr/bin/docker-proxy",
            "/usr/libexec/docker/docker-proxy",
            "/snap/docker/*/bin/docker-proxy",
        ],
        description: "Forwards a published container port; one listener per published \
            port.",
    },
    KnownProcess {
        name: "containerd",
        paths: &["/usr/bin/containerd", "/snap/docker/*/bin/containerd"],
        description: "Container runtime used by Docker.",
    },
    KnownProcess {
        name: "chrome",
        paths: &[
            "/opt/google/chrome/chrome",
            "/opt/google/chrome-beta/chrome",
            "/opt/google/chrome-unstable/chrome",
            "/snap/chromium/*/usr/lib/chromium-browser/chrome",
        ],
        description: "Google Chrome or Chromium web browser. Many HTTPS connections (TCP \
            443, and UDP 443 for QUIC); UDP 5353 for finding cast devices.",
    },
    KnownProcess {
        name: "firefox",
        paths: FIREFOX,
        description: "Firefox web browser. Many HTTPS connections (TCP 443, and UDP 443 for \
            HTTP/3).",
    },
    KnownProcess {
        name: "Socket Process",
        paths: &[
            "/usr/lib/firefox/firefox",
            "/snap/firefox/*/usr/lib/firefox/firefox",
            "/usr/lib/thunderbird/thunderbird",
            "/snap/thunderbird/*/usr/lib/thunderbird/thunderbird",
        ],
        description: "Network process of Firefox or Thunderbird: the browser or mail \
            client makes its web connections from here.",
    },
    KnownProcess {
        name: "thunderbird",
        paths: &[
            "/usr/lib/thunderbird/thunderbird",
            "/snap/thunderbird/*/usr/lib/thunderbird/thunderbird",
        ],
        description: "Thunderbird mail client: mail servers (IMAP 993, SMTP 465 and 587) \
            and HTTPS.",
    },
    KnownProcess {
        name: "code",
        paths: &["/usr/share/code/code", "/snap/code/*/usr/share/code/code"],
        description: "Visual Studio Code editor; connects for extensions, updates and \
            telemetry; extensions may open local ports.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const ID: FileId = FileId { dev: 2049, ino: 7 };

    /// Every expected path "exists" as file `ID`; nothing else exists.
    fn files() -> FileIds {
        FileIds::with_lookup(|path| {
            KNOWN_PROCESSES
                .iter()
                .any(|k| k.paths.iter().any(|p| path_matches(p, path)))
                .then_some(ID)
        })
    }

    fn process(name: &str, exe: Executable) -> Process {
        Process {
            pid: 1,
            name: name.into(),
            std_streams: Default::default(),
            exe_file: Some(ID),
            exe,
        }
    }

    fn at(path: &str, deleted: bool) -> Executable {
        Executable::Path {
            path: path.into(),
            deleted,
        }
    }

    fn entry(name: &str) -> &'static KnownProcess {
        KNOWN_PROCESSES.iter().find(|k| k.name == name).unwrap()
    }

    fn recognized(p: &Process) -> Recognition {
        recognize(p, &mut files()).unwrap()
    }

    #[test]
    fn same_name_path_and_file_is_verified() {
        let r = recognized(&process(
            "avahi-daemon",
            at("/usr/sbin/avahi-daemon", false),
        ));
        assert_eq!(r, Recognition::Verified(entry("avahi-daemon")));
        assert!(explanation(&r).starts_with("avahi-daemon: Local network discovery"));
    }

    #[test]
    fn different_file_at_the_expected_path_is_not_verified() {
        // E.g. a container's own /usr/sbin/sshd, or a file from another namespace.
        let p = Process {
            exe_file: Some(FileId { dev: 2049, ino: 8 }),
            ..process("sshd", at("/usr/sbin/sshd", false))
        };
        let r = recognized(&p);
        assert_eq!(r, Recognition::DifferentFile(entry("sshd")));
        assert!(
            explanation(&r).starts_with(
                "sshd (not verified: it runs a different file than the one at this path"
            )
        );
    }

    #[test]
    fn missing_expected_file_is_not_comparable() {
        let p = process("sshd", at("/usr/sbin/sshd", false));
        let r = recognize(&p, &mut FileIds::with_lookup(|_| None)).unwrap();
        assert_eq!(r, Recognition::NotComparable(entry("sshd")));
        assert!(explanation(&r).contains("could not be read for comparison"));
    }

    #[test]
    fn replaced_program_file_is_not_verified() {
        let r = recognized(&process("sshd", at("/usr/sbin/sshd", true)));
        assert_eq!(r, Recognition::Replaced(entry("sshd")));
        assert!(explanation(&r).contains("replaced or removed while it runs"));
        // Unknown identities cannot show another device: still "replaced".
        let p = Process {
            exe_file: None,
            ..process("sshd", at("/usr/sbin/sshd", true))
        };
        assert_eq!(recognized(&p), Recognition::Replaced(entry("sshd")));
    }

    #[test]
    fn file_deleted_on_another_device_is_a_different_file() {
        let p = Process {
            exe_file: Some(FileId { dev: 45, ino: 7 }),
            ..process("sshd", at("/usr/sbin/sshd", true))
        };
        assert_eq!(recognized(&p), Recognition::DifferentFile(entry("sshd")));
    }

    #[test]
    fn expected_paths_are_recognised_for_the_scan() {
        assert!(is_expected_path("/usr/sbin/sshd"));
        assert!(is_expected_path("/snap/firefox/1/usr/lib/firefox/firefox"));
        assert!(!is_expected_path("/home/u/sshd"));
        assert!(!is_expected_path("/usr/sbin"));
    }

    #[test]
    fn unreadable_path_or_file_is_name_only() {
        let r = recognized(&process("cupsd", Executable::Unknown));
        assert_eq!(r, Recognition::NameOnly(entry("cupsd")));
        assert!(explanation(&r).starts_with("cupsd (identified by name only, not verified): "));
        let p = Process {
            exe_file: None,
            ..process("cupsd", at("/usr/sbin/cupsd", false))
        };
        assert_eq!(recognized(&p), Recognition::NameOnly(entry("cupsd")));
    }

    #[test]
    fn other_path_is_unexpected_and_shows_no_description() {
        let r = recognized(&process("sshd", at("/tmp/x", false)));
        assert_eq!(
            r,
            Recognition::UnexpectedPath {
                entry: entry("sshd"),
                path: "/tmp/x".into()
            }
        );
        let text = explanation(&r);
        assert_eq!(
            text,
            "sshd: unexpected location `/tmp/x` (expected `/usr/sbin/sshd`). This can be a \
             separate installation or a program using a familiar name."
        );
        assert!(!text.contains(entry("sshd").description));
    }

    #[test]
    fn only_matching_paths_are_looked_up_and_each_once() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let seen = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&seen);
        let mut files = FileIds::with_lookup(move |path| {
            log.borrow_mut().push(path.to_string());
            Some(ID)
        });
        for path in ["/tmp/x", "/usr/sbin/sshd", "/usr/sbin/sshd"] {
            recognize(&process("sshd", at(path, false)), &mut files);
        }
        recognize(&process("my-tool", at("/usr/bin/x", false)), &mut files);
        assert_eq!(*seen.borrow(), ["/usr/sbin/sshd"]);
    }

    #[test]
    fn unexpected_path_is_escaped_and_shortened() {
        let long = format!("/tmp/{}\u{1b}[2J`x", "a".repeat(400));
        let text = explanation(&recognized(&process("sshd", at(&long, false))));
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains('…'));
        assert!(text.len() < 600);
        // Backticks in the path cannot close the quotation early.
        let p = process("sshd", at("/tmp/a` (expected `/usr/sbin/sshd", false));
        let text = explanation(&recognized(&p));
        assert!(text.contains("/tmp/a\\u{60} (expected \\u{60}/usr/sbin/sshd`"));
    }

    #[test]
    fn unlisted_and_differently_cased_names_are_not_recognised() {
        for name in ["my-tool", "SSHD", "sshd "] {
            assert_eq!(
                recognize(&process(name, Executable::Unknown), &mut files()),
                None
            );
        }
    }

    #[test]
    fn layouts_snap_revisions_and_added_paths_match() {
        for (name, path) in [
            ("systemd-resolve", "/lib/systemd/systemd-resolved"),
            ("systemd-resolve", "/usr/lib/systemd/systemd-resolved"),
            ("firefox", "/snap/firefox/4793/usr/lib/firefox/firefox"),
            ("Socket Process", "/usr/lib/firefox/firefox"),
            ("snapd", "/usr/lib/snapd/snapd"),
            ("snapd", "/snap/snapd/21759/usr/lib/snapd/snapd"),
            ("snapd", "/snap/core/17292/usr/lib/snapd/snapd"),
            ("packagekitd", "/usr/libexec/packagekitd"),
            ("chrome", "/opt/google/chrome-beta/chrome"),
            ("chrome", "/opt/google/chrome-unstable/chrome"),
            (
                "chrome",
                "/snap/chromium/3583/usr/lib/chromium-browser/chrome",
            ),
        ] {
            let r = recognized(&process(name, at(path, false)));
            assert_eq!(r, Recognition::Verified(entry(name)), "{path}");
        }
    }

    #[test]
    fn wildcard_matches_exactly_one_real_segment() {
        let pattern = "/snap/firefox/*/usr/lib/firefox/firefox";
        assert!(path_matches(
            pattern,
            "/snap/firefox/1/usr/lib/firefox/firefox"
        ));
        assert!(!path_matches(
            pattern,
            "/snap/firefox//usr/lib/firefox/firefox"
        ));
        assert!(!path_matches(
            pattern,
            "/snap/firefox/usr/lib/firefox/firefox"
        ));
        assert!(!path_matches(
            pattern,
            "/snap/firefox/a/b/usr/lib/firefox/firefox"
        ));
        assert!(!path_matches(
            pattern,
            "/snap/firefox/../usr/lib/firefox/firefox"
        ));
        assert!(!path_matches(
            pattern,
            "/snap/firefox/./usr/lib/firefox/firefox"
        ));
        assert!(!path_matches("/usr/sbin/sshd", "/usr/sbin/sshd/x"));
        assert!(!path_matches("/usr/sbin/sshd", "/usr/sbin"));
        assert!(path_matches("/usr/sbin/sshd", "/usr/sbin/sshd"));
    }

    #[test]
    fn list_is_well_formed() {
        let mut names = std::collections::HashSet::new();
        for k in KNOWN_PROCESSES {
            assert!(names.insert(k.name), "duplicate name {}", k.name);
            assert!(
                !k.name.is_empty() && k.name.len() <= 15,
                "bad name {}",
                k.name
            );
            assert!(!k.paths.is_empty(), "{} has no path", k.name);
            for p in k.paths {
                assert!(p.starts_with('/'), "{p} is not absolute");
                assert!(!p.ends_with('/') && !p.contains("//"), "{p} is malformed");
                for segment in p.split('/').skip(1) {
                    assert!(segment != "." && segment != "..", "{p} has a dot segment");
                    assert!(
                        segment == "*" || !segment.contains('*'),
                        "{p}: `*` only as a whole segment"
                    );
                }
                assert!(!p.starts_with("/*"), "{p}: wildcard in the first segment");
            }
            assert!(!k.description.is_empty());
            assert!(!k.description.contains('\n') && !k.description.contains("  "));
        }
    }
}
