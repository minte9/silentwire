//! Descriptions of known processes (FR-005).
//!
//! A fixed, built-in list of common Ubuntu programs. A process is recognised by its
//! name (`comm`); the description counts as verified only when its executable path
//! matches one of the entry's expected paths too, because any program can choose its
//! own name, and only when the process shares SilentWire's mount namespace, because
//! in another namespace (a container, or one a user created) the same path can name
//! a different file. The list is data in the program: no files, no network (D8).

use std::sync::Arc;

use crate::model::{Executable, MountNamespace, Process};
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
    /// Name and executable path match, in SilentWire's mount namespace.
    Verified {
        /// The matching entry.
        entry: &'static KnownProcess,
        /// The file was replaced or removed while the process runs.
        deleted: bool,
    },
    /// The name matches, but the executable path or the mount namespace is not
    /// readable.
    NameOnly(&'static KnownProcess),
    /// Name and path match, but the process runs in another mount namespace, where
    /// the path can name a different file.
    OtherNamespace(&'static KnownProcess),
    /// The name matches, but the executable runs from somewhere else.
    UnexpectedPath {
        /// The entry whose name matched.
        entry: &'static KnownProcess,
        /// The actual executable path (untrusted).
        path: Arc<str>,
    },
}

/// Recognises `process`, or `None` if its name is not in the list.
pub fn recognize(process: &Process) -> Option<Recognition> {
    let entry = KNOWN_PROCESSES.iter().find(|k| k.name == process.name)?;
    Some(match &process.exe {
        Executable::Unknown => Recognition::NameOnly(entry),
        Executable::Path { path, deleted } => {
            if !entry.paths.iter().any(|p| path_matches(p, path)) {
                Recognition::UnexpectedPath {
                    entry,
                    path: Arc::clone(path),
                }
            } else {
                match process.mount_ns {
                    MountNamespace::Same => Recognition::Verified {
                        entry,
                        deleted: *deleted,
                    },
                    MountNamespace::Other => Recognition::OtherNamespace(entry),
                    MountNamespace::Unknown => Recognition::NameOnly(entry),
                }
            }
        }
    })
}

/// Hover text for a recognition, ready for display: the actual path is escaped and
/// shortened; everything else is constant text.
pub fn explanation(recognition: &Recognition) -> String {
    match *recognition {
        Recognition::Verified { entry, deleted } => {
            let mut text = format!("{}: {}", entry.name, entry.description);
            if deleted {
                text.push_str(
                    " Note: its program file was replaced or removed while it runs, \
                     usually by an update; restarting it uses the current file.",
                );
            }
            text
        }
        Recognition::NameOnly(entry) => format!(
            "{} (identified by name only, not verified): {}",
            entry.name, entry.description
        ),
        Recognition::OtherNamespace(entry) => format!(
            "{} (runs in a separate container or namespace, not verified): {}",
            entry.name, entry.description
        ),
        Recognition::UnexpectedPath { entry, ref path } => {
            let expected: Vec<String> = entry.paths.iter().map(|p| format!("`{p}`")).collect();
            format!(
                "{}: unexpected location {} (expected {}). This can be a separate \
                 installation or a program using a familiar name.",
                entry.name,
                quoted_path(path),
                expected.join(" or ")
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
        paths: &["/usr/bin/dockerd"],
        description: "Docker engine: runs containers and downloads images from registries.",
    },
    KnownProcess {
        name: "docker-proxy",
        paths: &["/usr/bin/docker-proxy", "/usr/libexec/docker/docker-proxy"],
        description: "Forwards a published container port; one listener per published \
            port.",
    },
    KnownProcess {
        name: "containerd",
        paths: &["/usr/bin/containerd"],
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
        paths: FIREFOX,
        description: "Firefox's network process: Firefox makes its web connections from \
            here.",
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

    fn process(name: &str, exe: Executable) -> Process {
        Process {
            pid: 1,
            name: name.into(),
            mount_ns: MountNamespace::Same,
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

    #[test]
    fn name_and_path_match_is_verified() {
        let p = process("avahi-daemon", at("/usr/sbin/avahi-daemon", false));
        let r = recognize(&p).unwrap();
        assert_eq!(
            r,
            Recognition::Verified {
                entry: entry("avahi-daemon"),
                deleted: false
            }
        );
        let text = explanation(&r);
        assert!(text.starts_with("avahi-daemon: Local network discovery"));
        assert!(!text.contains("Note:"));
    }

    #[test]
    fn deleted_but_matching_path_is_verified_with_note() {
        let p = process("sshd", at("/usr/sbin/sshd", true));
        let r = recognize(&p).unwrap();
        assert!(matches!(r, Recognition::Verified { deleted: true, .. }));
        assert!(explanation(&r).contains("replaced or removed while it runs"));
    }

    #[test]
    fn unreadable_path_is_name_only() {
        let p = process("cupsd", Executable::Unknown);
        let r = recognize(&p).unwrap();
        assert_eq!(r, Recognition::NameOnly(entry("cupsd")));
        assert!(explanation(&r).starts_with("cupsd (identified by name only, not verified): "));
    }

    #[test]
    fn other_path_is_unexpected_and_shows_no_description() {
        let p = process("sshd", at("/tmp/x", false));
        let r = recognize(&p).unwrap();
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
    fn unexpected_path_is_escaped_and_shortened() {
        let long = format!("/tmp/{}\u{1b}[2J`x", "a".repeat(400));
        let p = process("sshd", at(&long, false));
        let text = explanation(&recognize(&p).unwrap());
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains('…'));
        assert!(text.len() < 600);
        // Backticks in the path cannot close the quotation early.
        let p = process("sshd", at("/tmp/a` (expected `/usr/sbin/sshd", false));
        let text = explanation(&recognize(&p).unwrap());
        assert!(text.contains("/tmp/a\\u{60} (expected \\u{60}/usr/sbin/sshd`"));
    }

    #[test]
    fn matching_path_in_another_namespace_is_not_verified() {
        let p = Process {
            mount_ns: MountNamespace::Other,
            ..process("sshd", at("/usr/sbin/sshd", false))
        };
        let r = recognize(&p).unwrap();
        assert_eq!(r, Recognition::OtherNamespace(entry("sshd")));
        assert!(explanation(&r).starts_with(
            "sshd (runs in a separate container or namespace, not verified): OpenSSH"
        ));

        let p = Process {
            mount_ns: MountNamespace::Unknown,
            ..process("sshd", at("/usr/sbin/sshd", false))
        };
        assert_eq!(recognize(&p), Some(Recognition::NameOnly(entry("sshd"))));

        // A wrong path stays a warning in any namespace.
        let p = Process {
            mount_ns: MountNamespace::Other,
            ..process("sshd", at("/tmp/x", false))
        };
        assert!(matches!(
            recognize(&p),
            Some(Recognition::UnexpectedPath { .. })
        ));
    }

    #[test]
    fn unlisted_and_differently_cased_names_are_not_recognised() {
        assert_eq!(recognize(&process("my-tool", Executable::Unknown)), None);
        assert_eq!(recognize(&process("SSHD", Executable::Unknown)), None);
        assert_eq!(recognize(&process("sshd ", Executable::Unknown)), None);
    }

    #[test]
    fn both_lib_layouts_and_snap_revisions_match() {
        for path in [
            "/lib/systemd/systemd-resolved",
            "/usr/lib/systemd/systemd-resolved",
        ] {
            let p = process("systemd-resolve", at(path, false));
            assert!(matches!(recognize(&p), Some(Recognition::Verified { .. })));
        }
        let p = process(
            "firefox",
            at("/snap/firefox/4793/usr/lib/firefox/firefox", false),
        );
        assert!(matches!(recognize(&p), Some(Recognition::Verified { .. })));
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
