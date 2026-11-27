//! Username resolution from `/etc/passwd` (ADR-0006).
//!
//! Only the local password file is consulted. NSS modules are never loaded, so name
//! resolution cannot cause network traffic. UIDs not listed in the file have no
//! username; consumers display the numeric UID instead.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use crate::collect::read_bounded;

/// Upper bound on the size of the password file that will be read.
const MAX_PASSWD_BYTES: u64 = 16 * 1024 * 1024;

/// Identifies a version of the password file, to avoid re-reading unchanged files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

/// UID → username map backed by a password file, re-read only when it changes.
#[derive(Debug)]
pub(crate) struct UserDirectory {
    path: PathBuf,
    names: HashMap<u32, String>,
    stamp: Option<FileStamp>,
}

impl UserDirectory {
    pub(crate) fn new(path: PathBuf) -> Self {
        UserDirectory {
            path,
            names: HashMap::new(),
            stamp: None,
        }
    }

    /// Reloads the file if its modification time or size changed since the last load.
    ///
    /// If the file cannot be read, all usernames become unresolved until a later
    /// refresh succeeds.
    pub(crate) fn refresh(&mut self) {
        let current = fs::metadata(&self.path).ok().map(|meta| FileStamp {
            modified: meta.modified().ok(),
            len: meta.len(),
        });
        let Some(current) = current else {
            self.names.clear();
            self.stamp = None;
            return;
        };
        if self.stamp == Some(current) {
            return;
        }
        match read_bounded(&self.path, MAX_PASSWD_BYTES) {
            Ok(text) => {
                self.names = parse_passwd(&text);
                self.stamp = Some(current);
            }
            Err(_) => {
                self.names.clear();
                self.stamp = None;
            }
        }
    }

    /// Username for `uid`, or `None` if the UID is not listed.
    pub(crate) fn username(&self, uid: u32) -> Option<String> {
        self.names.get(&uid).cloned()
    }
}

/// Parses `/etc/passwd` content into a UID → username map.
///
/// Comment, blank, malformed and NIS compatibility (`+`/`-`) lines are skipped. When a
/// UID appears more than once, the first entry wins, as with `getent passwd`.
pub(crate) fn parse_passwd(text: &str) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next().unwrap_or_default();
        let _password = fields.next();
        let uid = fields.next().and_then(|uid| uid.parse::<u32>().ok());
        if name.is_empty() || name.starts_with('+') || name.starts_with('-') {
            continue;
        }
        if let Some(uid) = uid {
            names.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_standard_entries() {
        let names = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n\
             systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n\
             alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n",
        );
        assert_eq!(names.get(&0).map(String::as_str), Some("root"));
        assert_eq!(names.get(&101).map(String::as_str), Some("systemd-resolve"));
        assert_eq!(names.get(&1000).map(String::as_str), Some("alice"));
        assert_eq!(names.len(), 3);
    }

    #[test]
    fn skips_comments_blank_malformed_and_nis_lines() {
        let names = parse_passwd(
            "# comment\n\
             \n\
             nocolon\n\
             short:x\n\
             baduid:x:abc:0::/:/bin/false\n\
             negative:x:-1:0::/:/bin/false\n\
             overflow:x:4294967296:0::/:/bin/false\n\
             :x:5:0::/:/bin/false\n\
             +::::::\n\
             -bob:x:7:0::/:/bin/false\n\
             ok:x:42:0::/:/bin/false\n",
        );
        assert_eq!(names.len(), 1);
        assert_eq!(names.get(&42).map(String::as_str), Some("ok"));
    }

    #[test]
    fn first_entry_wins_for_duplicate_uid() {
        let names = parse_passwd("first:x:0:0::/:/bin/sh\nsecond:x:0:0::/:/bin/sh\n");
        assert_eq!(names.get(&0).map(String::as_str), Some("first"));
    }

    #[test]
    fn minimal_three_field_entry_is_accepted() {
        let names = parse_passwd("tiny:x:9");
        assert_eq!(names.get(&9).map(String::as_str), Some("tiny"));
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "silentwire-owner-test-{}-{name}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("passwd")
    }

    #[test]
    fn directory_reloads_only_when_file_changes() {
        let path = temp_path("reload");
        fs::write(&path, "a:x:1:1::/:/bin/sh\n").unwrap();
        let mut dir = UserDirectory::new(path.clone());
        dir.refresh();
        assert_eq!(dir.username(1).as_deref(), Some("a"));
        assert_eq!(dir.username(2), None);

        // Same size and (almost certainly) same mtime: an unchanged file is not re-read.
        let stamp = dir.stamp;
        dir.refresh();
        assert_eq!(dir.stamp, stamp);

        // Appending changes the size, so the file is re-read.
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(file, "b:x:2:2::/:/bin/sh").unwrap();
        drop(file);
        dir.refresh();
        assert_eq!(dir.username(2).as_deref(), Some("b"));

        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn missing_file_leaves_all_usernames_unresolved() {
        let path = temp_path("missing");
        fs::write(&path, "a:x:1:1::/:/bin/sh\n").unwrap();
        let mut dir = UserDirectory::new(path.clone());
        dir.refresh();
        assert_eq!(dir.username(1).as_deref(), Some("a"));
        fs::remove_file(&path).unwrap();
        dir.refresh();
        assert_eq!(dir.username(1), None);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn non_utf8_bytes_do_not_prevent_parsing() {
        let path = temp_path("nonutf8");
        fs::write(&path, b"caf\xe9:x:3:3::/:/bin/sh\nok:x:4:4::/:/bin/sh\n").unwrap();
        let mut dir = UserDirectory::new(path.clone());
        dir.refresh();
        assert_eq!(dir.username(3).as_deref(), Some("caf\u{FFFD}"));
        assert_eq!(dir.username(4).as_deref(), Some("ok"));
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
