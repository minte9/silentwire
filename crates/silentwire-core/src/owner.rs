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
    use crate::testutil::TempDir;
    use std::fs::File;
    use std::path::Path;
    use std::time::Duration;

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

    fn set_mtime(path: &Path, mtime: SystemTime) {
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    #[test]
    fn unchanged_file_is_not_reread_and_changed_file_is() {
        let dir = TempDir::new();
        let path = dir.path().join("passwd");
        let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        fs::write(&path, "aaa:x:1:1::/:/bin/sh\n").unwrap();
        set_mtime(&path, mtime);
        let mut users = UserDirectory::new(path.clone());
        users.refresh();
        assert_eq!(users.username(1).as_deref(), Some("aaa"));

        // Same length and same mtime: refresh must keep the cached content.
        fs::write(&path, "bbb:x:1:1::/:/bin/sh\n").unwrap();
        set_mtime(&path, mtime);
        users.refresh();
        assert_eq!(users.username(1).as_deref(), Some("aaa"));

        // A new mtime triggers a re-read.
        set_mtime(&path, mtime + Duration::from_secs(1));
        users.refresh();
        assert_eq!(users.username(1).as_deref(), Some("bbb"));

        // A size change alone also triggers a re-read.
        fs::write(&path, "cccc:x:1:1::/:/bin/sh\n").unwrap();
        set_mtime(&path, mtime + Duration::from_secs(1));
        users.refresh();
        assert_eq!(users.username(1).as_deref(), Some("cccc"));
    }

    #[test]
    fn missing_file_leaves_all_usernames_unresolved() {
        let dir = TempDir::new();
        let path = dir.path().join("passwd");
        fs::write(&path, "a:x:1:1::/:/bin/sh\n").unwrap();
        let mut users = UserDirectory::new(path.clone());
        users.refresh();
        assert_eq!(users.username(1).as_deref(), Some("a"));
        fs::remove_file(&path).unwrap();
        users.refresh();
        assert_eq!(users.username(1), None);
    }

    #[test]
    fn non_utf8_bytes_do_not_prevent_parsing() {
        let dir = TempDir::new();
        let path = dir.path().join("passwd");
        fs::write(&path, b"caf\xe9:x:3:3::/:/bin/sh\nok:x:4:4::/:/bin/sh\n").unwrap();
        let mut users = UserDirectory::new(path);
        users.refresh();
        assert_eq!(users.username(3).as_deref(), Some("caf\u{FFFD}"));
        assert_eq!(users.username(4).as_deref(), Some("ok"));
    }
}
