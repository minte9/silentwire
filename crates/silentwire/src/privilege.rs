//! Refusal to run as root (ADR-0001; CLAUDE.md: never run the entire desktop
//! application as root; D54).
//!
//! The effective user ID is read from `/proc/self/status`, so no `unsafe` system call
//! is needed.

/// Shown on standard error when started as root.
pub const ROOT_MESSAGE: &str = "SilentWire does not run as root. It is designed to run \
as your normal user account, so that the graphical application never has administrator \
rights. Start it without sudo, from the application menu or with `silentwire`.";

/// Effective UID from the text of `/proc/<pid>/status` (second value of `Uid:`).
pub fn effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// `true` if this process runs with effective UID 0. If the status cannot be read,
/// the process is not treated as root (collection would fail visibly anyway).
pub fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| effective_uid(&status))
        == Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_uid_is_the_second_uid_value() {
        let status = "Name:\tsilentwire\nUid:\t1001\t0\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\n";
        assert_eq!(
            effective_uid(status),
            Some(0),
            "setuid-root case: effective is 0"
        );
        let normal = "Uid:\t1001\t1001\t1001\t1001\n";
        assert_eq!(effective_uid(normal), Some(1001));
        assert_eq!(effective_uid("Name:\tx\n"), None);
        assert_eq!(effective_uid("Uid:\t1001\n"), None);
    }

    #[test]
    fn the_test_process_is_not_root_unless_tests_run_as_root() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let root = effective_uid(&status) == Some(0);
        assert_eq!(running_as_root(), root);
    }
}
