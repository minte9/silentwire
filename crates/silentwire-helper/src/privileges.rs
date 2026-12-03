//! The helper's privilege drop (FR-004, ADR-0007 §3, D95).
//!
//! pkexec starts the helper as root. Before it reads any input, [`drop_privileges`]
//! turns it into user and group `nobody` (65534) with no supplementary groups, with
//! exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` in the permitted, effective and
//! bounding sets, empty inheritable and ambient sets, and `no_new_privs`. The caller
//! then verifies the result with `check_helper_status`.
//!
//! The bounding set is cleared up to the running kernel's `cap_last_cap`, not up to a
//! compiled-in list, so capabilities added by newer kernels are removed too. (The
//! earlier `setpriv` wrapper failed on kernels with more capabilities than its
//! `libcap-ng` knew, D95.)
//!
//! The system calls change only the calling thread (raw Linux semantics). That is the
//! whole process because the helper is single-threaded; the first step checks this.

use std::fmt;

use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, clear_ambient_capability_set,
    remove_capability_from_bounding_set, set_capabilities, set_keep_capabilities, set_no_new_privs,
    set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use silentwire_core::helper_protocol::{HELPER_CAPABILITIES, HELPER_ID};

/// The kernel's highest capability number.
const CAP_LAST_CAP: &str = "/proc/sys/kernel/cap_last_cap";

/// The step that failed and why (fixed text, numbers and system error names only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropError {
    /// The step, for example "bounding set".
    pub step: &'static str,
    /// What went wrong.
    pub detail: String,
}

impl fmt::Display for DropError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "privilege drop failed at {}: {}", self.step, self.detail)
    }
}

impl std::error::Error for DropError {}

fn fail(step: &'static str, detail: impl fmt::Display) -> DropError {
    DropError {
        step,
        detail: detail.to_string(),
    }
}

/// Runs one system call step, naming it in the error.
fn step(name: &'static str, result: rustix::io::Result<()>) -> Result<(), DropError> {
    result.map_err(|errno| fail(name, errno))
}

/// Parses `/proc/sys/kernel/cap_last_cap`. It must include both helper capabilities
/// and fit a 64-bit mask.
pub fn parse_last_cap(text: &str) -> Result<u32, DropError> {
    let last: u32 = text
        .trim()
        .parse()
        .map_err(|_| fail("capability count", "unreadable"))?;
    if !(19..=63).contains(&last) {
        return Err(fail("capability count", format!("{last} out of range")));
    }
    Ok(last)
}

/// The capabilities to remove from the bounding set: every capability from 0 to
/// `last` except the helper's two.
pub fn bounding_set_drops(last: u32) -> Vec<u32> {
    (0..=last)
        .filter(|&n| HELPER_CAPABILITIES & (1u64 << n) == 0)
        .collect()
}

/// `true` if `/proc/self/status` text says the process has exactly one thread.
pub fn single_threaded(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .map(str::trim)
        == Some("1")
}

/// Drops from root to the helper's restricted identity. Must run as root, before any
/// other thread exists and before any input is read. On error the process must exit:
/// its rights are then in an unknown intermediate state.
pub fn drop_privileges() -> Result<(), DropError> {
    let status =
        std::fs::read_to_string("/proc/self/status").map_err(|e| fail("thread check", e.kind()))?;
    if !single_threaded(&status) {
        return Err(fail("thread check", "more than one thread"));
    }
    let last = std::fs::read_to_string(CAP_LAST_CAP)
        .map_err(|e| fail("capability count", e.kind()))
        .and_then(|text| parse_last_cap(&text))?;

    // Still root with all effective capabilities: dropping from the bounding set
    // needs CAP_SETPCAP, and the user switch below clears the effective set.
    for n in bounding_set_drops(last) {
        step(
            "bounding set",
            remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(1u64 << n)),
        )?;
    }
    // Keep the permitted set across the user switch (the kernel clears it otherwise).
    step("keep capabilities", set_keep_capabilities(true))?;
    step("supplementary groups", set_thread_groups(&[]))?;
    let gid = Gid::from_raw(HELPER_ID);
    step("group ID", set_thread_res_gid(gid, gid, gid))?;
    let uid = Uid::from_raw(HELPER_ID);
    step("user ID", set_thread_res_uid(uid, uid, uid))?;
    // Reduce the permitted set to the two capabilities and make them effective. There
    // is no exec afterwards, so the inheritable and ambient sets stay empty.
    let helper = CapabilitySet::from_bits_retain(HELPER_CAPABILITIES);
    step(
        "capability sets",
        set_capabilities(
            None,
            CapabilitySets {
                effective: helper,
                permitted: helper,
                inheritable: CapabilitySet::empty(),
            },
        ),
    )?;
    step("ambient set", clear_ambient_capability_set())?;
    step("keep capabilities off", set_keep_capabilities(false))?;
    step("no_new_privs", set_no_new_privs(true))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_count_comes_from_the_kernel_and_is_bounded() {
        assert_eq!(parse_last_cap("37\n"), Ok(37));
        assert_eq!(parse_last_cap("40\n"), Ok(40));
        assert_eq!(parse_last_cap("63"), Ok(63));
        for bad in ["", "x", "-1", "18", "64", "4294967296"] {
            assert!(parse_last_cap(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_capability_but_the_helpers_two_leaves_the_bounding_set() {
        for last in [37, 40, 63] {
            let drops = bounding_set_drops(last);
            let len = usize::try_from(last).unwrap_or(0) + 1 - 2;
            assert_eq!(drops.len(), len, "{last}");
            assert!(!drops.contains(&2) && !drops.contains(&19));
            let kept: u64 = (0..=last)
                .filter(|n| !drops.contains(n))
                .map(|n| 1u64 << n)
                .sum();
            assert_eq!(kept, HELPER_CAPABILITIES);
            // Capabilities unknown to older libraries (38 to 40) are included.
            if last >= 40 {
                assert!(drops.contains(&38) && drops.contains(&40));
            }
        }
    }

    #[test]
    fn more_than_one_thread_is_detected() {
        assert!(single_threaded("Name:\tx\nThreads:\t1\n"));
        assert!(!single_threaded("Name:\tx\nThreads:\t2\n"));
        assert!(!single_threaded("Name:\tx\n"));
    }

    #[test]
    fn errors_name_the_step() {
        assert_eq!(
            fail("user ID", "EPERM").to_string(),
            "privilege drop failed at user ID: EPERM"
        );
    }

    #[test]
    fn a_multi_threaded_process_is_refused_before_any_change() {
        // The test harness runs each test on its own thread, so this process has
        // more than one: the drop must stop at its first step, before any system
        // call, also if the tests run as root.
        assert_eq!(drop_privileges().map_err(|e| e.step), Err("thread check"));
    }
}
