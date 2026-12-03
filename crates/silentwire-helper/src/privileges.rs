//! The helper's privilege drop (FR-004, ADR-0007 §3, D95).
//!
//! pkexec starts the helper as root. Before it reads any input, [`drop_privileges`]
//! turns it into user and group `nobody` (65534) with no supplementary groups, with
//! exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` in the permitted, effective and
//! bounding sets, empty inheritable and ambient sets, `no_new_privs`, and not
//! dumpable (no core dumps, whatever `fs.suid_dumpable` says). [`drop_and_verify`]
//! then checks the result with `check_helper_status`.
//!
//! The bounding set is cleared up to the running kernel's `cap_last_cap`, not up to a
//! compiled-in list, so capabilities added by newer kernels are removed too. (The
//! earlier `setpriv` wrapper failed on kernels with more capabilities than its
//! `libcap-ng` knew, D95.)
//!
//! The system calls change only the calling thread (raw Linux semantics). That is the
//! whole process because the helper is single-threaded; the first step checks this.

use std::fmt;

use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, Uid, clear_ambient_capability_set,
    remove_capability_from_bounding_set, set_capabilities, set_keep_capabilities, set_no_new_privs,
    set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use silentwire_core::helper_protocol::{
    EXIT_DROP_FAILED, EXIT_SELF_CHECK_FAILED, HELPER_CAPABILITIES, HELPER_ID, Ready,
    check_helper_status, ready_from_status,
};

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
    // The user switch reset this to `fs.suid_dumpable`; core dumps must not write
    // other users' process data to disk, also through a pipe core handler that
    // ignores the wrapper's `ulimit -c 0`.
    step(
        "not dumpable",
        set_dumpable_behavior(DumpableBehavior::NotDumpable),
    )?;
    Ok(())
}

/// `true` if the process is not dumpable (not visible in `/proc/self/status`).
pub fn not_dumpable() -> bool {
    matches!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable))
}

/// The helper's start as root: runs `drop`, then checks `read_status()` (the text of
/// `/proc/self/status`) with `check_helper_status` and `not_dumpable()`. Returns the
/// identity to announce, or the exit code ([`EXIT_DROP_FAILED`],
/// [`EXIT_SELF_CHECK_FAILED`]) and the error line for standard error. Parameters
/// allow testing without root.
pub fn drop_and_verify(
    drop: impl FnOnce() -> Result<(), DropError>,
    read_status: impl Fn() -> Option<String>,
    not_dumpable: impl FnOnce() -> bool,
) -> Result<Ready, (i32, String)> {
    drop().map_err(|err| (EXIT_DROP_FAILED, err.to_string()))?;
    let self_check = |problem: &str| {
        (
            EXIT_SELF_CHECK_FAILED,
            format!("self-check after the privilege drop failed: {problem}"),
        )
    };
    let status = read_status().ok_or_else(|| self_check("status unreadable"))?;
    check_helper_status(&status).map_err(|problem| self_check(&problem))?;
    if !not_dumpable() {
        return Err(self_check("still dumpable"));
    }
    ready_from_status(&status).ok_or_else(|| self_check("status unreadable"))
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
        // A second thread kept alive during the call guarantees more than one
        // thread whatever the test harness does: the drop must stop at its first
        // step, before any system call, also if the tests run as root.
        let (stop, wait) = std::sync::mpsc::channel::<()>();
        let (started, ready) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || {
            let _ = started.send(());
            let _ = wait.recv();
        });
        ready.recv().unwrap();
        let result = drop_privileges().map_err(|e| e.step);
        drop(stop);
        other.join().unwrap();
        assert_eq!(result, Err("thread check"));
    }

    const GOOD: &str = "Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\n\
        Groups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000080004\n\
        CapEff:\t0000000000080004\nCapBnd:\t0000000000080004\nCapAmb:\t0000000000000000\n\
        NoNewPrivs:\t1\n";

    #[test]
    fn the_root_start_announces_only_a_verified_identity() {
        assert_eq!(
            drop_and_verify(|| Ok(()), || Some(GOOD.into()), || true),
            Ok(Ready {
                uid: HELPER_ID,
                capabilities: HELPER_CAPABILITIES
            })
        );
        // A failed step: exit 71 naming the step; nothing is checked afterwards.
        let failed = drop_and_verify(
            || Err(fail("user ID", "EPERM")),
            || panic!("status must not be read after a failed drop"),
            || true,
        );
        assert_eq!(
            failed,
            Err((
                EXIT_DROP_FAILED,
                "privilege drop failed at user ID: EPERM".into()
            ))
        );
        // A drop that "succeeded" but left the wrong identity: exit 72.
        let root_left = GOOD.replace("Uid:\t65534", "Uid:\t0");
        let (code, message) =
            drop_and_verify(|| Ok(()), || Some(root_left.clone()), || true).unwrap_err();
        assert_eq!(code, EXIT_SELF_CHECK_FAILED);
        assert!(message.starts_with("self-check after the privilege drop failed: Uid:"));
        let extra_cap = GOOD.replace("CapBnd:\t0000000000080004", "CapBnd:\t0000010000080004");
        assert_eq!(
            drop_and_verify(|| Ok(()), || Some(extra_cap.clone()), || true).map_err(|e| e.0),
            Err(EXIT_SELF_CHECK_FAILED)
        );
        assert_eq!(
            drop_and_verify(|| Ok(()), || None, || true).map_err(|e| e.0),
            Err(EXIT_SELF_CHECK_FAILED)
        );
        assert_eq!(
            drop_and_verify(|| Ok(()), || Some(GOOD.into()), || false),
            Err((
                EXIT_SELF_CHECK_FAILED,
                "self-check after the privilege drop failed: still dumpable".into()
            ))
        );
    }
}
