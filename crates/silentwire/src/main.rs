//! SilentWire desktop application: shows the computer's network connections, the
//! users and processes behind them, refreshed every 2 seconds. Runs as the logged-in
//! user without elevated privileges (ADR-0001) and never accesses the network.

#![forbid(unsafe_code)]

mod app;
mod frame_stats;
mod helper;
mod privilege;
mod view;
mod worker;

fn main() -> eframe::Result {
    if privilege::running_as_root() {
        eprintln!("{}", privilege::ROOT_MESSAGE);
        std::process::exit(1);
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("SilentWire")
            .with_inner_size([1150.0, 720.0])
            .with_min_inner_size([640.0, 320.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SilentWire",
        options,
        Box::new(|cc| Ok(Box::new(app::SilentWireApp::new(cc)))),
    )
}

#[cfg(test)]
mod packaging_tests {
    /// The menu entry (packaging/silentwire.desktop) must start the launcher and use
    /// the shipped icon; desktop-file-validate checks the format in scripts/check.sh.
    #[test]
    fn desktop_entry_starts_the_launcher_with_the_shipped_icon() {
        let entry = include_str!("../../../packaging/silentwire.desktop");
        let value = |key: &str| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{key}=")))
                .unwrap_or_else(|| panic!("missing {key}"))
        };
        assert_eq!(value("Type"), "Application");
        assert_eq!(value("Name"), "SilentWire");
        assert_eq!(value("Exec"), "silentwire");
        assert_eq!(value("Icon"), "silentwire");
        assert_eq!(value("Terminal"), "false");
        let icon = include_str!("../../../packaging/silentwire.svg");
        assert!(icon.contains("<svg"));
        let launcher = include_str!("../../../packaging/silentwire-launcher.sh");
        assert!(launcher.contains("exec /usr/lib/silentwire/silentwire \"$@\""));
    }

    /// The pieces of "show all processes" (FR-004) must name each other's installed
    /// paths exactly: window → pkexec → policy → wrapper → helper.
    #[test]
    fn helper_paths_and_privileges_are_consistent() {
        let policy = include_str!("../../../packaging/org.silentwire.show-all-processes.policy");
        assert!(policy.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.exec.path\">{}</annotate>",
            crate::helper::WRAPPER
        )));
        assert!(policy.contains("<action id=\"org.silentwire.show-all-processes\">"));
        // Password on every start (D58); never allowed without authentication.
        assert_eq!(policy.matches("<allow_").count(), 3);
        assert_eq!(policy.matches(">auth_admin</allow_").count(), 3);

        let wrapper = include_str!("../../../packaging/silentwire-helper-start.sh");
        assert!(wrapper.contains("exec /usr/bin/setpriv"));
        assert!(wrapper.contains("--reuid=65534 --regid=65534 --clear-groups"));
        assert!(wrapper.contains("ulimit -c 0"));
        assert!(wrapper.contains("--no-new-privs"));
        let caps = "-all,+dac_read_search,+sys_ptrace";
        for set in ["--bounding-set", "--inh-caps", "--ambient-caps"] {
            assert!(wrapper.contains(&format!("{set}={caps}")), "{set}");
        }
        assert!(
            wrapper
                .trim_end()
                .ends_with("/usr/lib/silentwire/silentwire-helper")
        );
        assert!(
            !wrapper.contains("$@") && !wrapper.contains("$1"),
            "no arguments passed"
        );
        assert_eq!(crate::helper::PKEXEC, "/usr/bin/pkexec");
    }
}
