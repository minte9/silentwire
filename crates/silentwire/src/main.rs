//! SilentWire desktop application: shows the computer's network connections, the
//! users and processes behind them, refreshed every 2 seconds. Runs as the logged-in
//! user without elevated privileges (ADR-0001) and never accesses the network.

#![forbid(unsafe_code)]

mod app;
mod autostart;
mod frame_stats;
mod helper;
mod history;
mod notify;
mod privilege;
mod view;
mod worker;

const USAGE: &str = "Usage: silentwire [--minimized] [--no-history] [--no-notifications] | --help

  --minimized         Start with the window minimized (used when started at login).

  --no-history        Do not create, open or write the local history file for this
                      run (~/.local/share/silentwire/history.sqlite3). Flags are still
                      shown; first-seen detection (DET-010, DET-011) is off.
  --no-notifications  Show no desktop notifications for this run.
  --help              Show this help.";

/// Parses the command line: `Ok(None)` for `--help`.
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Option<app::Options>, String> {
    let mut options = app::Options::default();
    for arg in args {
        match arg.as_str() {
            "--no-history" => options.no_history = true,
            "--no-notifications" => options.no_notifications = true,
            "--minimized" => options.minimized = true,
            "--help" | "-h" => return Ok(None),
            other => {
                return Err(format!(
                    "unknown option {}",
                    silentwire_core::text::escape_text(other)
                ));
            }
        }
    }
    Ok(Some(options))
}

fn main() -> eframe::Result {
    if privilege::running_as_root() {
        eprintln!("{}", privilege::ROOT_MESSAGE);
        std::process::exit(1);
    }
    let options = match parse_args(std::env::args().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!("{USAGE}");
            return Ok(());
        }
        Err(message) => {
            eprintln!("silentwire: {message}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    let app_options = options;
    let native = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("SilentWire")
            .with_inner_size([1150.0, 720.0])
            .with_min_inner_size([640.0, 320.0]),
        ..Default::default()
    };
    eframe::run_native(
        "SilentWire",
        native,
        Box::new(move |cc| Ok(Box::new(app::SilentWireApp::new(cc, app_options)))),
    )
}

#[cfg(test)]
mod arg_tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<app::Options>, String> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn options_are_parsed() {
        assert_eq!(parse(&[]), Ok(Some(app::Options::default())));
        assert_eq!(
            parse(&["--no-history"]),
            Ok(Some(app::Options {
                no_history: true,
                ..Default::default()
            }))
        );
        assert_eq!(
            parse(&["--no-notifications", "--no-history", "--minimized"]),
            Ok(Some(app::Options {
                no_history: true,
                no_notifications: true,
                minimized: true,
            }))
        );
        assert_eq!(parse(&["--help"]), Ok(None));
        assert_eq!(
            parse(&["--bogus\u{1b}"]),
            Err("unknown option --bogus\\u{1b}".to_string())
        );
    }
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
        // The helper drops its own privileges (D95); setpriv is no longer used.
        let commands: Vec<&str> = wrapper
            .lines()
            .filter(|line| !line.trim_start().starts_with('#') && !line.trim().is_empty())
            .collect();
        assert!(commands.iter().all(|line| !line.contains("setpriv")));
        assert!(wrapper.contains("ulimit -c 0"));
        assert!(wrapper.contains(&format!(
            "[ -x /usr/lib/silentwire/silentwire-helper ] || exit {}",
            silentwire_core::helper_protocol::EXIT_INSTALL_INCOMPLETE
        )));
        assert_eq!(
            commands.last().copied(),
            Some("exec /usr/lib/silentwire/silentwire-helper")
        );
        assert!(
            !wrapper.contains("$@") && !wrapper.contains("$1"),
            "no arguments passed"
        );
        assert_eq!(crate::helper::PKEXEC, "/usr/bin/pkexec");
    }
}
