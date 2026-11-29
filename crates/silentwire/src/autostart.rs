//! Start at login (FR-008): the user's XDG autostart entry for SilentWire.
//!
//! One file, `$XDG_CONFIG_HOME/autostart/silentwire.desktop`, with fixed content and a
//! marker line. Only a file with that marker is ever replaced or deleted; a link at the
//! file or folder path is refused. All file work runs on the collector thread.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The installed launcher the entry starts.
pub const LAUNCHER: &str = "/usr/bin/silentwire";
/// Marks an entry written by SilentWire.
pub const MARKER: &str = "X-SilentWire-Autostart=1";
/// File name inside the autostart folder.
pub const FILE_NAME: &str = "silentwire.desktop";
/// Longest entry read when checking the state.
const MAX_READ: u64 = 64 * 1024;
/// `O_NOFOLLOW` on Linux x86_64 (the only target, ADR-0002).
const O_NOFOLLOW: i32 = 0o400_000;

/// The entry written (FR-008).
pub const ENTRY: &str = "[Desktop Entry]
Type=Application
Name=SilentWire
Comment=Network connection monitor (started at login, minimized)
Exec=silentwire --minimized
TryExec=silentwire
Icon=silentwire
Terminal=false
X-GNOME-Autostart-enabled=true
X-SilentWire-Autostart=1
";

/// State of the autostart entry, for the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartState {
    /// No entry.
    Off,
    /// SilentWire's own entry exists.
    On,
    /// A file without the marker exists at the path; it is never changed.
    Foreign,
    /// The installed package is missing (development build).
    NotInstalled,
    /// The state cannot be determined or changed.
    Unavailable(&'static str),
}

impl AutostartState {
    /// `true` if the checkbox can be used.
    pub fn usable(self) -> bool {
        matches!(self, AutostartState::Off | AutostartState::On)
    }

    /// Hover text for the checkbox.
    pub fn hint(self) -> &'static str {
        match self {
            AutostartState::Off | AutostartState::On => {
                "Start SilentWire minimized when you log in. Writes or removes \
                 ~/.config/autostart/silentwire.desktop. Closing the window still stops \
                 SilentWire until the next login."
            }
            AutostartState::Foreign => {
                "An autostart entry named silentwire.desktop exists that SilentWire did \
                 not write. It is left unchanged."
            }
            AutostartState::NotInstalled => {
                "Available in the installed package only (the entry starts \
                 /usr/bin/silentwire)."
            }
            AutostartState::Unavailable(reason) => reason,
        }
    }
}

/// The autostart file path from the environment values: `$XDG_CONFIG_HOME` if
/// absolute, else `$HOME/.config`, then `autostart/silentwire.desktop`.
pub fn path_from(xdg_config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let config = absolute(xdg_config_home).or_else(|| absolute(home).map(|h| h.join(".config")))?;
    Some(config.join("autostart").join(FILE_NAME))
}

/// The user's autostart entry.
#[derive(Debug, Clone)]
pub struct Autostart {
    path: Option<PathBuf>,
    installed: bool,
}

impl Autostart {
    /// For the current user and the installed package.
    pub fn current_user() -> Self {
        Autostart {
            path: path_from(
                std::env::var_os("XDG_CONFIG_HOME"),
                std::env::var_os("HOME"),
            ),
            installed: Path::new(LAUNCHER).is_file(),
        }
    }

    /// For a given path (tests).
    #[cfg(test)]
    pub fn at(path: PathBuf, installed: bool) -> Self {
        Autostart {
            path: Some(path),
            installed,
        }
    }

    fn path(&self) -> Result<&Path, &'static str> {
        self.path
            .as_deref()
            .ok_or("no home folder is known (HOME is not set)")
    }

    /// Reads the current state.
    pub fn state(&self) -> AutostartState {
        if !self.installed {
            return AutostartState::NotInstalled;
        }
        let path = match self.path() {
            Ok(path) => path,
            Err(reason) => return AutostartState::Unavailable(reason),
        };
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => AutostartState::Off,
            Err(_) => AutostartState::Unavailable("the autostart entry cannot be read"),
            Ok(meta) if !meta.is_file() => AutostartState::Foreign,
            Ok(_) => match is_own(path) {
                Ok(true) => AutostartState::On,
                Ok(false) => AutostartState::Foreign,
                Err(_) => AutostartState::Unavailable("the autostart entry cannot be read"),
            },
        }
    }

    /// Writes the entry (replacing an own entry).
    pub fn enable(&self) -> Result<(), &'static str> {
        match self.state() {
            AutostartState::Off | AutostartState::On => {}
            other => return Err(other.hint()),
        }
        let path = self.path()?;
        let dir = path.parent().ok_or("the autostart folder is not known")?;
        prepare_dir(dir)?;
        let temp = dir.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
        let written = (|| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(O_NOFOLLOW)
                .open(&temp)?;
            file.write_all(ENTRY.as_bytes())?;
            file.sync_all()?;
            // Replaces the target name itself, never a file a link points to.
            fs::rename(&temp, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temp);
            return Err("the autostart entry could not be written");
        }
        Ok(())
    }

    /// Deletes the entry if it is SilentWire's own; missing is success.
    pub fn disable(&self) -> Result<(), &'static str> {
        match self.state() {
            AutostartState::Off => Ok(()),
            AutostartState::On => fs::remove_file(self.path()?)
                .map_err(|_| "the autostart entry could not be deleted"),
            other => Err(other.hint()),
        }
    }
}

/// `true` if the regular file at `path` contains the marker line.
fn is_own(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    let mut text = String::new();
    file.take(MAX_READ).read_to_string(&mut text)?;
    Ok(text.lines().any(|line| line.trim() == MARKER))
}

/// Creates the autostart folder (0755) if missing; an existing one must be a real
/// folder owned by the current user.
fn prepare_dir(dir: &Path) -> Result<(), &'static str> {
    let uid = fs::metadata("/proc/self")
        .map_err(|_| "the current user is not known")?
        .uid();
    if let Err(err) = fs::symlink_metadata(dir) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err("the autostart folder cannot be read");
        }
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(|_| "the autostart folder cannot be created")?;
        }
        match DirBuilder::new().mode(0o755).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("the autostart folder cannot be created"),
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| "the autostart folder cannot be read")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the autostart folder is a link or not a folder");
    }
    if meta.uid() != uid {
        return Err("the autostart folder belongs to another user");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn private_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "silentwire-autostart-{label}-{}-{nanos:09}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn entry_path(root: &Path) -> PathBuf {
        root.join("autostart").join(FILE_NAME)
    }

    #[test]
    fn path_follows_xdg_then_home() {
        let some = |s: &str| Some(OsString::from(s));
        assert_eq!(
            path_from(some("/cfg"), some("/home/a")),
            Some(PathBuf::from("/cfg/autostart/silentwire.desktop"))
        );
        assert_eq!(
            path_from(some("rel"), some("/home/a")),
            Some(PathBuf::from(
                "/home/a/.config/autostart/silentwire.desktop"
            ))
        );
        assert_eq!(path_from(None, None), None);
    }

    #[test]
    fn enable_and_disable_own_entry() {
        let root = private_dir("own");
        let path = entry_path(&root);
        let autostart = Autostart::at(path.clone(), true);
        assert_eq!(autostart.state(), AutostartState::Off);
        autostart.enable().unwrap();
        assert_eq!(autostart.state(), AutostartState::On);
        assert_eq!(fs::read_to_string(&path).unwrap(), ENTRY);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        autostart.enable().unwrap(); // idempotent
        assert_eq!(
            fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1,
            "no temp left"
        );
        autostart.disable().unwrap();
        assert_eq!(autostart.state(), AutostartState::Off);
        assert!(!path.exists());
        autostart.disable().unwrap(); // missing is fine
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn foreign_entries_are_never_changed() {
        let root = private_dir("foreign");
        let path = entry_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let theirs = "[Desktop Entry]\nType=Application\nName=Mine\nExec=silentwire\n";
        fs::write(&path, theirs).unwrap();
        let autostart = Autostart::at(path.clone(), true);
        assert_eq!(autostart.state(), AutostartState::Foreign);
        assert!(!autostart.state().usable());
        assert!(autostart.enable().is_err());
        assert!(autostart.disable().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), theirs);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn links_are_refused_and_their_targets_untouched() {
        let root = private_dir("links");
        let path = entry_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let victim = root.join("victim");
        fs::write(&victim, format!("keep\n{MARKER}\n")).unwrap();
        symlink(&victim, &path).unwrap();
        let autostart = Autostart::at(path.clone(), true);
        assert_eq!(autostart.state(), AutostartState::Foreign);
        assert!(autostart.enable().is_err());
        assert!(autostart.disable().is_err());
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            format!("keep\n{MARKER}\n")
        );

        let root2 = private_dir("dirlink");
        let elsewhere = root2.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, root2.join("autostart")).unwrap();
        let autostart = Autostart::at(entry_path(&root2), true);
        assert_eq!(
            autostart.enable(),
            Err("the autostart folder is a link or not a folder")
        );
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn errors_and_development_builds() {
        let root = private_dir("ro");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        let autostart = Autostart::at(entry_path(&root), true);
        let result = autostart.enable();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Err("the autostart folder cannot be created"));
        let dev = Autostart::at(entry_path(&root), false);
        assert_eq!(dev.state(), AutostartState::NotInstalled);
        assert!(dev.enable().is_err());
        assert!(!entry_path(&root).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_entry_is_a_valid_desktop_file() {
        let validator = Path::new("/usr/bin/desktop-file-validate");
        if !validator.is_file() {
            eprintln!("skipped: desktop-file-validate not installed");
            return;
        }
        let root = private_dir("valid");
        let path = root.join(FILE_NAME);
        fs::write(&path, ENTRY).unwrap();
        let output = std::process::Command::new(validator)
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success() && output.stdout.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
