//! Start at login (FR-008): the user's XDG autostart entry for SilentWire.
//!
//! One file, `$XDG_CONFIG_HOME/autostart/silentwire.desktop`, with fixed content and a
//! marker line. Only a file with that marker is ever replaced or deleted; a new entry
//! never replaces anything (hard link, which fails if the name exists); links at the
//! file or folder path are refused, and so is a folder other users can write to. All
//! file work runs on the collector thread.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("the open flag values below are those of Linux on x86_64 (ADR-0002)");

/// The installed launcher the entry starts.
pub const LAUNCHER: &str = "/usr/bin/silentwire";
/// Marks an entry written by SilentWire.
pub const MARKER: &str = "X-SilentWire-Autostart=1";
/// File name inside the autostart folder.
pub const FILE_NAME: &str = "silentwire.desktop";
/// Longest entry read when checking the state.
const MAX_READ: u64 = 64 * 1024;
/// `O_NOFOLLOW` (Linux x86_64).
const O_NOFOLLOW: i32 = 0o400_000;
/// `O_NONBLOCK` (Linux x86_64): opening a FIFO must not block the collector thread.
const O_NONBLOCK: i32 = 0o4_000;

/// The entry written (FR-008). The program is named by absolute path, so nothing
/// else called `silentwire` earlier in the session's `PATH` is started.
pub const ENTRY: &str = "[Desktop Entry]
Type=Application
Name=SilentWire
Comment=Network connection monitor (started at login, minimized)
Exec=/usr/bin/silentwire --minimized
TryExec=/usr/bin/silentwire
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
    /// The state cannot be determined.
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
                 silentwire.desktop in your autostart folder (normally \
                 ~/.config/autostart). Closing the window still stops SilentWire until \
                 the next login."
            }
            AutostartState::Foreign => FOREIGN_NOTE,
            AutostartState::NotInstalled => {
                "Available in the installed package only (the entry starts \
                 /usr/bin/silentwire)."
            }
            AutostartState::Unavailable(reason) => reason,
        }
    }

    /// A short message shown next to the checkbox, if any.
    pub fn note(self) -> Option<&'static str> {
        match self {
            AutostartState::Foreign => Some(FOREIGN_NOTE),
            AutostartState::Unavailable(reason) => Some(reason),
            _ => None,
        }
    }
}

const FOREIGN_NOTE: &str = "An autostart entry named silentwire.desktop exists that SilentWire did not write; \
     it is left unchanged.";

/// The state plus the error of the last change, if it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutostartView {
    pub state: AutostartState,
    pub error: Option<&'static str>,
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

    /// Writes the entry. A new entry never replaces a file that appeared meanwhile;
    /// an own entry is replaced atomically.
    pub fn enable(&self) -> Result<(), &'static str> {
        let replace = match self.state() {
            AutostartState::Off => false,
            AutostartState::On => true,
            other => return Err(other.hint()),
        };
        let path = self.path()?;
        let dir = path.parent().ok_or("the autostart folder is not known")?;
        prepare_dir(dir)?;
        let temp = write_temp(dir)?;
        let published = if replace {
            // Replaces the name itself, never a file a link points to.
            fs::rename(&temp, path)
        } else {
            // Fails if anything appeared at the name since the check.
            fs::hard_link(&temp, path).and_then(|()| fs::remove_file(&temp))
        };
        if published.is_err() {
            let _ = fs::remove_file(&temp);
            return Err("the autostart entry could not be written");
        }
        Ok(())
    }

    /// Deletes the entry if it is SilentWire's own; missing is success.
    pub fn disable(&self) -> Result<(), &'static str> {
        match self.state() {
            AutostartState::Off => Ok(()),
            AutostartState::On => {
                // `remove_file` unlinks the name and never follows a link.
                fs::remove_file(self.path()?)
                    .map_err(|_| "the autostart entry could not be deleted")
            }
            other => Err(other.hint()),
        }
    }
}

/// Writes the entry to a new temporary file in `dir` (0600) and returns its path.
fn write_temp(dir: &Path) -> Result<PathBuf, &'static str> {
    for _ in 0..3 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let temp = dir.join(format!(
            ".{FILE_NAME}.{}.{nanos:09}.tmp",
            std::process::id()
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&temp);
        let mut file = match file {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("the autostart entry could not be written"),
        };
        if file
            .write_all(ENTRY.as_bytes())
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ = fs::remove_file(&temp);
            return Err("the autostart entry could not be written");
        }
        return Ok(temp);
    }
    Err("the autostart entry could not be written")
}

/// `true` if the regular file at `path` contains the marker line. Read as bytes, so a
/// file that is not UTF-8 simply counts as not ours.
fn is_own(path: &Path) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    file.take(MAX_READ).read_to_end(&mut bytes)?;
    Ok(bytes
        .split(|&b| b == b'\n')
        .any(|line| line.trim_ascii() == MARKER.as_bytes()))
}

/// Creates the autostart folder (0700) if missing. An existing one must be a real
/// folder owned by the current user that other users cannot write to (group write is
/// accepted only for the user's own group, as with Ubuntu's per-user groups).
fn prepare_dir(dir: &Path) -> Result<(), &'static str> {
    let me = fs::metadata("/proc/self").map_err(|_| "the current user is not known")?;
    if let Err(err) = fs::symlink_metadata(dir) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err("the autostart folder cannot be read");
        }
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(|_| "the autostart folder cannot be created")?;
        }
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err("the autostart folder cannot be created"),
        }
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| "the autostart folder cannot be read")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("the autostart folder is a link or not a folder");
    }
    if meta.uid() != me.uid() {
        return Err("the autostart folder belongs to another user");
    }
    let others_write = meta.mode() & 0o002 != 0;
    let foreign_group_write = meta.mode() & 0o020 != 0 && meta.gid() != me.gid();
    if others_write || foreign_group_write {
        return Err("other users can write to the autostart folder");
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
            0o600
        );
        assert!(ENTRY.contains("Exec=/usr/bin/silentwire --minimized\n"));
        assert!(ENTRY.contains("TryExec=/usr/bin/silentwire\n"));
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
    fn folders_other_users_can_write_are_refused() {
        let root = private_dir("open");
        let dir = root.join("autostart");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let autostart = Autostart::at(entry_path(&root), true);
        assert_eq!(
            autostart.enable(),
            Err("other users can write to the autostart folder")
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        // Group write for the user's own group (Ubuntu's default 0775) is fine.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        autostart.enable().unwrap();
        assert_eq!(autostart.state(), AutostartState::On);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_utf8_and_odd_files_count_as_foreign() {
        let root = private_dir("odd");
        let path = entry_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, [0xff, 0xfe, b'\n', 0x80]).unwrap();
        let autostart = Autostart::at(path.clone(), true);
        assert_eq!(autostart.state(), AutostartState::Foreign);
        fs::remove_file(&path).unwrap();
        fs::write(&path, format!("[Desktop Entry]\n  {MARKER}  \r\n")).unwrap();
        assert_eq!(
            autostart.state(),
            AutostartState::On,
            "whitespace around the marker"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn states_and_their_messages() {
        assert!(AutostartState::Off.usable() && AutostartState::On.usable());
        assert!(!AutostartState::Foreign.usable());
        assert!(!AutostartState::NotInstalled.usable());
        assert!(!AutostartState::Unavailable("x").usable());
        assert!(AutostartState::Foreign.note().is_some());
        assert_eq!(AutostartState::NotInstalled.note(), None);
    }

    #[test]
    fn errors_and_development_builds() {
        if fs::metadata("/proc/self").unwrap().uid() == 0 {
            eprintln!("skipped: permissions do not apply to root");
            return;
        }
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
        // A documented build prerequisite (scripts/check.sh uses it too).
        assert!(
            validator.is_file(),
            "desktop-file-validate is not installed"
        );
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
