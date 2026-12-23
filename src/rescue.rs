//! Data files that cannot be read are put aside before the pages load them.
//! Every page treats a damaged file as empty; without this, the next save
//! would replace the names, notes, rules and history that are still in it.

use std::path::{Path, PathBuf};
use std::time::Duration;
use wf_firewall::watch::KnownApps;
use wf_tools::types::SpeedResult;
use wf_traffic::usage::UsageDb;
use wf_wifi::devices::DeviceBook;

type Check = fn(&[u8]) -> bool;

const FILES: [(&str, &str, Check); 5] = [
    ("settings.json", "settings", |b| {
        serde_json::from_slice::<crate::settings::Settings>(b).is_ok()
    }),
    ("firewall-apps.json", "list of known programs", |b| {
        serde_json::from_slice::<KnownApps>(b).is_ok()
    }),
    ("devices.json", "device list", DeviceBook::readable),
    ("speedtest.json", "speed-test history", |b| {
        serde_json::from_slice::<Vec<SpeedResult>>(b).is_ok()
    }),
    ("usage.json", "usage history", |b| {
        std::str::from_utf8(b).is_ok_and(|t| UsageDb::from_json(t).is_ok())
    }),
];

/// Reads a file, trying again for a moment: a backup or virus scanner may
/// have it open just now.
fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut last = std::fs::read(path);
    for _ in 0..10 {
        match &last {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(100));
                last = std::fs::read(path);
            }
            _ => break,
        }
    }
    last
}

/// Renames `path` to `<name>.damaged` (`.damaged-2`, ... when taken).
fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    for n in 1..1000 {
        let mut name = path.as_os_str().to_owned();
        name.push(".damaged");
        if n > 1 {
            name.push(format!("-{n}"));
        }
        let to = PathBuf::from(name);
        if !to.exists() {
            std::fs::rename(path, &to)?;
            return Ok(to);
        }
    }
    Err(std::io::Error::other("too many damaged files"))
}

/// Checks every data file in `dir` and returns what the user should know.
pub fn check(dir: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    for (file, what, readable) in FILES {
        let path = dir.join(file);
        match read(&path) {
            Ok(bytes) if readable(&bytes) => {}
            Ok(_) => notes.push(match set_aside(&path) {
                Ok(to) => format!(
                    "The {what} could not be read. The damaged file was kept as {}.",
                    to.file_name().unwrap_or_default().to_string_lossy()
                ),
                Err(e) => format!("The {what} could not be read, nor kept aside ({e})."),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => notes.push(format!("The {what} could not be opened ({e}).")),
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    #[test]
    fn damaged_files_are_kept_and_good_ones_left_alone() {
        let dir = std::env::temp_dir().join(format!("wireforge-rescue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(check(&dir).is_empty(), "no folder yet");

        // What the program itself writes is readable.
        Settings::default().save(&dir).unwrap();
        KnownApps::default().save(&dir).unwrap();
        DeviceBook::default().save(&dir.join("devices.json")).unwrap();
        UsageDb::default().save(&dir.join("usage.json")).unwrap();
        wf_tools::speedtest::save_history(&dir.join("speedtest.json"), &[]).unwrap();
        assert_eq!(check(&dir), Vec::<String>::new());

        for (file, ..) in FILES {
            for (text, kept) in [("{\"cut of", ".damaged"), ("", ".damaged-2")] {
                std::fs::write(dir.join(file), text).unwrap();
                let notes = check(&dir);
                assert_eq!(notes.len(), 1, "{file}");
                let kept = format!("{file}{kept}");
                assert!(notes[0].contains(&kept));
                assert_eq!(std::fs::read_to_string(dir.join(kept)).unwrap(), text);
                assert!(!dir.join(file).exists());
            }
        }
        // A device list written by a newer version is not thrown away either.
        std::fs::write(dir.join("devices.json"), "{\"version\": 99}").unwrap();
        assert_eq!(check(&dir).len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
