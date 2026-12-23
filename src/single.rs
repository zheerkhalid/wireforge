//! One WireForge per data folder. Two copies would each count the traffic and
//! overwrite what the other saved (usage, settings, device names). A second
//! start shows the window that is already there.

use std::path::Path;
use std::time::{Duration, Instant};
use windows::core::HSTRING;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
};
use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

/// Holds the folder until it is dropped (or the process ends, however it ends).
pub struct Lock {
    _file: std::fs::File,
}

pub enum Start {
    /// This is the only copy using the folder. `None`: the folder cannot be
    /// written to, so there is nothing to protect.
    First(Option<Lock>),
    AlreadyRunning,
}

/// Claims the folder, waiting up to `patience` for another copy to close
/// (after "Restart as administrator" the old one is still saving).
pub fn claim(dir: &Path, patience: Duration) -> Start {
    use std::os::windows::fs::OpenOptionsExt;
    let _ = std::fs::create_dir_all(dir);
    let started = Instant::now();
    loop {
        // No sharing: a second open fails for as long as the first one is held.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(dir.join("wireforge.lock"));
        match file {
            Ok(f) => return Start::First(Some(Lock { _file: f })),
            // ERROR_SHARING_VIOLATION
            Err(e) if e.raw_os_error() == Some(32) => {
                if started.elapsed() >= patience {
                    return Start::AlreadyRunning;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return Start::First(None),
        }
    }
}

/// The name of the event that asks the first copy to show its window.
fn event_name(dir: &Path) -> HSTRING {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let full = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    full.to_string_lossy().to_lowercase().hash(&mut h);
    format!("Local\\WireForge-show-{:016x}", h.finish()).into()
}

/// Runs `show` whenever another start asks for this window.
pub fn on_show(dir: &Path, show: impl Fn() + Send + 'static) {
    let name = event_name(dir);
    std::thread::spawn(move || {
        // SAFETY: the event handle belongs to this thread and stays open
        // until the process ends.
        unsafe {
            let Ok(event) = CreateEventW(None, false, false, &name) else {
                return;
            };
            while WaitForSingleObject(event, INFINITE) == WAIT_OBJECT_0 {
                show();
            }
        }
    });
}

/// Asks the running copy to show its window. False when it cannot be reached
/// (it runs as administrator and this one does not).
pub fn ask_to_show(dir: &Path) -> bool {
    // SAFETY: the handle is closed right after its only use.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        match OpenEventW(EVENT_MODIFY_STATE, false, &event_name(dir)) {
            Ok(event) => {
                let ok = SetEvent(event).is_ok();
                let _ = CloseHandle(event);
                ok
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_start_shows_the_first() {
        let dir = std::env::temp_dir().join(format!("wireforge-single-{}", std::process::id()));
        let first = claim(&dir, Duration::ZERO);
        assert!(matches!(first, Start::First(Some(_))));
        assert!(!ask_to_show(&dir), "nobody listens yet");
        let (tx, rx) = std::sync::mpsc::channel();
        on_show(&dir, move || {
            let _ = tx.send(());
        });
        assert!(matches!(
            claim(&dir, Duration::ZERO),
            Start::AlreadyRunning
        ));
        let shown = (0..100).any(|_| {
            ask_to_show(&dir) && rx.recv_timeout(Duration::from_millis(500)).is_ok() || {
                std::thread::sleep(Duration::from_millis(20));
                false
            }
        });
        assert!(shown);
        // The old copy closes while the new one waits for it.
        let closing = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        assert!(matches!(
            claim(&dir, Duration::from_secs(10)),
            Start::First(Some(_))
        ));
        closing.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
