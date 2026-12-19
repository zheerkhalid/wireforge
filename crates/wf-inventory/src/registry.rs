//! Read-only registry access: open a key, list subkeys, read text and
//! numbers. Nothing here writes to the registry.

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};

pub use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Which registry view to open (64-bit programs and 32-bit programs keep
/// separate `SOFTWARE` keys on 64-bit Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Native,
    Bits64,
    Bits32,
}

/// An open key, closed when dropped.
pub struct Key(HKEY);

impl Key {
    pub fn open(root: HKEY, path: &str, view: View) -> Option<Key> {
        let flags = match view {
            View::Native => REG_SAM_FLAGS(0),
            View::Bits64 => KEY_WOW64_64KEY,
            View::Bits32 => KEY_WOW64_32KEY,
        };
        let path = wide(path);
        let mut key = HKEY::default();
        // SAFETY: valid root, NUL-terminated path and out pointer.
        let rc = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, KEY_READ | flags, &mut key) };
        (rc == ERROR_SUCCESS).then_some(Key(key))
    }

    pub fn open_sub(&self, name: &str) -> Option<Key> {
        let path = wide(name);
        let mut key = HKEY::default();
        // SAFETY: as above, relative to this open key.
        let rc = unsafe { RegOpenKeyExW(self.0, PCWSTR(path.as_ptr()), 0, KEY_READ, &mut key) };
        (rc == ERROR_SUCCESS).then_some(Key(key))
    }

    /// The names of the subkeys (at most `limit`).
    pub fn subkeys(&self, limit: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut index = 0u32;
        while out.len() < limit {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: the buffer holds `len` characters.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    windows::core::PWSTR(name.as_mut_ptr()),
                    &mut len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
            };
            index += 1;
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                if index > 100_000 {
                    break;
                }
                continue;
            }
            let len = (len as usize).min(name.len());
            out.push(String::from_utf16_lossy(&name[..len]));
        }
        out
    }

    fn raw(&self, value: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
        let name = wide(value);
        let mut kind = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        // SAFETY: first call asks for the size only.
        let rc = unsafe { RegQueryValueExW(self.0, PCWSTR(name.as_ptr()), None, Some(&mut kind), None, Some(&mut size)) };
        if rc != ERROR_SUCCESS || size > 64 * 1024 {
            return None;
        }
        let mut data = vec![0u8; size as usize + 2];
        let mut size2 = size;
        // SAFETY: the buffer holds `size2` bytes.
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut size2),
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        data.truncate((size2 as usize).min(data.len()));
        Some((kind, data))
    }

    /// A text value (`REG_SZ` / `REG_EXPAND_SZ`, not expanded), trimmed.
    pub fn text(&self, value: &str) -> Option<String> {
        let (kind, data) = self.raw(value)?;
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|u| *u != 0)
            .collect();
        let s = String::from_utf16_lossy(&units).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    /// A number value (`REG_DWORD` or `REG_QWORD`); numeric text counts too.
    pub fn number(&self, value: &str) -> Option<u64> {
        let (kind, data) = self.raw(value)?;
        if kind == REG_DWORD {
            let b: [u8; 4] = data.get(..4)?.try_into().ok()?;
            Some(u64::from(u32::from_le_bytes(b)))
        } else if kind == REG_QWORD {
            let b: [u8; 8] = data.get(..8)?.try_into().ok()?;
            Some(u64::from_le_bytes(b))
        } else {
            self.text(value)?.parse().ok()
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by RegOpenKeyExW and is closed once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_windows_version_key() {
        let key = Key::open(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            View::Native,
        );
        let Some(key) = key else {
            panic!("the CurrentVersion key could not be opened");
        };
        assert!(key.text("ProductName").is_some_and(|p| p.starts_with("Windows")));
        assert!(key.text("CurrentBuildNumber").and_then(|b| b.parse::<u32>().ok()).is_some());
        assert!(key.number("UBR").is_some());
        assert_eq!(key.text("No such value here"), None);
        assert!(Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\No\Such\Key\Here", View::Native).is_none());
    }

    #[test]
    fn lists_subkeys() {
        let key = Key::open(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            View::Bits64,
        );
        if let Some(key) = key {
            let names = key.subkeys(5000);
            assert!(names.len() < 5000);
            for n in names.iter().take(3) {
                assert!(key.open_sub(n).is_some());
            }
        }
    }
}
