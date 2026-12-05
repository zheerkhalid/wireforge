//! Keeping a secret (the SNMP community string) on disk so that only this
//! Windows user on this PC can read it back: Windows' Data Protection API
//! (DPAPI). The stored form is base64 text with a `dpapi:` prefix.

use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

const PREFIX: &str = "dpapi:";
/// Ties the stored value to its purpose (extra entropy for DPAPI).
const ENTROPY: &[u8] = b"WireForge SNMP community";

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let v = B64.iter().position(|b| *b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if out.pbData.is_null() {
        return Vec::new();
    }
    // SAFETY: on success DPAPI returns a LocalAlloc'd buffer of cbData bytes;
    // it is copied and then freed exactly once.
    unsafe {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut core::ffi::c_void));
        v
    }
}

/// Encrypts `secret` for this Windows user. An empty secret stays empty.
pub fn protect(secret: &str) -> Result<String, String> {
    if secret.is_empty() {
        return Ok(String::new());
    }
    let input = blob(secret.as_bytes());
    let entropy = blob(ENTROPY);
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input blobs point at live buffers; DPAPI fills `out`.
    unsafe {
        CryptProtectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
    }
    .map_err(|e| format!("The value could not be protected ({e})."))?;
    Ok(format!("{PREFIX}{}", base64_encode(&take(out))))
}

/// Decrypts what [`protect`] stored. Anything else (or a value from another
/// user or PC) gives `None`.
pub fn unprotect(stored: &str) -> Option<String> {
    let data = base64_decode(stored.strip_prefix(PREFIX)?)?;
    if data.is_empty() {
        return None;
    }
    let input = blob(&data);
    let entropy = blob(ENTROPY);
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in `protect`.
    unsafe {
        CryptUnprotectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
    }
    .ok()?;
    String::from_utf8(take(out)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        for n in 0..70u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(base64_decode(&base64_encode(&data)), Some(data));
        }
        assert_eq!(base64_decode("not base64!"), None);
    }

    #[test]
    fn protect_round_trip_on_this_pc() {
        let stored = protect("an invented community").unwrap_or_default();
        assert!(stored.starts_with("dpapi:"));
        assert!(!stored.contains("invented"));
        assert_eq!(unprotect(&stored).as_deref(), Some("an invented community"));
        assert_eq!(protect(""), Ok(String::new()));
        assert_eq!(unprotect(""), None);
        assert_eq!(unprotect("plain text"), None);
        assert_eq!(unprotect("dpapi:AAAA"), None);
        // Kurdish and Arabic text survives.
        let k = protect("نهێنی سري").unwrap_or_default();
        assert_eq!(unprotect(&k).as_deref(), Some("نهێنی سري"));
    }
}
