//! Turning what Windows reports into tidy values (pure, unit-tested).

use crate::model::{Software, Update};

/// WMI's `20240131093015.000000+180` -> `2024-01-31`.
pub fn wmi_date(raw: &str) -> String {
    let d: String = raw.trim().chars().take(8).collect();
    iso_from_digits(&d)
}

/// WMI's `20240131093015.000000+180` -> `2024-01-31 09:30`.
pub fn wmi_date_time(raw: &str) -> String {
    let raw = raw.trim();
    let date = wmi_date(raw);
    if date.is_empty() {
        return date;
    }
    let time: String = raw.chars().skip(8).take(4).collect();
    if time.len() == 4 && time.chars().all(|c| c.is_ascii_digit()) {
        format!("{date} {}:{}", &time[..2], &time[2..])
    } else {
        date
    }
}

/// `20240131` -> `2024-01-31`; anything else gives an empty text.
pub fn iso_from_digits(d: &str) -> String {
    if d.len() != 8 || !d.chars().all(|c| c.is_ascii_digit()) {
        return String::new();
    }
    let (y, m, day) = (&d[..4], &d[4..6], &d[6..8]);
    let (Ok(yn), Ok(mn), Ok(dn)) = (y.parse::<u32>(), m.parse::<u32>(), day.parse::<u32>()) else {
        return String::new();
    };
    if !(1980..=2200).contains(&yn) || !(1..=12).contains(&mn) || !(1..=31).contains(&dn) {
        return String::new();
    }
    format!("{y}-{m}-{day}")
}

/// The update dates Windows stores: `1/31/2024`, `20240131`, or (on some
/// systems) a hexadecimal FILETIME such as `01da5432a1b2c3d4`.
pub fn update_date(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    if raw.contains('/') {
        let parts: Vec<&str> = raw.split('/').map(str::trim).collect();
        if let [m, d, y] = parts.as_slice() {
            if let (Ok(m), Ok(d), Ok(y)) = (m.parse::<u32>(), d.parse::<u32>(), y.parse::<u32>()) {
                return iso_from_digits(&format!("{y:04}{m:02}{d:02}"));
            }
        }
        return String::new();
    }
    if raw.len() == 8 && raw.chars().all(|c| c.is_ascii_digit()) {
        return iso_from_digits(raw);
    }
    if raw.len() >= 15 && raw.len() <= 16 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(ft) = u64::from_str_radix(raw, 16) {
            return iso_from_unix(filetime_to_unix(ft));
        }
    }
    String::new()
}

/// FILETIME (100 ns since 1601) to Unix seconds.
pub fn filetime_to_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

/// Unix seconds (UTC) to `YYYY-MM-DD`.
pub fn iso_from_unix(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    let days = unix.div_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    iso_from_digits(&format!("{y:04}{m:02}{d:02}"))
}

/// The enclosure type numbers of SMBIOS in words.
pub fn chassis_word(code: i64) -> &'static str {
    match code {
        3..=7 | 13 | 15 | 16 | 24 | 35 => "Desktop",
        8..=10 | 14 | 31 | 32 => "Laptop",
        11 => "Handheld",
        30 => "Tablet",
        17 | 23 | 28 | 29 => "Server",
        34 => "Embedded PC",
        36 => "Stick PC",
        _ => "",
    }
}

/// Removes padding and placeholder text manufacturers leave in firmware.
pub fn clean_firmware(raw: &str) -> String {
    let t = raw.trim().trim_matches(char::from(0)).trim();
    let lower = t.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "system product name",
        "system manufacturer",
        "system serial number",
        "not applicable",
        "not specified",
        "none",
        "0",
        "123456789",
        "o.e.m.",
        "oem",
        "invalid",
    ];
    if PLACEHOLDERS.contains(&lower.as_str()) {
        return String::new();
    }
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// One entry of an `Uninstall` registry key, as read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallEntry {
    pub display_name: String,
    pub display_version: String,
    pub publisher: String,
    pub install_date: String,
    pub estimated_size: u64,
    pub system_component: bool,
    pub parent_key: bool,
    pub release_type: String,
    pub scope: &'static str,
    pub bits: &'static str,
}

/// The installed programs a user would recognise, as Settings > Apps shows
/// them: entries without a name, system components and updates of other
/// programs are left out; the same program listed twice is kept once.
/// Sorted by name.
pub fn software_list(entries: &[UninstallEntry]) -> Vec<Software> {
    let mut out: Vec<Software> = Vec::new();
    for e in entries {
        let name = e.display_name.trim();
        if name.is_empty() || e.system_component || e.parent_key {
            continue;
        }
        let rt = e.release_type.to_ascii_lowercase();
        if rt.contains("update") || rt.contains("hotfix") {
            continue;
        }
        let version = e.display_version.trim().to_string();
        if out
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name) && s.version == version)
        {
            continue;
        }
        out.push(Software {
            name: name.chars().take(200).collect(),
            version,
            publisher: e.publisher.trim().to_string(),
            installed: iso_from_digits(e.install_date.trim()),
            size_kb: e.estimated_size,
            scope: e.scope.to_string(),
            bits: e.bits.to_string(),
        });
    }
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.version.cmp(&b.version))
    });
    out
}

/// Updates sorted newest first, each id once.
pub fn update_list(mut list: Vec<Update>) -> Vec<Update> {
    list.retain(|u| !u.id.trim().is_empty());
    for u in &mut list {
        u.id = u.id.trim().to_string();
    }
    list.sort_by(|a, b| b.installed.cmp(&a.installed).then(a.id.cmp(&b.id)));
    let mut seen: Vec<String> = Vec::new();
    list.retain(|u| {
        if seen.iter().any(|s| s.eq_ignore_ascii_case(&u.id)) {
            false
        } else {
            seen.push(u.id.clone());
            true
        }
    });
    list
}

/// `Windows 10 Pro` on a build of 22000 or later is Windows 11 (the product
/// name in the registry was never changed).
pub fn os_name(product: &str, build: u32) -> String {
    let p = product.trim();
    if build >= 22_000 && p.starts_with("Windows 10") {
        p.replacen("Windows 10", "Windows 11", 1)
    } else {
        p.to_string()
    }
}

/// Bytes in the binary units people know ("16 GB", "512 GB", "1.8 TB").
pub fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 || (v - v.round()).abs() < 0.05 {
        format!("{:.0} {}", v, UNITS[i])
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_dates() {
        assert_eq!(wmi_date("20240131093015.000000+180"), "2024-01-31");
        assert_eq!(wmi_date_time("20240131093015.000000+180"), "2024-01-31 09:30");
        assert_eq!(wmi_date_time("20240131"), "2024-01-31");
        assert_eq!(wmi_date(""), "");
        assert_eq!(wmi_date("garbage"), "");
        assert_eq!(wmi_date("20241341000000.000000+000"), "");
        assert_eq!(wmi_date("19000101000000.000000+000"), "");
    }

    #[test]
    fn update_dates() {
        assert_eq!(update_date("1/31/2024"), "2024-01-31");
        assert_eq!(update_date("12/5/2026"), "2026-12-05");
        assert_eq!(update_date("20240131"), "2024-01-31");
        assert_eq!(update_date(""), "");
        assert_eq!(update_date("31/31/2024"), "");
        assert_eq!(update_date("a/b/c"), "");
        // 2024-01-31 00:00 UTC as a hexadecimal FILETIME.
        let ft = (1_706_659_200u64 + 11_644_473_600) * 10_000_000;
        assert_eq!(update_date(&format!("{ft:016x}")), "2024-01-31");
        assert_eq!(update_date("zzzzzzzzzzzzzzzz"), "");
        assert_eq!(iso_from_unix(0), "");
        assert_eq!(iso_from_unix(951_782_400), "2000-02-29");
        assert_eq!(iso_from_unix(1_798_675_200), "2026-12-31");
    }

    #[test]
    fn firmware_text() {
        assert_eq!(clean_firmware("  To Be Filled By O.E.M. "), "");
        assert_eq!(clean_firmware("System Serial Number"), "");
        assert_eq!(clean_firmware("Default string"), "");
        assert_eq!(clean_firmware("Kestrel   Systems\0"), "Kestrel Systems");
        assert_eq!(chassis_word(3), "Desktop");
        assert_eq!(chassis_word(10), "Laptop");
        assert_eq!(chassis_word(30), "Tablet");
        assert_eq!(chassis_word(2), "");
    }

    fn entry(name: &str, version: &str) -> UninstallEntry {
        UninstallEntry {
            display_name: name.into(),
            display_version: version.into(),
            scope: "All users",
            bits: "64-bit",
            ..Default::default()
        }
    }

    #[test]
    fn software_like_settings_shows_it() {
        let mut hidden = entry("Runtime helper", "1.0");
        hidden.system_component = true;
        let mut patch = entry("Office patch", "1");
        patch.parent_key = true;
        let mut update = entry("Security Update for Thing", "2");
        update.release_type = "Security Update".into();
        let mut dated = entry("  zebra paint ", "3.1");
        dated.install_date = "20251102".into();
        dated.publisher = " Stripe Arts ".into();
        dated.estimated_size = 2048;
        let list = software_list(&[
            entry("Alpha", "2.0"),
            hidden,
            patch,
            update,
            entry("", "1"),
            dated,
            entry("alpha", "2.0"), // the same program from the 32-bit key
            entry("Alpha", "1.9"), // another version: kept
            entry("کۆدی کوردی", "1.0"),
        ]);
        let names: Vec<(&str, &str)> = list.iter().map(|s| (s.name.as_str(), s.version.as_str())).collect();
        assert_eq!(
            names,
            vec![("Alpha", "1.9"), ("Alpha", "2.0"), ("zebra paint", "3.1"), ("کۆدی کوردی", "1.0")]
        );
        let z = &list[2];
        assert_eq!((z.installed.as_str(), z.publisher.as_str(), z.size_kb), ("2025-11-02", "Stripe Arts", 2048));
        assert_eq!(list[0].scope, "All users");
    }

    #[test]
    fn updates_newest_first_once() {
        let u = |id: &str, d: &str| Update { id: id.into(), kind: "Update".into(), installed: d.into() };
        let list = update_list(vec![
            u("KB1", "2024-01-01"),
            u("KB3", "2025-06-01"),
            u(" kb3 ", "2025-06-01"),
            u("", "2025-01-01"),
            u("KB2", ""),
        ]);
        let ids: Vec<&str> = list.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(ids, vec!["KB3", "KB1", "KB2"]);
    }

    #[test]
    fn windows_eleven_names() {
        assert_eq!(os_name("Windows 10 Pro", 26100), "Windows 11 Pro");
        assert_eq!(os_name("Windows 10 Pro", 19045), "Windows 10 Pro");
        assert_eq!(os_name("Windows Server 2022 Standard", 20348), "Windows Server 2022 Standard");
    }

    #[test]
    fn sizes() {
        assert_eq!(size_text(0), "0 B");
        assert_eq!(size_text(16 * 1024 * 1024 * 1024), "16 GB");
        assert_eq!(size_text(512_110_190_592), "477 GB");
        assert_eq!(size_text(2_000_398_934_016), "1.8 TB");
        assert_eq!(size_text(1536), "1.5 KB");
    }
}
