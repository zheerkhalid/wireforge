//! Reads the inventory of this PC from WMI and the registry. Read-only:
//! nothing is changed, and `Win32_Product` is never used (asking it makes
//! Windows check, and sometimes repair, every installed MSI package).
//! Takes a few seconds: call it from a background thread.

use crate::model::*;
use crate::parse;
use crate::registry::{Key, View, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use crate::wmi::{self, Row, Value};

const CIMV2: &str = r"root\cimv2";
const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

fn text(row: &Row, name: &str) -> String {
    row.get(name).and_then(Value::as_text).unwrap_or("").to_string()
}

fn num(row: &Row, name: &str) -> u64 {
    row.get(name)
        .and_then(Value::as_i64)
        .map(|v| v.max(0) as u64)
        .unwrap_or(0)
}

fn query(problems: &mut Vec<(String, String)>, part: &str, wql: &str) -> Vec<Row> {
    match wmi::query(CIMV2, wql) {
        Ok(rows) => rows,
        Err(e) => {
            problems.push((part.to_string(), e));
            Vec::new()
        }
    }
}

/// Reads everything. Parts that fail are listed in `problems`.
pub fn read(now_unix: i64) -> ThisPc {
    let mut pc = ThisPc {
        read_at: now_unix,
        ..ThisPc::default()
    };
    let mut problems: Vec<(String, String)> = Vec::new();
    let p = &mut problems;

    // Computer and firmware.
    if let Some(r) = query(p, "Computer", "SELECT Name, Manufacturer, Model, TotalPhysicalMemory, Domain, Workgroup, PartOfDomain FROM Win32_ComputerSystem").first() {
        pc.computer.name = text(r, "Name");
        pc.computer.maker = parse::clean_firmware(&text(r, "Manufacturer"));
        pc.computer.model = parse::clean_firmware(&text(r, "Model"));
        pc.computer.memory_bytes = num(r, "TotalPhysicalMemory");
        let domain = matches!(r.get("PartOfDomain"), Some(Value::Bool(true)));
        pc.computer.membership = if domain {
            format!("Domain {}", text(r, "Domain"))
        } else {
            let wg = text(r, "Workgroup");
            if wg.is_empty() {
                String::new()
            } else {
                format!("Workgroup {wg}")
            }
        };
    }
    if let Some(r) = query(p, "Firmware", "SELECT SMBIOSBIOSVersion, Manufacturer, ReleaseDate, SerialNumber FROM Win32_BIOS").first() {
        let vendor = parse::clean_firmware(&text(r, "Manufacturer"));
        let version = parse::clean_firmware(&text(r, "SMBIOSBIOSVersion"));
        pc.computer.bios = [vendor, version]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        pc.computer.bios_date = parse::wmi_date(&text(r, "ReleaseDate"));
        pc.computer.serial = parse::clean_firmware(&text(r, "SerialNumber"));
    }
    let model = pc.computer.model.to_ascii_lowercase();
    pc.computer.form = if model.contains("virtual") || model.contains("vmware") || model.contains("kvm") {
        "Virtual machine".into()
    } else {
        query(p, "Computer", "SELECT PCSystemType FROM Win32_ComputerSystem")
            .first()
            .map(|r| match num(r, "PCSystemType") {
                1 => "Desktop",
                2 => "Laptop",
                3 => "Workstation",
                4 | 5 | 7 => "Server",
                8 => "Tablet",
                _ => "",
            })
            .unwrap_or("")
            .to_string()
    };

    // Windows.
    if let Some(r) = query(p, "Windows", "SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, MUILanguages, OSLanguage FROM Win32_OperatingSystem").first() {
        let build: u32 = text(r, "BuildNumber").parse().unwrap_or(0);
        pc.os.name = parse::os_name(text(r, "Caption").trim_start_matches("Microsoft ").trim(), build);
        pc.os.build = text(r, "Version");
        pc.os.architecture = text(r, "OSArchitecture");
        pc.os.installed = parse::wmi_date(&text(r, "InstallDate"));
        pc.os.last_boot = parse::wmi_date_time(&text(r, "LastBootUpTime"));
        pc.os.language = match num(r, "OSLanguage") {
            1033 => "English (United States)".into(),
            2057 => "English (United Kingdom)".into(),
            0 => String::new(),
            n => format!("Language code {n}"),
        };
    }
    if let Some(k) = Key::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", View::Native) {
        pc.os.display_version = k.text("DisplayVersion").or_else(|| k.text("ReleaseId")).unwrap_or_default();
        if let (Some(build), Some(ubr)) = (k.text("CurrentBuildNumber"), k.number("UBR")) {
            if pc.os.build.is_empty() || pc.os.build.ends_with(&build) {
                pc.os.build = format!("10.0.{build}.{ubr}");
            }
        }
    }

    // Processor, memory, graphics.
    for r in query(p, "Processor", "SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor") {
        pc.processors.push(Processor {
            name: text(&r, "Name").split_whitespace().collect::<Vec<_>>().join(" "),
            cores: num(&r, "NumberOfCores") as u32,
            threads: num(&r, "NumberOfLogicalProcessors") as u32,
            max_mhz: num(&r, "MaxClockSpeed") as u32,
        });
    }
    for r in query(p, "Memory", "SELECT DeviceLocator, Capacity, ConfiguredClockSpeed, Speed, Manufacturer, PartNumber FROM Win32_PhysicalMemory") {
        let mhz = match num(&r, "ConfiguredClockSpeed") {
            0 => num(&r, "Speed"),
            n => n,
        };
        pc.memory.push(MemoryModule {
            slot: text(&r, "DeviceLocator"),
            bytes: num(&r, "Capacity"),
            mhz: mhz as u32,
            maker: parse::clean_firmware(&text(&r, "Manufacturer")),
            part: parse::clean_firmware(&text(&r, "PartNumber")),
        });
    }
    for r in query(p, "Graphics", "SELECT Name, DriverVersion, DriverDate, CurrentHorizontalResolution, CurrentVerticalResolution FROM Win32_VideoController") {
        let (w, h) = (num(&r, "CurrentHorizontalResolution"), num(&r, "CurrentVerticalResolution"));
        pc.graphics.push(Graphics {
            name: text(&r, "Name"),
            driver: text(&r, "DriverVersion"),
            driver_date: parse::wmi_date(&text(&r, "DriverDate")),
            resolution: if w > 0 && h > 0 { format!("{w} x {h}") } else { String::new() },
        });
    }

    // Drives: the physical disks from the storage namespace (it knows SSD
    // from HDD), the classic class as a fallback.
    match wmi::query(r"root\Microsoft\Windows\Storage", "SELECT FriendlyName, Size, MediaType, BusType FROM MSFT_PhysicalDisk") {
        Ok(rows) if !rows.is_empty() => {
            for r in rows {
                pc.disks.push(Disk {
                    model: text(&r, "FriendlyName"),
                    bytes: num(&r, "Size"),
                    media: match num(&r, "MediaType") {
                        3 => "HDD",
                        4 => "SSD",
                        5 => "SCM",
                        _ => "",
                    }
                    .into(),
                    bus: match num(&r, "BusType") {
                        1 => "SCSI",
                        3 => "ATA",
                        7 => "USB",
                        8 => "RAID",
                        10 => "SAS",
                        11 => "SATA",
                        12 => "SD card",
                        13 => "MMC",
                        15 => "Virtual",
                        17 => "NVMe",
                        _ => "",
                    }
                    .into(),
                });
            }
        }
        _ => {
            for r in query(p, "Drives", "SELECT Model, Size, InterfaceType FROM Win32_DiskDrive") {
                pc.disks.push(Disk {
                    model: text(&r, "Model"),
                    bytes: num(&r, "Size"),
                    media: String::new(),
                    bus: text(&r, "InterfaceType"),
                });
            }
        }
    }
    for r in query(p, "Volumes", "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace, DriveType FROM Win32_LogicalDisk") {
        // Local disks and removable drives; network drives are left out.
        if !matches!(num(&r, "DriveType"), 2 | 3) {
            continue;
        }
        pc.volumes.push(Volume {
            letter: text(&r, "DeviceID"),
            label: text(&r, "VolumeName"),
            file_system: text(&r, "FileSystem"),
            bytes: num(&r, "Size"),
            free_bytes: num(&r, "FreeSpace"),
        });
    }

    // Updates (what Windows lists as installed hotfixes).
    let updates = query(p, "Updates", "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering")
        .into_iter()
        .map(|r| Update {
            id: text(&r, "HotFixID"),
            kind: text(&r, "Description"),
            installed: parse::update_date(&text(&r, "InstalledOn")),
        })
        .collect();
    pc.updates = parse::update_list(updates);

    // Installed programs, from the same registry keys "Apps" in Settings reads.
    let mut entries = Vec::new();
    for (root, view, scope, bits) in [
        (HKEY_LOCAL_MACHINE, View::Bits64, "All users", "64-bit"),
        (HKEY_LOCAL_MACHINE, View::Bits32, "All users", "32-bit"),
        (HKEY_CURRENT_USER, View::Native, "This user", ""),
    ] {
        let Some(key) = Key::open(root, UNINSTALL, view) else {
            continue;
        };
        for name in key.subkeys(5000) {
            let Some(sub) = key.open_sub(&name) else { continue };
            entries.push(parse::UninstallEntry {
                display_name: sub.text("DisplayName").unwrap_or_default(),
                display_version: sub.text("DisplayVersion").unwrap_or_default(),
                publisher: sub.text("Publisher").unwrap_or_default(),
                install_date: sub.text("InstallDate").unwrap_or_default(),
                estimated_size: sub.number("EstimatedSize").unwrap_or(0),
                system_component: sub.number("SystemComponent") == Some(1),
                parent_key: sub.text("ParentKeyName").is_some(),
                release_type: sub.text("ReleaseType").unwrap_or_default(),
                scope,
                bits,
            });
        }
    }
    if entries.is_empty() {
        p.push(("Programs".into(), "the list of installed programs could not be read".into()));
    }
    pc.software = parse::software_list(&entries);
    pc.problems = problems;
    pc
}

#[cfg(test)]
mod tests {
    /// Reads this PC (read-only) and checks the shape; prints nothing about it.
    #[test]
    fn reads_this_pc() {
        let pc = super::read(1_800_000_000);
        assert_eq!(pc.read_at, 1_800_000_000);
        assert!(!pc.processors.is_empty(), "{:?}", pc.problems.iter().map(|p| &p.0).collect::<Vec<_>>());
        assert!(pc.processors.iter().all(|c| c.threads >= c.cores));
        assert!(pc.os.name.starts_with("Windows"));
        assert!(pc.computer.memory_bytes > 0);
        assert!(!pc.volumes.is_empty());
        assert!(pc.volumes.iter().all(|v| v.free_bytes <= v.bytes));
        assert!(!pc.software.is_empty());
        assert!(pc.software.windows(2).all(|w| w[0].name.to_lowercase() <= w[1].name.to_lowercase()));
        assert!(pc.updates.windows(2).all(|w| w[0].installed >= w[1].installed));
    }
}
