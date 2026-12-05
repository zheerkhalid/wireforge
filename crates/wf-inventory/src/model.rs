//! What the inventory of this PC holds. Every struct implements `Default`
//! and `Serialize`, so the page, the demo and the export share one shape.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Computer {
    /// The computer name.
    pub name: String,
    pub maker: String,
    pub model: String,
    /// Desktop, laptop, tablet, virtual machine… (from the enclosure type).
    pub form: String,
    pub serial: String,
    pub bios: String,
    /// `YYYY-MM-DD`
    pub bios_date: String,
    /// "Workgroup WORKGROUP" or "Domain example.local".
    pub membership: String,
    pub memory_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Os {
    /// "Windows 11 Pro"
    pub name: String,
    /// "24H2"
    pub display_version: String,
    /// "10.0.26100.2605"
    pub build: String,
    /// "64-bit"
    pub architecture: String,
    /// `YYYY-MM-DD`
    pub installed: String,
    /// `YYYY-MM-DD HH:MM`
    pub last_boot: String,
    pub language: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Processor {
    pub name: String,
    pub cores: u32,
    pub threads: u32,
    pub max_mhz: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryModule {
    pub slot: String,
    pub bytes: u64,
    pub mhz: u32,
    pub maker: String,
    pub part: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Graphics {
    pub name: String,
    pub driver: String,
    /// `YYYY-MM-DD`
    pub driver_date: String,
    /// "1920 x 1080" for the current mode, empty when not shown.
    pub resolution: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Disk {
    pub model: String,
    pub bytes: u64,
    /// "SSD", "HDD", or empty when Windows does not say.
    pub media: String,
    /// "NVMe", "SATA", "USB"…
    pub bus: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Volume {
    /// "C:"
    pub letter: String,
    pub label: String,
    pub file_system: String,
    pub bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Software {
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// `YYYY-MM-DD`, empty when unknown.
    pub installed: String,
    /// Size in KB as the installer reported it (0 = unknown).
    pub size_kb: u64,
    /// "All users" or "This user".
    pub scope: String,
    /// "64-bit" or "32-bit".
    pub bits: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Update {
    /// "KB5048667"
    pub id: String,
    /// "Security Update", "Update"…
    pub kind: String,
    /// `YYYY-MM-DD`, empty when unknown.
    pub installed: String,
}

/// The inventory of this PC.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThisPc {
    /// Unix seconds when it was read.
    pub read_at: i64,
    pub computer: Computer,
    pub os: Os,
    pub processors: Vec<Processor>,
    pub memory: Vec<MemoryModule>,
    pub graphics: Vec<Graphics>,
    pub disks: Vec<Disk>,
    pub volumes: Vec<Volume>,
    pub software: Vec<Software>,
    pub updates: Vec<Update>,
    /// Parts that could not be read: `(part, reason)`.
    pub problems: Vec<(String, String)>,
}
