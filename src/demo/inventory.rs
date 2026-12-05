//! An invented inventory of "this PC" for `--demo`. Names, serial numbers
//! and programs are made up.

use wf_inventory::{Computer, Disk, Graphics, MemoryModule, Os, Processor, Software, ThisPc, Update, Volume};

const GB: u64 = 1 << 30;

pub fn this_pc(now: i64) -> ThisPc {
    let app = |name: &str, version: &str, publisher: &str, installed: &str, mb: u64, scope: &str| Software {
        name: name.into(),
        version: version.into(),
        publisher: publisher.into(),
        installed: installed.into(),
        size_kb: mb * 1024,
        scope: scope.into(),
        bits: "64-bit".into(),
    };
    let update = |id: &str, kind: &str, installed: &str| Update {
        id: id.into(),
        kind: kind.into(),
        installed: installed.into(),
    };
    let mut software = vec![
        app("Atlas Office Suite", "16.0.18227", "Atlas Software", "2026-09-14", 2_840, "All users"),
        app("Brightline Browser", "131.0.2903", "Brightline", "2026-11-28", 610, "All users"),
        app("Cedar Notes", "8.4.1", "Cedar Apps", "2026-03-02", 96, "This user"),
        app("Driftwood Photo Editor", "5.2.0", "Driftwood Studio", "2026-06-19", 1_210, "All users"),
        app("Ember Music", "3.11.7", "Ember Media", "2026-10-03", 340, "This user"),
        app("Fjord Backup", "2.9.3", "Fjord Labs", "2026-01-22", 145, "All users"),
        app("Granite Code Editor", "1.96.2", "Granite Tools", "2026-11-30", 420, "This user"),
        app("Harbor VPN", "4.0.12", "Harbor Networks", "2026-08-11", 88, "All users"),
        app("Juniper PDF Reader", "24.4.2", "Juniper Docs", "2026-07-05", 512, "All users"),
        app("Kestrel Video Player", "3.0.21", "Kestrel Project", "2026-02-17", 160, "All users"),
        app("Lantern Password Safe", "2.57", "Lantern Security", "2026-05-27", 34, "All users"),
        app("Meadow Chat", "1.42.0", "Meadow", "2026-11-12", 290, "This user"),
        app("Northwind Storage Client", "7.2.1", "Northwind Devices", "2026-04-09", 72, "All users"),
        app("Orchid Archive Tool", "24.08", "Orchid Utilities", "2025-12-30", 6, "All users"),
        app("Pinecone Graphics Driver Panel", "32.0.15", "Pinecone Graphics", "2026-10-21", 980, "All users"),
        app("Quartz Runtime 8", "8.0.11", "Quartz Platform", "2026-11-13", 70, "All users"),
        app("Tallgrass Printer Software", "4.12.0", "Tallgrass Peripherals", "2026-03-15", 254, "All users"),
    ];
    software[13].bits = "32-bit".into();
    ThisPc {
        read_at: now - 40,
        computer: Computer {
            name: "STUDY-PC".into(),
            maker: "Riverstone Computers".into(),
            model: "Riverstone Pro 14".into(),
            form: "Laptop".into(),
            serial: "RS14-0000-DEMO".into(),
            bios: "Riverstone 1.18.0".into(),
            bios_date: "2026-04-22".into(),
            membership: "Workgroup HOME".into(),
            memory_bytes: 32 * GB,
        },
        os: Os {
            name: "Windows 11 Pro".into(),
            display_version: "24H2".into(),
            build: "10.0.26100.2605".into(),
            architecture: "64-bit".into(),
            installed: "2025-11-03".into(),
            last_boot: "2026-12-05 08:12".into(),
            language: "English (United Kingdom)".into(),
        },
        processors: vec![Processor {
            name: "Example Core 7 255U".into(),
            cores: 12,
            threads: 14,
            max_mhz: 4_800,
        }],
        memory: vec![
            MemoryModule {
                slot: "DIMM A".into(),
                bytes: 16 * GB,
                mhz: 5_600,
                maker: "Bluepine".into(),
                part: "BP5-16G".into(),
            },
            MemoryModule {
                slot: "DIMM B".into(),
                bytes: 16 * GB,
                mhz: 5_600,
                maker: "Bluepine".into(),
                part: "BP5-16G".into(),
            },
        ],
        graphics: vec![Graphics {
            name: "Pinecone Iris Graphics".into(),
            driver: "32.0.101.6299".into(),
            driver_date: "2026-10-21".into(),
            resolution: "2880 x 1800".into(),
        }],
        disks: vec![Disk {
            model: "Bluepine NV4 1TB".into(),
            bytes: 1_000 * 1_000_000_000,
            media: "SSD".into(),
            bus: "NVMe".into(),
        }],
        volumes: vec![
            Volume {
                letter: "C:".into(),
                label: "Windows".into(),
                file_system: "NTFS".into(),
                bytes: 930 * GB,
                free_bytes: 412 * GB,
            },
            Volume {
                letter: "E:".into(),
                // Kurdish: "photos".
                label: "وێنەکان".into(),
                file_system: "exFAT".into(),
                bytes: 238 * GB,
                free_bytes: 31 * GB,
            },
        ],
        software,
        updates: vec![
            update("KB5048667", "Security Update", "2026-11-12"),
            update("KB5046617", "Security Update", "2026-10-15"),
            update("KB5044284", "Update", "2026-10-02"),
            update("KB5043080", "Security Update", "2026-09-10"),
            update("KB5042098", "Update", "2026-08-21"),
        ],
        problems: Vec::new(),
    }
}
