//! WireForge inventory of this PC: hardware, Windows, drives, updates and
//! installed programs, read from WMI and the registry. Read-only.
//!
//! Only this PC is ever read. Inventory of other computers over the network
//! (remote WMI with stored credentials) is deliberately not part of
//! WireForge; see the README.

pub mod collect;
pub mod model;
pub mod parse;
pub mod registry;
pub mod secret;
pub mod wmi;

pub use model::*;

/// Reads the inventory once and reports counts only (no names, serial
/// numbers or versions).
pub fn selftest(now_unix: i64) -> Vec<(String, Result<String, String>)> {
    let started = std::time::Instant::now();
    let pc = collect::read(now_unix);
    let ms = started.elapsed().as_millis();
    let known = |s: &str| if s.is_empty() { "unknown" } else { "known" };
    let mut out = vec![
        (
            "this pc".to_string(),
            Ok(format!(
                "read in {ms} ms: computer name {}, maker {}, model {}, firmware {}, Windows {}, version {}, build {}",
                known(&pc.computer.name),
                known(&pc.computer.maker),
                known(&pc.computer.model),
                known(&pc.computer.bios),
                known(&pc.os.name),
                known(&pc.os.display_version),
                known(&pc.os.build),
            )),
        ),
        (
            "hardware".to_string(),
            Ok(format!(
                "{} processors, {} memory modules, {} graphics adapters, {} disks, {} volumes",
                pc.processors.len(),
                pc.memory.len(),
                pc.graphics.len(),
                pc.disks.len(),
                pc.volumes.len()
            )),
        ),
        (
            "software".to_string(),
            if pc.software.is_empty() {
                Err("no installed programs were found".to_string())
            } else {
                Ok(format!(
                    "{} programs ({} with a version, {} with a date), {} updates",
                    pc.software.len(),
                    pc.software.iter().filter(|s| !s.version.is_empty()).count(),
                    pc.software.iter().filter(|s| !s.installed.is_empty()).count(),
                    pc.updates.len()
                ))
            },
        ),
    ];
    out.push((
        "inventory problems".to_string(),
        if pc.problems.is_empty() {
            Ok("none".to_string())
        } else {
            Ok(format!(
                "{} parts could not be read: {}",
                pc.problems.len(),
                pc.problems.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>().join(", ")
            ))
        },
    ));
    out
}
