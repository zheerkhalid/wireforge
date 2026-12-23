//! The inventory of this PC: hardware, Windows, drives, network adapters,
//! updates and installed programs. Read on demand, read-only, kept in memory
//! only (it is not saved; Export writes it to a file the user picks).

use super::app::App;
use super::bidi;
use super::charts;
use super::devices_view::DevicesPage;
use super::theme::{pal, regular, semibold, Icon};
use super::widgets::{self, Col};
use crate::{export, fmt};
use eframe::egui::{self, vec2, RichText, Ui};
use std::sync::mpsc::channel;
use wf_inventory::parse::size_text;
use wf_inventory::{Software, ThisPc};
use wf_traffic::AdapterInfo;

// --------------------------------------------------------------------------------------
// Pure helpers
// --------------------------------------------------------------------------------------

/// "Intel Core i5 (6 cores, 12 threads, up to 3.5 GHz)"
pub fn processor_text(pc: &ThisPc) -> String {
    match pc.processors.as_slice() {
        [] => String::new(),
        [c] => {
            let mut parts = Vec::new();
            if c.cores > 0 {
                parts.push(format!("{} cores", c.cores));
            }
            if c.threads > 0 {
                parts.push(format!("{} threads", c.threads));
            }
            if c.max_mhz > 0 {
                parts.push(format!("up to {:.1} GHz", f64::from(c.max_mhz) / 1000.0));
            }
            if parts.is_empty() {
                c.name.clone()
            } else {
                format!("{} ({})", c.name, parts.join(", "))
            }
        }
        many => format!("{} x {}", many.len(), many[0].name),
    }
}

/// "16 GB in 2 modules at 3200 MHz"
pub fn memory_text(pc: &ThisPc) -> String {
    let installed: u64 = pc.memory.iter().map(|m| m.bytes).sum();
    let total = if installed > 0 { installed } else { pc.computer.memory_bytes };
    if total == 0 {
        return String::new();
    }
    let mut s = size_text(total);
    match pc.memory.len() {
        0 => {}
        1 => s.push_str(" in 1 module"),
        n => s.push_str(&format!(" in {n} modules")),
    }
    if let Some(mhz) = pc.memory.iter().map(|m| m.mhz).filter(|m| *m > 0).max() {
        s.push_str(&format!(" at {mhz} MHz"));
    }
    s
}

/// Total size and free space of the volumes.
pub fn storage_text(pc: &ThisPc) -> String {
    let total: u64 = pc.volumes.iter().map(|v| v.bytes).sum();
    let free: u64 = pc.volumes.iter().map(|v| v.free_bytes).sum();
    if total == 0 {
        return String::new();
    }
    format!("{} free of {}", size_text(free), size_text(total))
}

/// "Windows 11 Pro 24H2 (build 26100.2605)"
pub fn windows_text(pc: &ThisPc) -> String {
    let mut s = pc.os.name.clone();
    if !pc.os.display_version.is_empty() {
        s.push(' ');
        s.push_str(&pc.os.display_version);
    }
    let build = pc.os.build.strip_prefix("10.0.").unwrap_or(&pc.os.build);
    if !build.is_empty() {
        s.push_str(&format!(" (build {build})"));
    }
    s
}

pub fn software_matches(s: &Software, needle: &str) -> bool {
    let n = needle.trim().to_lowercase();
    n.is_empty()
        || s.name.to_lowercase().contains(&n)
        || s.publisher.to_lowercase().contains(&n)
        || s.version.to_lowercase().contains(&n)
}

/// The inventory as export tables.
pub fn inventory_tables(pc: &ThisPc, adapters: &[AdapterInfo]) -> Vec<export::Table> {
    let mut summary = export::Table::new("This PC", &["Item", "Value"]);
    for (k, v) in [
        ("Computer name", pc.computer.name.clone()),
        ("Maker", pc.computer.maker.clone()),
        ("Model", pc.computer.model.clone()),
        ("Kind", pc.computer.form.clone()),
        ("Serial number", pc.computer.serial.clone()),
        ("Firmware", pc.computer.bios.clone()),
        ("Firmware date", pc.computer.bios_date.clone()),
        ("Network membership", pc.computer.membership.clone()),
        ("Windows", windows_text(pc)),
        ("Architecture", pc.os.architecture.clone()),
        ("Windows installed", pc.os.installed.clone()),
        ("Last start", pc.os.last_boot.clone()),
        ("Processor", processor_text(pc)),
        ("Memory", memory_text(pc)),
        ("Storage", storage_text(pc)),
    ] {
        summary.push(vec![k.to_string(), v]);
    }
    let mut memory = export::Table::new("Memory modules", &["Slot", "Size", "Speed (MHz)", "Maker", "Part number"]);
    for m in &pc.memory {
        memory.push(vec![m.slot.clone(), size_text(m.bytes), m.mhz.to_string(), m.maker.clone(), m.part.clone()]);
    }
    let mut graphics = export::Table::new("Graphics", &["Name", "Driver", "Driver date", "Resolution"]);
    for g in &pc.graphics {
        graphics.push(vec![g.name.clone(), g.driver.clone(), g.driver_date.clone(), g.resolution.clone()]);
    }
    let mut disks = export::Table::new("Disks", &["Model", "Size", "Type", "Connection"]);
    for d in &pc.disks {
        disks.push(vec![d.model.clone(), size_text(d.bytes), d.media.clone(), d.bus.clone()]);
    }
    let mut volumes = export::Table::new("Volumes", &["Drive", "Label", "File system", "Size", "Free"]);
    for v in &pc.volumes {
        volumes.push(vec![v.letter.clone(), v.label.clone(), v.file_system.clone(), size_text(v.bytes), size_text(v.free_bytes)]);
    }
    let mut nics = export::Table::new("Network adapters", &["Name", "Description", "MAC address", "IPv4 addresses", "Status", "Speed"]);
    for a in adapters {
        nics.push(vec![
            a.name.clone(),
            a.description.clone(),
            a.mac.clone(),
            a.ipv4.iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect::<Vec<_>>().join(", "),
            if a.up { "Connected" } else { "Not connected" }.to_string(),
            if a.rx_link_bps.max(a.tx_link_bps) > 0 { fmt::link_speed(a.rx_link_bps.max(a.tx_link_bps)) } else { String::new() },
        ]);
    }
    let mut updates = export::Table::new("Updates", &["Update", "Kind", "Installed"]);
    for u in &pc.updates {
        updates.push(vec![u.id.clone(), u.kind.clone(), u.installed.clone()]);
    }
    let mut software = export::Table::new("Installed programs", &["Name", "Version", "Publisher", "Installed", "Size", "For", "Kind"]);
    for s in &pc.software {
        software.push(vec![
            s.name.clone(),
            s.version.clone(),
            s.publisher.clone(),
            s.installed.clone(),
            if s.size_kb > 0 { size_text(s.size_kb * 1024) } else { String::new() },
            s.scope.clone(),
            s.bits.clone(),
        ]);
    }
    vec![summary, memory, graphics, disks, volumes, nics, updates, software]
}

// --------------------------------------------------------------------------------------
// The view
// --------------------------------------------------------------------------------------

impl DevicesPage {
    fn read_inventory(&mut self, app: &App, ctx: &egui::Context) {
        if self.inventory_rx.is_some() || app.demo {
            return;
        }
        let (tx, rx) = channel();
        let (now, ctx) = (app.now, ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(wf_inventory::collect::read(now));
            ctx.request_repaint();
        });
        self.inventory_rx = Some(rx);
    }

    pub(super) fn thispc_ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        // Read the first time the view is opened: local, read-only, a few seconds.
        if self.inventory.is_none() && self.inventory_rx.is_none() {
            self.read_inventory(app, &ctx);
        }
        let Some(pc) = self.inventory.clone() else {
            widgets::card(ui, |ui| {
                ui.allocate_ui(vec2(ui.available_width(), 260.0), |ui| {
                    widgets::busy_state(
                        ui,
                        "Reading this PC",
                        "Hardware, Windows, drives, updates and installed programs. Nothing is changed and nothing leaves the PC.",
                    );
                });
            });
            return;
        };
        let reading = self.inventory_rx.is_some();
        App::scroll(ui, "this-pc", |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "The inventory of this PC, read from Windows {}. It stays on this PC unless you export it.",
                            fmt::ago(app.now, pc.read_at)
                        ))
                        .size(13.0)
                        .color(p.muted),
                    )
                    .wrap(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::ghost_button_enabled(ui, &Icon::REFRESH.with(if reading { "Reading…" } else { "Read again" }), !reading).clicked() {
                        if app.demo {
                            app.toast("Demo mode: this PC is not read.", false);
                        } else {
                            self.read_inventory(app, &ctx);
                        }
                    }
                });
            });
            ui.add_space(8.0);
            if !pc.problems.is_empty() {
                widgets::notice(
                    ui,
                    Icon::INFO,
                    p.info,
                    &format!(
                        "Some parts could not be read: {}. The rest is shown.",
                        pc.problems.iter().map(|(part, _)| part.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                );
                ui.add_space(8.0);
            }
            // Four tiles.
            widgets::columns_n(ui, 4, |i, ui| {
                widgets::card(ui, |ui| {
                    let (caption, value, note) = match i {
                        0 => ("Windows", format!("{} {}", pc.os.name.trim_start_matches("Windows "), pc.os.display_version), pc.os.architecture.clone()),
                        1 => (
                            "Processor",
                            pc.processors.first().map(|c| format!("{} cores", c.cores)).unwrap_or_default(),
                            pc.processors.first().map(|c| c.name.clone()).unwrap_or_default(),
                        ),
                        2 => ("Memory", size_text(pc.computer.memory_bytes.max(pc.memory.iter().map(|m| m.bytes).sum())), match pc.memory.len() {
                            1 => "1 module".to_string(),
                            n => format!("{n} modules"),
                        }),
                        _ => ("Programs", pc.software.len().to_string(), format!("{} updates", pc.updates.len())),
                    };
                    charts::stat(ui, caption, &value, &note);
                });
            });
            ui.add_space(10.0);
            widgets::columns_n(ui, 2, |i, ui| {
                if i == 0 {
                    widgets::titled_card(ui, "Computer", |_| {}, |ui| {
                        widgets::kv(ui, "Name", &pc.computer.name);
                        widgets::kv(ui, "Maker", &pc.computer.maker);
                        widgets::kv(ui, "Model", &pc.computer.model);
                        widgets::kv(ui, "Kind", &pc.computer.form);
                        widgets::kv(ui, "Serial number", &pc.computer.serial);
                        widgets::kv(ui, "Firmware", &pc.computer.bios);
                        widgets::kv(ui, "Firmware date", &pc.computer.bios_date);
                        widgets::kv(ui, "On the network as", &pc.computer.membership);
                    });
                } else {
                    widgets::titled_card(ui, "Windows", |_| {}, |ui| {
                        widgets::kv(ui, "Edition", &pc.os.name);
                        widgets::kv(ui, "Version", &pc.os.display_version);
                        widgets::kv(ui, "Build", &pc.os.build);
                        widgets::kv(ui, "Architecture", &pc.os.architecture);
                        widgets::kv(ui, "Installed", &pc.os.installed);
                        widgets::kv(ui, "Last start", &pc.os.last_boot);
                        widgets::kv(ui, "Language", &pc.os.language);
                        widgets::kv(ui, "Latest update", &pc.updates.first().map(|u| if u.installed.is_empty() { u.id.clone() } else { format!("{} ({})", u.id, u.installed) }).unwrap_or_default());
                    });
                }
            });
            ui.add_space(10.0);
            widgets::columns_n(ui, 2, |i, ui| {
                if i == 0 {
                    widgets::titled_card(ui, "Processor and memory", |_| {}, |ui| {
                        widgets::kv(ui, "Processor", &processor_text(&pc));
                        widgets::kv(ui, "Memory", &memory_text(&pc));
                        for m in &pc.memory {
                            let label = if m.slot.is_empty() { "Module".to_string() } else { m.slot.clone() };
                            let mut value = size_text(m.bytes);
                            if !m.maker.is_empty() {
                                value.push_str(&format!(", {}", m.maker));
                            }
                            if !m.part.is_empty() {
                                value.push_str(&format!(" {}", m.part));
                            }
                            widgets::kv(ui, &label, &value);
                        }
                        for g in &pc.graphics {
                            let mut value = g.name.clone();
                            if !g.driver.is_empty() {
                                value.push_str(&format!(" (driver {})", g.driver));
                            }
                            widgets::kv(ui, "Graphics", &value);
                        }
                    });
                } else {
                    widgets::titled_card(ui, "Drives", |_| {}, |ui| {
                        for d in &pc.disks {
                            let kind = [d.media.as_str(), d.bus.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ");
                            let value = if kind.is_empty() { size_text(d.bytes) } else { format!("{}, {kind}", size_text(d.bytes)) };
                            widgets::kv(ui, &d.model, &value);
                        }
                        ui.add_space(4.0);
                        for v in &pc.volumes {
                            let used = v.bytes.saturating_sub(v.free_bytes);
                            let fraction = if v.bytes > 0 { used as f32 / v.bytes as f32 } else { 0.0 };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&v.letter).font(semibold(13.0)));
                                if bidi::needs_native(&v.label) {
                                    bidi::label(ui, &v.label, 12.5, false, p.muted);
                                } else {
                                    ui.label(RichText::new(&v.label).size(12.5).color(p.muted));
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("{} free of {}", size_text(v.free_bytes), size_text(v.bytes)))
                                            .size(12.5)
                                            .color(p.muted),
                                    );
                                });
                            });
                            let color = if fraction > 0.9 { p.danger } else if fraction > 0.75 { p.warn } else { p.accent };
                            charts::meter_bar(ui, fraction, color, 6.0);
                            ui.add_space(4.0);
                        }
                    });
                }
            });
            ui.add_space(10.0);
            widgets::columns_n(ui, 2, |i, ui| {
                if i == 0 {
                    widgets::titled_card(ui, "Network adapters", |_| {}, |ui| {
                        let list: Vec<&AdapterInfo> = app.adapters.iter().filter(|a| a.physical || a.up).collect();
                        if list.is_empty() {
                            ui.label(RichText::new("No adapters were found.").color(p.faint));
                        }
                        for a in list {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(if a.kind == wf_traffic::AdapterKind::WiFi { Icon::WIFI.glyph() } else { Icon::ETHERNET.glyph() })
                                        .size(14.0)
                                        .color(if a.up { p.accent } else { p.faint }),
                                );
                                ui.label(RichText::new(&a.name).font(semibold(13.0)));
                                ui.label(RichText::new(&a.description).size(12.0).color(p.faint));
                            });
                            let ip = a.ipv4.iter().map(|n| n.addr.to_string()).collect::<Vec<_>>().join(", ");
                            let line = [
                                if a.up { "Connected".to_string() } else { "Not connected".to_string() },
                                ip,
                                a.mac.clone(),
                                if a.rx_link_bps.max(a.tx_link_bps) > 0 { fmt::link_speed(a.rx_link_bps.max(a.tx_link_bps)) } else { String::new() },
                            ]
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join("  \u{b7}  ");
                            ui.label(RichText::new(line).size(12.5).color(p.muted));
                            ui.add_space(4.0);
                        }
                    });
                } else {
                    let shown = if self.show_all_updates { pc.updates.len() } else { pc.updates.len().min(8) };
                    widgets::titled_card(
                        ui,
                        "Updates",
                        |ui| {
                            if pc.updates.len() > 8
                                && ui.link(if self.show_all_updates { "Show fewer" } else { "Show all" }).clicked()
                            {
                                self.show_all_updates = !self.show_all_updates;
                            }
                        },
                        |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new("Updates Windows lists as installed hotfixes (feature updates and Store apps are not in this list).")
                                        .size(12.0)
                                        .color(p.faint),
                                )
                                .wrap(),
                            );
                            if pc.updates.is_empty() {
                                ui.label(RichText::new("None listed.").color(p.faint));
                            }
                            for u in pc.updates.iter().take(shown) {
                                widgets::kv(ui, &u.id, &format!("{}  {}", u.installed, u.kind));
                            }
                        },
                    );
                }
            });
            ui.add_space(10.0);
            self.software_card(ui, &pc);
        });
    }

    fn software_card(&mut self, ui: &mut Ui, pc: &ThisPc) {
        let p = pal(ui);
        let list: Vec<&Software> = pc.software.iter().filter(|s| software_matches(s, &self.software_search)).collect();
        let total = pc.software.len();
        widgets::titled_card(
            ui,
            &format!("Installed programs ({total})"),
            |ui| {
                widgets::search_box(ui, &mut self.software_search, "Search programs", 220.0);
            },
            |ui| {
                let cols = [
                    Col::flex("Name", 1.6),
                    Col::fixed("Version", 140.0),
                    Col::flex("Publisher", 1.0),
                    Col::fixed("Installed", 92.0),
                    Col::fixed("Size", 72.0),
                    Col::fixed("For", 86.0),
                ];
                widgets::table_header(ui, &cols, None);
                if list.is_empty() {
                    ui.label(RichText::new("No program matches.").color(p.faint));
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("software")
                    .auto_shrink([false, true])
                    .max_height(420.0)
                    .show_rows(ui, 32.0, list.len(), |ui, range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for s in &list[range] {
                            let (cells, _) = widgets::table_row(ui, &cols, 32.0, false);
                            widgets::text_in(ui, cells[0], &s.name, semibold(13.0), p.text);
                            widgets::text_in(ui, cells[1], &s.version, regular(12.5), p.muted);
                            widgets::text_in(ui, cells[2], &s.publisher, regular(12.5), p.muted);
                            widgets::text_in(ui, cells[3], &s.installed, regular(12.5), p.muted);
                            let size = if s.size_kb > 0 { size_text(s.size_kb * 1024) } else { String::new() };
                            widgets::text_in(ui, cells[4], &size, regular(12.5), p.faint);
                            widgets::text_in(ui, cells[5], &s.scope, regular(12.5), p.faint);
                        }
                    });
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wf_inventory::{MemoryModule, Processor, Volume};

    fn pc() -> ThisPc {
        let mut pc = ThisPc::default();
        pc.os.name = "Windows 11 Pro".into();
        pc.os.display_version = "24H2".into();
        pc.os.build = "10.0.26100.2605".into();
        pc.processors = vec![Processor { name: "Example CPU 9".into(), cores: 6, threads: 12, max_mhz: 3500 }];
        pc.memory = vec![
            MemoryModule { bytes: 8 << 30, mhz: 3200, ..Default::default() },
            MemoryModule { bytes: 8 << 30, mhz: 3200, ..Default::default() },
        ];
        pc.volumes = vec![Volume { letter: "C:".into(), bytes: 500 << 30, free_bytes: 200 << 30, ..Default::default() }];
        pc
    }

    #[test]
    fn summaries() {
        let pc = pc();
        assert_eq!(windows_text(&pc), "Windows 11 Pro 24H2 (build 26100.2605)");
        assert_eq!(processor_text(&pc), "Example CPU 9 (6 cores, 12 threads, up to 3.5 GHz)");
        assert_eq!(memory_text(&pc), "16 GB in 2 modules at 3200 MHz");
        assert_eq!(storage_text(&pc), "200 GB free of 500 GB");
        let empty = ThisPc::default();
        assert_eq!(processor_text(&empty), "");
        assert_eq!(memory_text(&empty), "");
        assert_eq!(storage_text(&empty), "");
        assert_eq!(windows_text(&empty), "");
    }

    #[test]
    fn software_search() {
        let s = Software { name: "Paint Studio".into(), publisher: "Maple Arts".into(), version: "3.1.4".into(), ..Default::default() };
        assert!(software_matches(&s, ""));
        assert!(software_matches(&s, "paint"));
        assert!(software_matches(&s, "MAPLE"));
        assert!(software_matches(&s, "3.1"));
        assert!(!software_matches(&s, "editor"));
    }

    #[test]
    fn export_tables() {
        let pc = crate::demo::inventory::this_pc(1_800_000_000);
        let tables = inventory_tables(&pc, &crate::demo::adapters(1_800_000_000));
        assert_eq!(tables.len(), 8);
        for t in &tables {
            assert!(t.rows.iter().all(|r| r.len() == t.columns.len()), "{}", t.title);
        }
        assert!(tables[7].rows.len() >= 10, "programs");
        assert!(!tables[5].rows.is_empty(), "adapters");
    }
}
