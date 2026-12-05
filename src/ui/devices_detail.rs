//! The details panel next to the device list: everything known about one
//! device, the user's name, type, notes and tags for it, and what can be
//! done with it (open its web page, Remote Desktop, shared folders, ping,
//! traceroute, wake it up, copy, forget).

use super::app::App;
use super::bidi;
use super::devices_view::{device_report, display_name, has_port, type_icon, web_url, DevicesPage};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::fmt;
use eframe::egui::{self, vec2, RichText, Ui};
use std::sync::mpsc::channel;
use wf_wifi::devices::kind::{device_type, guess};
use wf_wifi::devices::{probes, DeviceType};
use wf_wifi::KnownDevice;

enum Act {
    Close,
    Label,
    Notes,
    Tags,
    Kind(Option<&'static str>),
    Known(bool),
    Watch(bool),
    Web(String),
    Rdp,
    Share,
    Ping,
    Trace,
    Wake,
    Copy,
    Forget,
}

/// A small heading inside the panel.
fn heading(ui: &mut Ui, icon: Icon, text: &str) {
    let p = pal(ui);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(icon.glyph()).size(13.0).color(p.faint));
        ui.label(RichText::new(text).font(semibold(13.5)));
    });
    ui.add_space(2.0);
}

/// One explanatory line, wrapped.
fn note(ui: &mut Ui, text: &str) {
    let p = pal(ui);
    ui.add(egui::Label::new(RichText::new(text).size(12.0).color(p.faint)).wrap());
}

impl DevicesPage {
    pub(super) fn detail_ui(&mut self, app: &mut App, ui: &mut Ui, key: &str, height: f32) {
        let p = pal(ui);
        let Some(d) = self.book.get(key).cloned() else {
            self.selected = None;
            return;
        };
        if self.edits.key != key {
            self.select(key);
        }
        let (now, offset) = (app.now, app.offset);
        let kind = device_type(&d);
        let (guessed, reason) = guess(&d);
        let mut acts: Vec<Act> = Vec::new();
        widgets::card(ui, |ui| {
            ui.set_min_height(height - 24.0);
            // Title line.
            ui.horizontal(|ui| {
                ui.label(RichText::new(type_icon(kind).glyph()).size(22.0).color(if d.online { p.accent } else { p.faint }));
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width() - 34.0);
                    bidi::label(ui, &display_name(&d), 16.0, true, p.text);
                    let status = if d.online {
                        match d.rtt_ms {
                            Some(0) if d.is_self => "Online (this PC)".to_string(),
                            Some(ms) => format!("Online, answered in {ms} ms"),
                            None => "Online".to_string(),
                        }
                    } else {
                        format!("Offline, last seen {}", fmt::ago(now, d.last_seen))
                    };
                    ui.label(RichText::new(status).size(12.5).color(if d.online { p.good } else { p.muted }));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    if widgets::icon_button(ui, Icon::CLOSE, "Close the details").clicked() {
                        acts.push(Act::Close);
                    }
                });
            });
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt(("device-detail", key))
                .auto_shrink([false, false])
                .max_height((height - 92.0).max(120.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width() - 8.0);
                    // Actions first: they are what people come for.
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                        if let Some(url) = web_url(&d) {
                            if widgets::ghost_button(ui, &Icon::GLOBE.with("Web page"))
                                .on_hover_text(format!("Open {url} in your browser"))
                                .clicked()
                            {
                                acts.push(Act::Web(url));
                            }
                        }
                        if has_port(&d, &[3389]) && !d.is_self {
                            if widgets::ghost_button(ui, &Icon::PC.with("Remote Desktop"))
                                .on_hover_text("Open Remote Desktop Connection to this computer")
                                .clicked()
                            {
                                acts.push(Act::Rdp);
                            }
                        }
                        if has_port(&d, &[445, 139]) && !d.is_self {
                            if widgets::ghost_button(ui, &Icon::FOLDER.with("Shared folders"))
                                .on_hover_text("Show this device's shared folders in File Explorer")
                                .clicked()
                            {
                                acts.push(Act::Share);
                            }
                        }
                        if widgets::ghost_button(ui, "Ping").on_hover_text("Open Tools and ping this device").clicked() {
                            acts.push(Act::Ping);
                        }
                        if widgets::ghost_button(ui, "Traceroute")
                            .on_hover_text("Open Tools and trace the route to this device")
                            .clicked()
                        {
                            acts.push(Act::Trace);
                        }
                        if !d.mac.is_empty() && !d.is_self {
                            let busy = self.wake_rx.is_some();
                            if widgets::ghost_button_enabled(ui, &Icon::POWER.with("Wake up"), !busy)
                                .on_hover_text(
                                    "Send a Wake-on-LAN packet to this MAC address. It only works when \
                                     the device has wake-on-LAN turned on.",
                                )
                                .clicked()
                            {
                                acts.push(Act::Wake);
                            }
                        }
                        if widgets::ghost_button(ui, &Icon::COPY.with("Copy"))
                            .on_hover_text("Copy everything shown here as text")
                            .clicked()
                        {
                            acts.push(Act::Copy);
                        }
                    });

                    heading(ui, Icon::EDIT, "Your name for it");
                    let out = bidi::show_edit(ui, &mut self.edits.label, 13.5, p.text, |e| {
                        e.hint_text(d.name.clone().unwrap_or_else(|| "Name for this device".into()))
                            .char_limit(60)
                            .desired_width(f32::INFINITY)
                            .margin(egui::Margin::symmetric(8, 5))
                    });
                    if out.response.lost_focus() && self.edits.label.trim() != d.label {
                        acts.push(Act::Label);
                    }

                    heading(ui, type_icon(kind), "Type");
                    let current = if d.is_self {
                        "This PC".to_string()
                    } else if d.user_kind.is_some() {
                        kind.word().to_string()
                    } else {
                        format!("{} (guess)", guessed.word())
                    };
                    ui.add_enabled_ui(!d.is_self, |ui| {
                        egui::ComboBox::from_id_salt(("dev-type", key))
                            .selected_text(current)
                            .width(ui.available_width().min(240.0))
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(d.user_kind.is_none(), format!("Guess: {}", guessed.word()))
                                    .clicked()
                                {
                                    acts.push(Act::Kind(None));
                                }
                                for t in DeviceType::PICKABLE {
                                    let label = format!("{}  {}", type_icon(t).glyph(), t.word());
                                    if ui
                                        .selectable_label(d.user_kind.as_deref() == Some(t.code()), label)
                                        .clicked()
                                    {
                                        acts.push(Act::Kind(Some(t.code())));
                                    }
                                }
                            });
                    });
                    note(
                        ui,
                        &if d.user_kind.is_some() && !d.is_self {
                            format!("You picked this type. WireForge's guess: {} ({}).", guessed.word(), reason.to_lowercase())
                        } else {
                            format!("Why: {reason}.")
                        },
                    );

                    heading(ui, Icon::INFO, "Details");
                    widgets::kv(ui, "IP address", &d.last_ip);
                    let mac = if d.mac.is_empty() {
                        "Not known (the device is behind a router)".to_string()
                    } else if d.random_mac {
                        format!("{} (private address)", d.mac)
                    } else {
                        d.mac.clone()
                    };
                    widgets::kv(ui, "MAC address", &mac);
                    widgets::kv(
                        ui,
                        "Maker",
                        &d.vendor.clone().unwrap_or_else(|| {
                            if d.random_mac {
                                "Hidden by the private address".into()
                            } else {
                                String::new()
                            }
                        }),
                    );
                    if d.names.is_empty() {
                        if let Some(n) = &d.name {
                            widgets::kv(ui, "Name it gave", n);
                        }
                    }
                    for (n, source) in &d.names {
                        let label = format!("Name ({source})");
                        if bidi::needs_native(n) {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(label).size(13.0).color(p.faint));
                                bidi::label(ui, n, 13.5, false, p.text);
                            });
                        } else {
                            widgets::kv(ui, &label, n);
                        }
                    }
                    widgets::kv(ui, "First seen", &fmt::date_time(d.first_seen, offset));
                    widgets::kv(ui, "Last seen", &fmt::date_time(d.last_seen, offset));
                    if let Some(n) = &d.snmp_name {
                        widgets::kv(ui, "SNMP name", n);
                    }
                    if let Some(desc) = &d.snmp_descr {
                        ui.label(RichText::new("SNMP description").size(13.0).color(p.faint));
                        ui.add(egui::Label::new(RichText::new(desc).size(12.5)).wrap());
                    }
                    if !d.services.is_empty() {
                        ui.label(RichText::new("Announced services").size(13.0).color(p.faint));
                        ui.add(egui::Label::new(RichText::new(d.services.join(", ")).size(12.5).color(p.muted)).wrap());
                    }

                    heading(ui, Icon::CONNECTIONS, "Open ports");
                    if d.is_self {
                        note(ui, "This PC's own ports are not checked. The Connections page shows what it listens on.");
                    } else if d.ports_at == 0 {
                        note(ui, "Not checked yet. Turn on \"Check common ports\" and scan.");
                    } else if d.ports.is_empty() {
                        note(
                            ui,
                            &format!(
                                "None of the {} common ports answered ({}).",
                                probes::COMMON_PORTS.len(),
                                fmt::ago(now, d.ports_at)
                            ),
                        );
                    } else {
                        for port in &d.ports {
                            ui.horizontal_top(|ui| {
                                ui.add_sized(
                                    vec2(48.0, 18.0),
                                    egui::Label::new(RichText::new(port.port.to_string()).font(semibold(13.0))),
                                );
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(probes::port_meaning(port.port)).size(12.5));
                                    if let Some(detail) = &port.detail {
                                        if bidi::needs_native(detail) {
                                            bidi::label(ui, detail, 12.0, false, p.muted);
                                        } else {
                                            ui.add(
                                                egui::Label::new(RichText::new(format!("\u{201c}{detail}\u{201d}")).size(12.0).color(p.muted))
                                                    .wrap(),
                                            );
                                        }
                                    }
                                });
                            });
                        }
                        note(ui, &format!("Checked {}.", fmt::ago(now, d.ports_at)));
                    }

                    heading(ui, Icon::TAG, "Tags");
                    let out = bidi::show_edit(ui, &mut self.edits.tags, 13.5, p.text, |e| {
                        e.hint_text("family, upstairs, work")
                            .char_limit(300)
                            .desired_width(f32::INFINITY)
                            .margin(egui::Margin::symmetric(8, 5))
                    });
                    if out.response.lost_focus() && self.edits.tags.trim() != d.tags.join(", ") {
                        acts.push(Act::Tags);
                    }
                    heading(ui, Icon::NOTE, "Notes");
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut self.edits.notes)
                            .hint_text("Where it is, who it belongs to, its password hint…")
                            .desired_rows(3)
                            .char_limit(2000)
                            .desired_width(f32::INFINITY),
                    );
                    if bidi::needs_native(&self.edits.notes) {
                        // Right-to-left notes, drawn with joined letters.
                        for line in self.edits.notes.lines().filter(|l| !l.trim().is_empty()).take(8) {
                            bidi::label(ui, line, 13.0, false, p.muted);
                        }
                    }
                    if resp.lost_focus() && self.edits.notes.trim_end() != d.notes {
                        acts.push(Act::Notes);
                    }

                    heading(ui, Icon::BELL, "Alerts");
                    ui.horizontal(|ui| {
                        if widgets::toggle(ui, d.watch, true).clicked() {
                            acts.push(Act::Watch(!d.watch));
                        }
                        ui.label(RichText::new("Watch: tell me when it goes offline or comes back").size(13.0));
                    });
                    ui.horizontal(|ui| {
                        if widgets::toggle(ui, d.known, !d.is_self).clicked() {
                            acts.push(Act::Known(!d.known));
                        }
                        ui.label(RichText::new("Known: a device I recognise").size(13.0));
                    });
                    ui.add_space(8.0);
                    if !d.is_self
                        && widgets::ghost_button(ui, &Icon::DELETE.with("Forget this device"))
                            .on_hover_text("Remove it from the list (a scan that sees it again lists it as new)")
                            .clicked()
                    {
                        acts.push(Act::Forget);
                    }
                    let _ = regular(12.0);
                });
        });

        let ctx = ui.ctx().clone();
        for act in acts {
            match act {
                Act::Close => self.selected = None,
                Act::Label => {
                    self.book.set_label(key, self.edits.label.trim());
                    self.save(app);
                }
                Act::Notes => {
                    self.book.set_notes(key, &self.edits.notes);
                    self.save(app);
                }
                Act::Tags => {
                    self.book.set_tags(key, &self.edits.tags);
                    if let Some(d) = self.book.get(key) {
                        self.edits.tags = d.tags.join(", ");
                    }
                    self.save(app);
                }
                Act::Kind(code) => {
                    self.book.set_kind(key, code);
                    self.save(app);
                }
                Act::Known(on) => {
                    self.book.set_known(key, on);
                    self.save(app);
                }
                Act::Watch(on) => {
                    self.book.set_watch(key, on);
                    self.save(app);
                    if on && !app.settings.alert_device_offline {
                        app.toast("Watching. Offline alerts are turned off under Scan options.", false);
                    } else if on && !app.settings.devices_auto_scan {
                        app.toast("Watching. Turn on regular scans so WireForge notices when it leaves.", false);
                    }
                }
                Act::Web(url) => {
                    if app.demo {
                        app.toast("Demo mode: nothing is opened.", false);
                    } else if let Err(e) = crate::sys::open_url(&url) {
                        app.toast(e, true);
                    }
                }
                Act::Rdp => {
                    if app.demo {
                        app.toast("Demo mode: nothing is opened.", false);
                    } else if let Err(e) = crate::sys::open_rdp(&d.last_ip) {
                        app.toast(e, true);
                    }
                }
                Act::Share => {
                    if app.demo {
                        app.toast("Demo mode: nothing is opened.", false);
                    } else if let Err(e) = crate::sys::open_share(&d.last_ip) {
                        app.toast(e, true);
                    }
                }
                Act::Ping => app.tools_run(&ctx, false, &d.last_ip),
                Act::Trace => app.tools_run(&ctx, true, &d.last_ip),
                Act::Wake => self.wake(app, &d),
                Act::Copy => {
                    let text = device_report(&d, now, offset);
                    app.copy(&ctx, &text, "Device details");
                }
                Act::Forget => self.ask_forget(app, key),
            }
        }
    }

    /// Sends a Wake-on-LAN packet to the broadcast address of the device's network.
    fn wake(&mut self, app: &mut App, d: &KnownDevice) {
        if app.demo {
            app.toast("Demo mode: nothing is sent.", false);
            return;
        }
        let (mac, ip) = (d.mac.clone(), d.last_ip.clone());
        let name = display_name(d);
        let (tx, rx) = channel();
        self.wake_rx = Some(rx);
        std::thread::spawn(move || {
            let ip: Option<std::net::Ipv4Addr> = ip.parse().ok();
            let broadcast = wf_wifi::devices::attached_networks()
                .into_iter()
                .find(|n| ip.is_some_and(|ip| n.subnet.contains(ip)))
                .map(|n| n.subnet.broadcast())
                .unwrap_or(std::net::Ipv4Addr::BROADCAST);
            let result = wf_tools::wol::send(&mac, broadcast)
                .map(|()| format!("Wake-up packet sent to {name}. It may take a minute to start."));
            let _ = tx.send(result);
        });
    }
}
