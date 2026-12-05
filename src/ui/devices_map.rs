//! The network map (devices grouped by type under the router) and the
//! device history (who joined, left, came back or changed address, and how
//! many devices were online per scan).

use super::app::{App, Confirm};
use super::charts::{self, Bar};
use super::devices_view::{device_key, display_name, type_icon, DevView, DevicesPage};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets::{self, Col};
use crate::{export, fmt};
use eframe::egui::{self, pos2, vec2, Align2, Color32, CornerRadius, Rect, RichText, Sense, Stroke, Ui};
use std::collections::BTreeMap;
use wf_wifi::devices::kind::device_type;
use wf_wifi::devices::{DeviceBook, DeviceType};
use wf_wifi::{DeviceEvent, EventKind, KnownDevice};

// --------------------------------------------------------------------------------------
// Pure helpers
// --------------------------------------------------------------------------------------

/// The devices of the map, grouped by type in map order; the router(s) the
/// PC uses are kept apart (they are drawn at the top).
pub fn map_groups(devices: &[KnownDevice], show_offline: bool) -> (Vec<KnownDevice>, Vec<(DeviceType, Vec<KnownDevice>)>) {
    let mut gateways = Vec::new();
    let mut groups: BTreeMap<usize, Vec<KnownDevice>> = BTreeMap::new();
    for d in devices {
        if !show_offline && !d.online && !d.is_self {
            continue;
        }
        if d.is_gateway && !d.is_self {
            gateways.push(d.clone());
            continue;
        }
        let t = device_type(d);
        let order = DeviceType::ALL.iter().position(|x| *x == t).unwrap_or(99);
        groups.entry(order).or_default().push(d.clone());
    }
    let mut out = Vec::new();
    for (order, mut list) in groups {
        list.sort_by_key(|d| (!d.online, super::devices_view::ip_number(&d.last_ip)));
        if let Some(t) = DeviceType::ALL.get(order) {
            out.push((*t, list));
        }
    }
    gateways.sort_by_key(|d| super::devices_view::ip_number(&d.last_ip));
    (gateways, out)
}

/// One history line in words: "Joined", "Went offline"…
pub fn event_word(kind: EventKind) -> &'static str {
    match kind {
        EventKind::Joined => "Joined for the first time",
        EventKind::Offline => "Went offline",
        EventKind::Back => "Came back",
        EventKind::IpChanged => "Changed address",
    }
}

/// History filters: all, joins, offline / back, address changes.
pub const HISTORY_FILTERS: [&str; 4] = ["All", "New devices", "Offline and back", "Address changes"];

pub fn event_matches(e: &DeviceEvent, filter: usize) -> bool {
    match filter {
        1 => e.kind == EventKind::Joined,
        2 => matches!(e.kind, EventKind::Offline | EventKind::Back),
        3 => e.kind == EventKind::IpChanged,
        _ => true,
    }
}

/// The name to show for an event: the device's current name when it is
/// still in the list, else the name it had then.
pub fn event_name(book: &DeviceBook, e: &DeviceEvent) -> String {
    match book.get(&e.key) {
        Some(d) => display_name(d),
        None if !e.name.is_empty() => e.name.clone(),
        None => e.key.clone(),
    }
}

/// The history as export tables: events and scans.
pub fn history_tables(book: &DeviceBook, offset: i64) -> Vec<export::Table> {
    let mut events = export::Table::new("Device history", &["Time", "What happened", "Device", "IP address", "Previous IP address", "MAC address"]);
    for e in book.events.iter().rev() {
        events.push(vec![
            fmt::date_time(e.at, offset),
            event_word(e.kind).to_string(),
            event_name(book, e),
            e.ip.clone(),
            e.old_ip.clone(),
            if e.key.contains(':') { e.key.clone() } else { String::new() },
        ]);
    }
    let mut scans = export::Table::new("Scans", &["Time", "Devices online", "Devices known"]);
    for s in book.scans.iter().rev() {
        scans.push(vec![fmt::date_time(s.at, offset), s.online.to_string(), s.total.to_string()]);
    }
    vec![events, scans]
}

/// The last `max` scans as chart bars: online and offline-but-known.
pub fn scan_bars(book: &DeviceBook, max: usize, offset: i64) -> Vec<Bar> {
    let start = book.scans.len().saturating_sub(max);
    book.scans[start..]
        .iter()
        .map(|s| Bar {
            label: fmt::clock(s.at, offset)[..5].to_string(),
            title: fmt::date_time(s.at, offset),
            parts: vec![f64::from(s.online), f64::from(s.total.saturating_sub(s.online))],
        })
        .collect()
}

// --------------------------------------------------------------------------------------
// Map
// --------------------------------------------------------------------------------------

const CHIP_H: f32 = 26.0;
const GROUP_HEAD: f32 = 34.0;
const COLS: usize = 3;

impl DevicesPage {
    pub(super) fn map_ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let (gateways, groups) = map_groups(&self.book.devices, self.show_offline_on_map);
        ui.horizontal(|ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Your network at a glance: the internet comes in through the router, and every \
                         device behind it is grouped by what it is. Click a device to see its details.",
                    )
                    .size(13.0)
                    .color(p.muted),
                )
                .wrap(),
            );
        });
        ui.horizontal(|ui| {
            widgets::checkbox(ui, &mut self.show_offline_on_map, "Show offline devices");
        });
        ui.add_space(6.0);
        if self.book.devices.is_empty() {
            widgets::card(ui, |ui| {
                ui.allocate_ui(vec2(ui.available_width(), 260.0), |ui| {
                    widgets::empty_state(ui, Icon::MAP, p.muted, "No devices yet", "Scan your network first; the map is drawn from what the scan finds.");
                });
            });
            return;
        }
        let mut clicked: Option<String> = None;
        let now = app.now;
        egui::ScrollArea::vertical()
            .id_salt("device-map")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let width = ui.available_width() - 8.0;
                let col_w = ((width - 16.0 * (COLS as f32 - 1.0)) / COLS as f32).max(180.0);
                // Column heights for a simple masonry layout.
                let mut col_y = [0.0f32; COLS];
                let mut placed: Vec<(usize, f32, f32)> = Vec::new(); // (column, y, height)
                for (_, list) in &groups {
                    let h = GROUP_HEAD + list.len() as f32 * CHIP_H + 12.0;
                    let (c, _) = col_y
                        .iter()
                        .enumerate()
                        .min_by(|a, b| a.1.total_cmp(b.1))
                        .unwrap_or((0, &0.0));
                    placed.push((c, col_y[c], h));
                    col_y[c] += h + 16.0;
                }
                let top_h = 150.0;
                let total_h = top_h + col_y.iter().copied().fold(0.0, f32::max) + 10.0;
                let (area, _) = ui.allocate_exact_size(vec2(width, total_h), Sense::hover());
                let painter = ui.painter_at(area);
                let center_x = area.center().x;

                // Internet and router(s).
                let node = |rect: Rect, icon: Icon, title: &str, sub: &str, color: Color32| {
                    painter.rect(rect, CornerRadius::same(12), p.card, Stroke::new(1.0_f32, color.gamma_multiply(0.7)), egui::StrokeKind::Inside);
                    painter.text(rect.left_center() + vec2(22.0, 0.0), Align2::CENTER_CENTER, icon.glyph(), regular(20.0), color);
                    painter.text(pos2(rect.left() + 44.0, rect.center().y - 8.0), Align2::LEFT_CENTER, title, semibold(13.5), p.text);
                    painter.text(pos2(rect.left() + 44.0, rect.center().y + 9.0), Align2::LEFT_CENTER, sub, regular(11.5), p.muted);
                };
                let internet = Rect::from_center_size(pos2(center_x, area.top() + 26.0), vec2(200.0, 46.0));
                node(internet, Icon::GLOBE, "Internet", "Outside your network", p.info);
                let router_y = area.top() + 98.0;
                let mut router_rects = Vec::new();
                let n = gateways.len().max(1) as f32;
                for (i, g) in gateways.iter().enumerate() {
                    let x = center_x + (i as f32 - (n - 1.0) / 2.0) * 240.0;
                    let r = Rect::from_center_size(pos2(x, router_y), vec2(220.0, 46.0));
                    router_rects.push((r, device_key(g).to_string()));
                }
                if gateways.is_empty() {
                    let r = Rect::from_center_size(pos2(center_x, router_y), vec2(220.0, 46.0));
                    node(r, Icon::ROUTER, "Router", "Not found in the scan", p.faint);
                    router_rects.push((r, String::new()));
                }
                for ((r, _), g) in router_rects.iter().zip(gateways.iter()) {
                    painter.line_segment([internet.center_bottom(), r.center_top()], Stroke::new(2.0_f32, p.info.gamma_multiply(0.6)));
                    let sub = format!("{}  \u{b7}  {}", g.last_ip, if g.online { "online" } else { "offline" });
                    node(*r, Icon::ROUTER, "", &sub, p.accent);
                    let title_rect = Rect::from_min_max(pos2(r.left() + 44.0, r.top() + 4.0), pos2(r.right() - 8.0, r.center().y + 2.0));
                    widgets::text_in(ui, title_rect, &display_name(g), semibold(13.5), p.text);
                    let resp = ui.interact(*r, ui.id().with(("map-router", device_key(g))), Sense::click());
                    if resp.clicked() {
                        clicked = Some(device_key(g).to_string());
                    }
                    resp.on_hover_text("Your router: it connects your network to the internet");
                }
                if gateways.is_empty() {
                    if let Some((r, _)) = router_rects.first() {
                        painter.line_segment([internet.center_bottom(), r.center_top()], Stroke::new(2.0_f32, p.faint));
                    }
                }
                let hub = router_rects.first().map(|(r, _)| r.center_bottom()).unwrap_or(pos2(center_x, router_y));
                let bus_y = area.top() + top_h - 18.0;
                painter.line_segment([hub, pos2(hub.x, bus_y)], Stroke::new(2.0_f32, p.border));

                // Lines from the router down to the top of each column, drawn
                // first so no line crosses a group.
                for (c, y, _) in &placed {
                    if *y == 0.0 {
                        let x = area.left() + *c as f32 * (col_w + 16.0) + col_w / 2.0;
                        let top = area.top() + top_h;
                        painter.line_segment([pos2(hub.x, bus_y), pos2(x, bus_y)], Stroke::new(2.0_f32, p.border));
                        painter.line_segment([pos2(x, bus_y), pos2(x, top)], Stroke::new(2.0_f32, p.border));
                    }
                }
                // Groups.
                for ((t, list), (c, y, h)) in groups.iter().zip(placed.iter()) {
                    let x = area.left() + *c as f32 * (col_w + 16.0);
                    let rect = Rect::from_min_size(pos2(x, area.top() + top_h + y), vec2(col_w, *h));
                    painter.rect(rect, CornerRadius::same(12), p.card, Stroke::new(1.0_f32, p.border), egui::StrokeKind::Inside);
                    let online = list.iter().filter(|d| d.online).count();
                    painter.text(rect.left_top() + vec2(16.0, 18.0), Align2::LEFT_CENTER, type_icon(*t).glyph(), regular(15.0), p.accent);
                    painter.text(rect.left_top() + vec2(38.0, 18.0), Align2::LEFT_CENTER, t.plural(), semibold(13.5), p.text);
                    painter.text(
                        rect.right_top() + vec2(-14.0, 18.0),
                        Align2::RIGHT_CENTER,
                        if online == list.len() { format!("{online}") } else { format!("{online} of {}", list.len()) },
                        regular(12.0),
                        p.faint,
                    );
                    for (i, d) in list.iter().enumerate() {
                        let row = Rect::from_min_size(
                            pos2(rect.left() + 8.0, rect.top() + GROUP_HEAD + i as f32 * CHIP_H),
                            vec2(rect.width() - 16.0, CHIP_H - 2.0),
                        );
                        let key = device_key(d).to_string();
                        let resp = ui.interact(row, ui.id().with(("map-dev", &key)), Sense::click());
                        let selected = self.selected.as_deref() == Some(key.as_str());
                        if selected {
                            painter.rect_filled(row, CornerRadius::same(7), p.selected);
                        } else if resp.hovered() {
                            painter.rect_filled(row, CornerRadius::same(7), p.hover);
                        }
                        let dot = row.left_center() + vec2(9.0, 0.0);
                        if d.online {
                            painter.circle_filled(dot, 4.0, p.good);
                        } else {
                            painter.circle_stroke(dot, 3.5, Stroke::new(1.5_f32, p.faint));
                        }
                        let ip_w = 104.0_f32.min(row.width() * 0.4);
                        let name_rect = Rect::from_min_max(pos2(row.left() + 20.0, row.top()), pos2(row.right() - ip_w - 6.0, row.bottom()));
                        let color = if d.online { p.text } else { p.muted };
                        let font = if d.is_self { semibold(13.0) } else { regular(13.0) };
                        widgets::text_in(ui, name_rect, &display_name(d), font, color);
                        let ip_rect = Rect::from_min_max(pos2(row.right() - ip_w, row.top()), pos2(row.right() - 4.0, row.bottom()));
                        widgets::text_in_right(ui, ip_rect, &d.last_ip, regular(12.0), p.faint);
                        let tip = if d.online {
                            format!("{} \u{b7} {}", t.word(), d.last_ip)
                        } else {
                            format!("{} \u{b7} offline, last seen {}", t.word(), fmt::ago(now, d.last_seen))
                        };
                        if resp.on_hover_text(tip).clicked() {
                            clicked = Some(key);
                        }
                    }
                }
            });
        if let Some(key) = clicked {
            self.select(&key);
            self.view = DevView::List;
        }
    }

    // ----------------------------------------------------------------------------------
    // History
    // ----------------------------------------------------------------------------------

    pub(super) fn history_ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let (now, offset) = (app.now, app.offset);
        let bars = scan_bars(&self.book, 48, offset);
        widgets::titled_card(
            ui,
            "Devices online per scan",
            |ui| {
                ui.add_enabled_ui(!self.book.events.is_empty() || !self.book.scans.is_empty(), |ui| {
                    if widgets::ghost_button(ui, &Icon::DELETE.with("Clear history")).clicked() {
                        app.ask(Confirm {
                            title: "Clear the device history?".into(),
                            intro: "The list of what happened and the scan counts are removed. The devices, \
                                    their names, notes and tags stay."
                                .into(),
                            lines: vec![
                                format!("{} entries", self.book.events.len()),
                                format!("{} scans", self.book.scans.len()),
                            ],
                            button: "Clear".into(),
                            danger: true,
                            tag: "devices.clear-history".into(),
                        });
                    }
                });
            },
            |ui| {
                if bars.is_empty() {
                    ui.label(RichText::new("No scans recorded yet.").color(p.faint));
                } else {
                    charts::bar_chart_with(
                        ui,
                        &bars,
                        &[("Online", p.good), ("Known but offline", p.faint.gamma_multiply(0.6))],
                        150.0,
                        &|v| format!("{v:.0}"),
                        true,
                        &|m| (m.max(4.0) / 4.0).ceil() * 4.0,
                    );
                }
            },
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            for (i, label) in HISTORY_FILTERS.iter().enumerate() {
                let n = self.book.events.iter().filter(|e| event_matches(e, i)).count();
                if widgets::chip(ui, label, Some(n), self.history_filter == i).clicked() {
                    self.history_filter = i;
                }
            }
        });
        ui.add_space(8.0);
        let events: Vec<&DeviceEvent> = self
            .book
            .events
            .iter()
            .rev()
            .filter(|e| event_matches(e, self.history_filter))
            .collect();
        let cols = [
            Col::fixed("", 28.0),
            Col::fixed("When", 150.0),
            Col::flex("What happened", 1.0),
            Col::flex("Device", 1.4),
            Col::fixed("IP address", 190.0),
        ];
        let table_h = (ui.available_height() - 40.0).max(120.0);
        let mut clicked = None;
        widgets::card(ui, |ui| {
            widgets::table_header(ui, &cols, None);
            if events.is_empty() {
                ui.allocate_ui(vec2(ui.available_width(), table_h.min(220.0)), |ui| {
                    widgets::empty_state(
                        ui,
                        Icon::HISTORY,
                        p.muted,
                        "Nothing yet",
                        "New devices, devices that go offline or come back, and address changes are listed here after each scan.",
                    );
                });
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("device-history")
                .auto_shrink([false, false])
                .max_height(table_h)
                .show_rows(ui, 38.0, events.len(), |ui, range| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for e in &events[range] {
                        let (cells, row) = widgets::table_row(ui, &cols, 38.0, false);
                        let (icon, color) = match e.kind {
                            EventKind::Joined => (Icon::ADD, p.warn),
                            EventKind::Offline => (Icon::WARNING, p.danger),
                            EventKind::Back => (Icon::DONE, p.good),
                            EventKind::IpChanged => (Icon::CONNECTIONS, p.info),
                        };
                        ui.painter().text(cells[0].center(), Align2::CENTER_CENTER, icon.glyph(), regular(14.0), color);
                        widgets::text_in(ui, cells[1], &fmt::date_time(e.at, offset), regular(13.0), p.muted);
                        ui.interact(cells[1], ui.id().with(("ev-at", e.at, &e.key)), Sense::hover())
                            .on_hover_text(fmt::ago(now, e.at));
                        widgets::text_in(ui, cells[2], event_word(e.kind), regular(13.0), p.text);
                        widgets::text_in(ui, cells[3], &event_name(&self.book, e), semibold(13.0), p.text);
                        let ip = if e.kind == EventKind::IpChanged {
                            format!("{} \u{2192} {}", e.old_ip, e.ip)
                        } else {
                            e.ip.clone()
                        };
                        widgets::text_in(ui, cells[4], &ip, regular(13.0), p.muted);
                        if self.book.get(&e.key).is_some() && row.on_hover_text("Show this device").clicked() {
                            clicked = Some(e.key.clone());
                        }
                    }
                });
        });
        if let Some(key) = clicked {
            self.select(&key);
            self.view = DevView::List;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wf_wifi::ScanRecord;

    fn dev(ip: &str, mac: &str) -> KnownDevice {
        KnownDevice {
            mac: mac.into(),
            last_ip: ip.into(),
            online: true,
            ..Default::default()
        }
    }

    #[test]
    fn groups_follow_map_order() {
        let mut router = dev("192.168.1.1", "AA:00:00:00:00:01");
        router.is_gateway = true;
        let mut me = dev("192.168.1.9", "AA:00:00:00:00:09");
        me.is_self = true;
        let mut tv = dev("192.168.1.40", "AA:00:00:00:00:40");
        tv.label = "Lounge TV".into();
        let mut printer = dev("192.168.1.30", "AA:00:00:00:00:30");
        printer.services = vec!["_ipp._tcp".into()];
        let mut asleep = dev("192.168.1.31", "AA:00:00:00:00:31");
        asleep.services = vec!["_ipp._tcp".into()];
        asleep.online = false;
        let other = dev("192.168.1.50", "AA:00:00:00:00:50");
        let list = vec![other, asleep, printer, tv, me, router];
        let (gw, groups) = map_groups(&list, true);
        assert_eq!(gw.len(), 1);
        let kinds: Vec<DeviceType> = groups.iter().map(|g| g.0).collect();
        assert_eq!(kinds, vec![DeviceType::ThisPc, DeviceType::Tv, DeviceType::Printer, DeviceType::Generic]);
        // Online first inside a group.
        let printers = &groups[2].1;
        assert!(printers[0].online && !printers[1].online);
        let (_, groups) = map_groups(&list, false);
        assert_eq!(groups[2].1.len(), 1, "offline devices hidden");
        // No gateway known: everything is in the groups.
        let (gw, groups) = map_groups(&list[..2], true);
        assert!(gw.is_empty());
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn history_words_filters_and_tables() {
        let mut book = DeviceBook::default();
        book.devices.push(KnownDevice { label: "Laptop".into(), ..dev("192.168.1.5", "AA:00:00:00:00:05") });
        let ev = |kind, key: &str, name: &str| DeviceEvent {
            at: 86_400,
            kind,
            key: key.into(),
            name: name.into(),
            ip: "192.168.1.5".into(),
            old_ip: if kind == EventKind::IpChanged { "192.168.1.4".into() } else { String::new() },
        };
        book.events = vec![
            ev(EventKind::Joined, "AA:00:00:00:00:05", "old-name"),
            ev(EventKind::Offline, "AA:00:00:00:00:77", "Gone phone"),
            ev(EventKind::Back, "192.168.1.88", ""),
            ev(EventKind::IpChanged, "AA:00:00:00:00:05", ""),
        ];
        book.scans = vec![ScanRecord { at: 0, online: 3, total: 5 }, ScanRecord { at: 600, online: 4, total: 5 }];
        assert_eq!(event_name(&book, &book.events[0]), "Laptop", "current name wins");
        assert_eq!(event_name(&book, &book.events[1]), "Gone phone");
        assert_eq!(event_name(&book, &book.events[2]), "192.168.1.88");
        let counts: Vec<usize> = (0..4).map(|f| book.events.iter().filter(|e| event_matches(e, f)).count()).collect();
        assert_eq!(counts, vec![4, 1, 2, 1]);
        let tables = history_tables(&book, 0);
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].rows.len(), 4);
        // Newest first; MAC column only for MAC keys.
        assert_eq!(tables[0].rows[0][1], "Changed address");
        assert_eq!(tables[0].rows[0][4], "192.168.1.4");
        assert_eq!(tables[0].rows[1][5], "");
        assert_eq!(tables[1].rows[0], vec!["1970-01-01 00:10".to_string(), "4".into(), "5".into()]);
        let bars = scan_bars(&book, 1, 0);
        assert_eq!(bars.len(), 1);
        assert_eq!(bars[0].parts, vec![4.0, 1.0]);
        assert_eq!(scan_bars(&book, 48, 0).len(), 2);
        for k in [EventKind::Joined, EventKind::Offline, EventKind::Back, EventKind::IpChanged] {
            assert!(!event_word(k).is_empty());
        }
    }
}
