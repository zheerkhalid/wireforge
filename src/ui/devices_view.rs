//! Devices on my network: who answers on the local private network, what
//! each device is and offers, remembered between scans with the user's own
//! names, notes and tags; a map, a history and the inventory of this PC.
//!
//! A scan only ever asks private addresses (the attached network, or ranges
//! the user typed); nothing is sent to the internet.

use super::app::{App, Confirm};
use super::charts;
use super::theme::{pal, regular, semibold, Icon};
use super::widgets::{self, Col};
use super::wifi_view::{badge_in, icon_at, two_lines};
use crate::{export, fmt};
use eframe::egui::{self, pos2, vec2, Align2, Rect, RichText, Sense, Stroke, Ui};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wf_inventory::ThisPc;
use wf_wifi::devices::kind::{device_type, guess};
use wf_wifi::devices::{self, probes, targets, DeviceBook, DeviceType, MergeReport, Phase};
use wf_wifi::{FoundDevice, KnownDevice, Subnet};

// --------------------------------------------------------------------------------------
// Pure helpers
// --------------------------------------------------------------------------------------

/// What a cancelled scan returns; not an error worth showing in red.
const CANCELLED: &str = devices::CANCELLED;

/// The key the device book knows a device by: its MAC address, or its IP
/// address when no MAC is known.
pub fn device_key(d: &KnownDevice) -> &str {
    devices::book_key(d)
}

/// The user's label, else the discovered name, else the SNMP name, else the
/// vendor, else "Unknown device".
pub fn display_name(d: &KnownDevice) -> String {
    let clean = |s: &str| s.trim().to_string();
    if !d.label.trim().is_empty() {
        return clean(&d.label);
    }
    if let Some(name) = d.name.as_deref().filter(|n| !n.trim().is_empty()) {
        return clean(name);
    }
    if let Some(name) = d.snmp_name.as_deref().filter(|n| !n.trim().is_empty()) {
        return clean(name);
    }
    if let Some(vendor) = d.vendor.as_deref().filter(|v| !v.trim().is_empty()) {
        return format!("{} device", vendor.trim());
    }
    "Unknown device".to_string()
}

/// The icon of a device type.
pub fn type_icon(t: DeviceType) -> Icon {
    match t {
        DeviceType::Router => Icon::ROUTER,
        DeviceType::ThisPc | DeviceType::Computer => Icon::PC,
        DeviceType::Phone => Icon::PHONE,
        DeviceType::Printer => Icon::PRINTER,
        DeviceType::Tv => Icon::TV,
        DeviceType::Camera => Icon::CAMERA,
        DeviceType::Nas => Icon::NAS,
        DeviceType::Iot => Icon::IOT,
        DeviceType::Generic => Icon::DEVICES,
    }
}

/// An IPv4 address as a number, for sorting. Anything else sorts last.
pub fn ip_number(ip: &str) -> u32 {
    ip.trim()
        .parse::<std::net::Ipv4Addr>()
        .map(u32::from)
        .unwrap_or(u32::MAX)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DevFilter {
    #[default]
    All,
    Online,
    /// First seen in the latest scan and not marked as known.
    New,
    /// Not marked as known.
    Unknown,
    /// Watched for going offline.
    Watched,
}

/// First seen in the latest scan and not marked as known.
pub fn is_new(d: &KnownDevice, fresh: &HashSet<String>) -> bool {
    !d.known && !d.is_self && !d.mac.is_empty() && fresh.contains(&d.mac.to_ascii_uppercase())
}

/// Short service names of the open ports, each once: "Web page, SSH".
pub fn services_text(d: &KnownDevice, max: usize) -> String {
    let mut names: Vec<&str> = Vec::new();
    for p in &d.ports {
        if !names.contains(&p.service.as_str()) {
            names.push(p.service.as_str());
        }
    }
    if names.len() > max {
        let more = names.len() - max;
        names.truncate(max);
        format!("{} +{more}", names.join(", "))
    } else {
        names.join(", ")
    }
}

/// Everything the search box looks in.
fn search_text(d: &KnownDevice) -> String {
    let mut parts: Vec<String> = vec![
        display_name(d),
        d.name.clone().unwrap_or_default(),
        d.last_ip.clone(),
        d.mac.clone(),
        d.vendor.clone().unwrap_or_default(),
        device_type(d).word().to_string(),
        d.notes.clone(),
        d.tags.join(" "),
        d.services.join(" "),
        d.snmp_name.clone().unwrap_or_default(),
        d.snmp_descr.clone().unwrap_or_default(),
    ];
    for p in &d.ports {
        parts.push(p.service.clone());
        parts.push(p.port.to_string());
        if let Some(detail) = &p.detail {
            parts.push(detail.clone());
        }
    }
    for (n, _) in &d.names {
        parts.push(n.clone());
    }
    parts.join("\n").to_lowercase()
}

/// Which devices the list shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub filter: DevFilter,
    pub search: String,
    pub kind: Option<DeviceType>,
    pub tag: Option<String>,
}

pub fn device_matches(d: &KnownDevice, q: &ListQuery, fresh: &HashSet<String>) -> bool {
    let pass = match q.filter {
        DevFilter::All => true,
        DevFilter::Online => d.online,
        DevFilter::New => is_new(d, fresh),
        DevFilter::Unknown => !d.known && !d.is_self,
        DevFilter::Watched => d.watch,
    };
    if !pass {
        return false;
    }
    if q.kind.is_some_and(|k| device_type(d) != k) {
        return false;
    }
    if let Some(tag) = &q.tag {
        if !d.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)) {
            return false;
        }
    }
    let needle = q.search.trim().to_lowercase();
    needle.is_empty() || search_text(d).contains(&needle)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DevSort {
    Name,
    #[default]
    Ip,
    Mac,
    Vendor,
    Services,
    Last,
}

/// Sorts by one column; ties go by IP address (numerically), then by key.
pub fn sort_devices(list: &mut [KnownDevice], sort: (DevSort, bool)) {
    let lower = |s: &str| s.to_lowercase();
    list.sort_by(|a, b| {
        let main = match sort.0 {
            DevSort::Name => lower(&display_name(a)).cmp(&lower(&display_name(b))),
            DevSort::Ip => ip_number(&a.last_ip).cmp(&ip_number(&b.last_ip)),
            DevSort::Mac => (a.mac.is_empty(), &a.mac).cmp(&(b.mac.is_empty(), &b.mac)),
            DevSort::Vendor => {
                let (va, vb) = (a.vendor.as_deref(), b.vendor.as_deref());
                (va.is_none(), va.map(lower)).cmp(&(vb.is_none(), vb.map(lower)))
            }
            DevSort::Services => b.ports.len().cmp(&a.ports.len()),
            DevSort::Last => a.last_seen.cmp(&b.last_seen),
        };
        let main = if sort.1 { main } else { main.reverse() };
        main.then(ip_number(&a.last_ip).cmp(&ip_number(&b.last_ip)))
            .then(device_key(a).cmp(device_key(b)))
    });
}

/// `[all, online, new, unknown, watched]`
pub fn filter_counts(list: &[KnownDevice], fresh: &HashSet<String>) -> [usize; 5] {
    let n = |f: DevFilter| {
        let q = ListQuery {
            filter: f,
            ..ListQuery::default()
        };
        list.iter().filter(|d| device_matches(d, &q, fresh)).count()
    };
    [
        n(DevFilter::All),
        n(DevFilter::Online),
        n(DevFilter::New),
        n(DevFilter::Unknown),
        n(DevFilter::Watched),
    ]
}

/// The line under the page title. `network` is (range, adapter name).
pub fn devices_subtitle(
    network: Option<(&str, &str)>,
    total: usize,
    online: usize,
    scanned: bool,
) -> String {
    let place = match network {
        Some((cidr, adapter)) if !adapter.is_empty() => format!("Network {cidr} on {adapter}"),
        Some((cidr, _)) => format!("Network {cidr}"),
        None => "Not connected to a network".to_string(),
    };
    let devices = |n: usize| {
        if n == 1 {
            "1 device".to_string()
        } else {
            format!("{n} devices")
        }
    };
    if scanned {
        format!(
            "{place}. {online} of {} online in the last scan.",
            devices(total)
        )
    } else if total > 0 {
        format!("{place}. {} remembered from earlier scans.", devices(total))
    } else {
        format!("{place}. Not scanned yet.")
    }
}

fn describe(d: &KnownDevice) -> String {
    if d.label.trim().is_empty() && d.name.is_none() && d.vendor.is_none() && d.snmp_name.is_none() {
        if d.mac.is_empty() {
            "A device".to_string()
        } else {
            d.mac.clone()
        }
    } else {
        display_name(d)
    }
}

/// The alert for devices never seen before: one line however many there are.
pub fn new_device_alert(book: &DeviceBook, new_macs: &[String]) -> Option<String> {
    let found: Vec<&KnownDevice> = new_macs
        .iter()
        .filter_map(|m| book.devices.iter().find(|d| d.mac.eq_ignore_ascii_case(m)))
        .collect();
    match found.as_slice() {
        [] => None,
        [d] => Some(format!("{} joined at {}", describe(d), d.last_ip)),
        [a, b] => Some(format!(
            "2 new devices joined: {} at {} and {} at {}",
            describe(a),
            a.last_ip,
            describe(b),
            b.last_ip
        )),
        many => Some(format!(
            "{} new devices joined: {}, {} and {} more",
            many.len(),
            describe(many[0]),
            describe(many[1]),
            many.len() - 2
        )),
    }
}

/// The alerts for watched devices that went offline or came back:
/// `(title, text)`, at most one of each.
pub fn watch_alerts(book: &DeviceBook, report: &MergeReport) -> Vec<(String, String)> {
    let watched = |keys: &[String]| -> Vec<&KnownDevice> {
        keys.iter()
            .filter_map(|k| book.get(k))
            .filter(|d| d.watch)
            .collect()
    };
    let list = |ds: &[&KnownDevice]| match ds {
        [d] => describe(d),
        [a, b] => format!("{} and {}", describe(a), describe(b)),
        [a, b, rest @ ..] => format!("{}, {} and {} more", describe(a), describe(b), rest.len()),
        [] => String::new(),
    };
    let mut out = Vec::new();
    let gone = watched(&report.offline);
    if !gone.is_empty() {
        out.push((
            "Device offline".to_string(),
            format!(
                "{} {} not answered the last {} scans",
                list(&gone),
                if gone.len() == 1 { "has" } else { "have" },
                devices::OFFLINE_AFTER
            ),
        ));
    }
    let back = watched(&report.back);
    if !back.is_empty() {
        out.push((
            "Device back online".to_string(),
            format!("{} {} back on the network", list(&back), if back.len() == 1 { "is" } else { "are" }),
        ));
    }
    out
}

/// The web address to open for a device: the first web port found, or for
/// the router (when ports were not checked) its usual page.
pub fn web_url(d: &KnownDevice) -> Option<String> {
    let ip: std::net::Ipv4Addr = d.last_ip.parse().ok()?;
    for (port, url) in [
        (80, format!("http://{ip}/")),
        (443, format!("https://{ip}/")),
        (8080, format!("http://{ip}:8080/")),
        (8443, format!("https://{ip}:8443/")),
        (5000, format!("http://{ip}:5000/")),
        (5001, format!("https://{ip}:5001/")),
    ] {
        if d.ports.iter().any(|p| p.port == port) {
            return Some(url);
        }
    }
    (d.ports_at == 0 && d.is_gateway).then(|| format!("http://{ip}/"))
}

pub fn has_port(d: &KnownDevice, ports: &[u16]) -> bool {
    d.ports.iter().any(|p| ports.contains(&p.port))
}

/// Everything known about a device as plain text, for the clipboard.
pub fn device_report(d: &KnownDevice, now: i64, offset: i64) -> String {
    let (kind, reason) = match d.user_kind.as_deref().and_then(DeviceType::from_code) {
        Some(k) if !d.is_self => (k, "chosen by you".to_string()),
        _ => guess(d),
    };
    let mut lines = vec![display_name(d)];
    let mut add = |k: &str, v: String| {
        if !v.trim().is_empty() {
            lines.push(format!("{k}: {v}"));
        }
    };
    add("Type", format!("{} ({reason})", kind.word()));
    add(
        "Status",
        if d.online {
            "Online".to_string()
        } else {
            format!("Offline, last seen {}", fmt::ago(now, d.last_seen))
        },
    );
    add("IP address", d.last_ip.clone());
    add("MAC address", d.mac.clone());
    add("Vendor", d.vendor.clone().unwrap_or_default());
    add(
        "Names",
        d.names
            .iter()
            .map(|(n, s)| format!("{n} ({s})"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    add(
        "Open ports",
        d.ports
            .iter()
            .map(|p| match &p.detail {
                Some(x) => format!("{} {} \"{x}\"", p.port, p.service),
                None => format!("{} {}", p.port, p.service),
            })
            .collect::<Vec<_>>()
            .join(", "),
    );
    add("Services", d.services.join(", "));
    add("SNMP name", d.snmp_name.clone().unwrap_or_default());
    add("SNMP description", d.snmp_descr.clone().unwrap_or_default());
    add("Tags", d.tags.join(", "));
    add("Notes", d.notes.clone());
    add("First seen", fmt::date_time(d.first_seen, offset));
    add("Last seen", fmt::date_time(d.last_seen, offset));
    lines.join("\r\n")
}

/// The device list as an export table.
pub fn devices_table(list: &[KnownDevice], fresh: &HashSet<String>, offset: i64) -> export::Table {
    let mut t = export::Table::new(
        "Devices on my network",
        &[
            "Name",
            "Type",
            "Status",
            "IP address",
            "MAC address",
            "Private address",
            "Vendor",
            "Discovered name",
            "Name source",
            "Open ports",
            "Web page title",
            "Services",
            "SNMP description",
            "Tags",
            "Notes",
            "Known",
            "Watched",
            "New",
            "First seen",
            "Last seen",
            "Reply time (ms)",
        ],
    );
    for d in list {
        let title = d
            .ports
            .iter()
            .filter(|p| probes::HTTP_PORTS.contains(&p.port))
            .find_map(|p| p.detail.clone())
            .unwrap_or_default();
        t.push(vec![
            display_name(d),
            device_type(d).word().to_string(),
            if d.online { "Online" } else { "Offline" }.to_string(),
            d.last_ip.clone(),
            d.mac.clone(),
            export::yes_no(d.random_mac),
            d.vendor.clone().unwrap_or_default(),
            d.name.clone().unwrap_or_default(),
            d.name_source.clone().unwrap_or_default(),
            d.ports
                .iter()
                .map(|p| format!("{} ({})", p.port, p.service))
                .collect::<Vec<_>>()
                .join(", "),
            title,
            d.services.join(", "),
            d.snmp_descr.clone().unwrap_or_default(),
            d.tags.join(", "),
            d.notes.clone(),
            export::yes_no(d.known),
            export::yes_no(d.watch),
            export::yes_no(is_new(d, fresh)),
            fmt::date_time(d.first_seen, offset),
            fmt::date_time(d.last_seen, offset),
            d.rtt_ms.map(|r| r.to_string()).unwrap_or_default(),
        ]);
    }
    t
}

/// Progress of a scan as a fraction and a sentence.
pub fn progress_text(phase: Phase, done: u32, total: u32) -> (f32, String) {
    let done = done.min(total);
    let fraction = if total == 0 { 0.0 } else { done as f32 / total as f32 };
    let text = match phase {
        Phase::Sweep if total == 0 => "Starting the scan".to_string(),
        Phase::Sweep if done == total => format!(
            "All {} addresses checked, finishing",
            fmt::thousands(u64::from(total))
        ),
        Phase::Sweep => format!(
            "{} of {} addresses checked",
            fmt::thousands(u64::from(done)),
            fmt::thousands(u64::from(total))
        ),
        Phase::Ports => format!(
            "Checking common ports on the devices found ({} %)",
            (fraction * 100.0).round() as u32
        ),
        Phase::Names => "Asking the devices found for their names".to_string(),
        Phase::Snmp => "Reading device descriptions (SNMP)".to_string(),
    };
    (fraction, text)
}

fn phase_code(p: Phase) -> u8 {
    match p {
        Phase::Sweep => 0,
        Phase::Ports => 1,
        Phase::Names => 2,
        Phase::Snmp => 3,
    }
}

fn phase_from(code: u8) -> Phase {
    match code {
        1 => Phase::Ports,
        2 => Phase::Names,
        3 => Phase::Snmp,
        _ => Phase::Sweep,
    }
}

// --------------------------------------------------------------------------------------
// Page state and background work
// --------------------------------------------------------------------------------------

/// The four views of the page.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DevView {
    #[default]
    List,
    Map,
    History,
    ThisPc,
}

const VIEWS: [(DevView, &str); 4] = [
    (DevView::List, "Devices"),
    (DevView::Map, "Map"),
    (DevView::History, "History"),
    (DevView::ThisPc, "This PC"),
];

pub(super) struct Scan {
    rx: Receiver<Result<Vec<FoundDevice>, String>>,
    cancel: Arc<AtomicBool>,
    phase: Arc<AtomicU8>,
    done: Arc<AtomicU32>,
    total: Arc<AtomicU32>,
    /// Started by the timer, not by the user.
    auto: bool,
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Text being edited in the details panel, saved when the field loses focus.
#[derive(Default)]
pub(super) struct Edits {
    pub key: String,
    pub label: String,
    pub notes: String,
    pub tags: String,
}

/// State of this page.
#[derive(Default)]
pub struct DevicesPage {
    pub(super) demo: bool,
    pub(super) book: DeviceBook,
    path: PathBuf,
    /// Unix time of the last finished scan in this session.
    pub(super) scanned_at: Option<i64>,
    /// MAC addresses first seen in the latest scan.
    pub(super) fresh: HashSet<String>,
    scan: Option<Scan>,
    /// A frozen progress display for the demo: (phase, done, total).
    demo_progress: Option<(Phase, u32, u32)>,
    error: Option<String>,
    /// When the timer for the automatic scan was last reset.
    timer: Option<Instant>,
    pub(super) query: ListQuery,
    sort: (DevSort, bool),
    pub(super) view: DevView,
    /// The device whose details are shown.
    pub(super) selected: Option<String>,
    pub(super) edits: Edits,
    /// The book changed in a place that cannot report a failed save.
    unsaved: bool,
    /// The scan options are unfolded.
    options_open: bool,
    /// The ranges and community being typed (saved when valid).
    ranges_text: String,
    community_text: String,
    pub(super) show_offline_on_map: bool,
    pub(super) history_filter: usize,
    /// Wake-on-LAN being sent: the result arrives here.
    pub(super) wake_rx: Option<Receiver<Result<String, String>>>,
    // This PC.
    pub(super) inventory: Option<ThisPc>,
    pub(super) inventory_rx: Option<Receiver<ThisPc>>,
    pub(super) software_search: String,
    pub(super) show_all_updates: bool,
}

impl DevicesPage {
    pub fn new(demo: bool, view: &str, data_dir: &std::path::Path) -> Self {
        let mut page = DevicesPage {
            demo,
            path: data_dir.join("devices.json"),
            sort: (DevSort::Ip, true),
            timer: Some(Instant::now()),
            show_offline_on_map: true,
            ..Default::default()
        };
        if demo {
            let now = crate::sys::now_unix();
            page.book = crate::demo::wifi::device_book(now);
            page.scanned_at = Some(now - crate::demo::wifi::SCAN_AGO);
            page.fresh.insert(crate::demo::wifi::NEW_DEVICE.to_string());
            page.inventory = Some(crate::demo::inventory::this_pc(now));
            page.ranges_text = String::new();
            match view {
                "devices-scan" => page.demo_progress = Some((Phase::Ports, 412, 660)),
                "devices-details" => page.select(crate::demo::wifi::DETAIL_DEVICE),
                "devices-options" => {
                    page.options_open = true;
                    page.ranges_text = "192.168.50.0/24, 10.8.0.10-40".into();
                }
                "devices-map" => page.view = DevView::Map,
                "devices-history" => page.view = DevView::History,
                "devices-thispc" => page.view = DevView::ThisPc,
                _ => {}
            }
        } else {
            page.book = DeviceBook::load(&page.path);
            if view == "devices-thispc" {
                page.view = DevView::ThisPc;
            }
        }
        page
    }

    /// The number shown next to the page in the navigation rail.
    pub fn count(&self) -> Option<usize> {
        self.scanned_at
            .map(|_| self.book.devices.iter().filter(|d| d.online).count())
    }

    fn scanning(&self) -> bool {
        self.scan.is_some() || self.demo_progress.is_some()
    }

    pub(super) fn save(&self, app: &mut App) {
        if self.demo {
            return;
        }
        if let Err(e) = self.book.save(&self.path) {
            app.toast(e, true);
        }
    }

    /// Takes over what was typed in the details panel. The fields do this when
    /// they lose the focus, but they no longer exist when another device,
    /// another page or the end of the program comes first. True when something changed.
    pub(super) fn commit_edits(&mut self) -> bool {
        let edits = std::mem::take(&mut self.edits);
        let Some(d) = self.book.get(&edits.key) else {
            return false;
        };
        let label = edits.label.trim() != d.label;
        let notes = edits.notes.trim_end() != d.notes;
        let tags = devices::parse_tags(&edits.tags) != d.tags;
        if label {
            self.book.set_label(&edits.key, &edits.label);
        }
        if notes {
            self.book.set_notes(&edits.key, &edits.notes);
        }
        if tags {
            self.book.set_tags(&edits.key, &edits.tags);
        }
        label || notes || tags
    }

    /// Shows the details of a device and loads its texts for editing.
    pub(super) fn select(&mut self, key: &str) {
        self.unsaved |= self.commit_edits();
        let Some(d) = self.book.get(key) else {
            self.selected = None;
            return;
        };
        self.edits = Edits {
            key: key.to_string(),
            label: d.label.clone(),
            notes: d.notes.clone(),
            tags: d.tags.join(", "),
        };
        self.selected = Some(key.to_string());
    }

    fn start_scan(&mut self, app: &mut App, ctx: &egui::Context, auto: bool) {
        if self.demo || self.scan.is_some() {
            return;
        }
        let ranges = match targets::parse_ranges(&app.settings.devices_ranges) {
            Ok(r) => r,
            Err(e) => {
                if !auto {
                    self.error = Some(e);
                }
                return;
            }
        };
        self.error = None;
        let community = if app.settings.devices_snmp {
            wf_inventory::secret::unprotect(&app.settings.devices_snmp_community)
        } else {
            None
        };
        let (names, ports) = (app.settings.devices_names, app.settings.devices_ports);
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let phase = Arc::new(AtomicU8::new(0));
        let done = Arc::new(AtomicU32::new(0));
        let total = Arc::new(AtomicU32::new(0));
        let (c, ph, d, t, ctx) = (cancel.clone(), phase.clone(), done.clone(), total.clone(), ctx.clone());
        std::thread::spawn(move || {
            let network = devices::default_network();
            let result = match (network, ranges.is_empty()) {
                (None, true) => Err(
                    "No home or office network to scan was found. Connect to Wi-Fi or a \
                     network cable first."
                        .to_string(),
                ),
                (network, _) => {
                    let mut options = match &network {
                        Some(n) => devices::ScanOptions::for_network(n, names),
                        None => devices::ScanOptions {
                            subnet: Subnet {
                                addr: std::net::Ipv4Addr::UNSPECIFIED,
                                prefix: 32,
                            },
                            self_ip: None,
                            self_mac: String::new(),
                            gateway: None,
                            resolve_names: names,
                            ranges: Vec::new(),
                            probe_ports: false,
                            snmp_community: None,
                        },
                    };
                    options.ranges = ranges;
                    options.probe_ports = ports;
                    options.snmp_community = community;
                    let repaint = ctx.clone();
                    devices::scan_with(&devices::RealNet, &options, &c, &move |p, n, of| {
                        ph.store(phase_code(p), Ordering::Relaxed);
                        d.store(n, Ordering::Relaxed);
                        t.store(of, Ordering::Relaxed);
                        repaint.request_repaint();
                    })
                }
            };
            let _ = tx.send(result);
            ctx.request_repaint();
        });
        self.scan = Some(Scan {
            rx,
            cancel,
            phase,
            done,
            total,
            auto,
        });
    }

    fn stop_scan(&mut self) {
        if let Some(s) = &self.scan {
            s.cancel.store(true, Ordering::SeqCst);
        }
        self.demo_progress = None;
    }

    fn poll(&mut self, app: &mut App, ctx: &egui::Context) {
        if let Some(rx) = &self.inventory_rx {
            if let Ok(pc) = rx.try_recv() {
                self.inventory = Some(pc);
                self.inventory_rx = None;
            }
        }
        if let Some(rx) = &self.wake_rx {
            if let Ok(result) = rx.try_recv() {
                self.wake_rx = None;
                match result {
                    Ok(text) => app.toast(text, false),
                    Err(e) => app.toast(e, true),
                }
            }
        }
        let editing = app.tab == super::app::Tab::Devices
            && self.view != DevView::ThisPc
            && self.selected.as_deref() == Some(self.edits.key.as_str());
        if !editing && !self.edits.key.is_empty() {
            self.unsaved |= self.commit_edits();
        }
        if std::mem::take(&mut self.unsaved) {
            self.save(app);
        }
        if self.demo {
            return;
        }
        let finished = match &self.scan {
            Some(s) => match s.rx.try_recv() {
                Ok(result) => Some((result, s.auto)),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    Some((Err("The scan stopped unexpectedly.".to_string()), s.auto))
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            },
            None => None,
        };
        if let Some((result, auto)) = finished {
            self.scan = None;
            self.timer = Some(Instant::now());
            match result {
                Ok(found) => {
                    let report = self.book.merge_report(&found, app.now);
                    self.fresh = report.new.iter().map(|m| m.to_ascii_uppercase()).collect();
                    self.scanned_at = Some(app.now);
                    self.save(app);
                    let online = self.book.devices.iter().filter(|d| d.online).count();
                    let alert = new_device_alert(&self.book, &report.new)
                        .filter(|_| app.settings.alert_new_device);
                    let watch = if app.settings.alert_device_offline {
                        watch_alerts(&self.book, &report)
                    } else {
                        Vec::new()
                    };
                    let quiet = alert.is_none() && watch.is_empty();
                    if let Some(text) = alert {
                        app.alert("New device on your network", &text);
                    }
                    for (title, text) in watch {
                        app.alert(&title, &text);
                    }
                    if quiet && !auto {
                        app.toast(
                            format!(
                                "Scan finished: {online} {} online",
                                if online == 1 { "device" } else { "devices" }
                            ),
                            false,
                        );
                    }
                }
                Err(e) if e == CANCELLED => {
                    if !auto {
                        app.toast("Scan stopped. The list was left as it was.", false);
                    }
                }
                Err(e) => {
                    if !auto {
                        self.error = Some(e);
                    }
                }
            }
        }
        // The timer runs whichever page is shown.
        let every = Duration::from_secs(u64::from(app.settings.devices_scan_minutes.max(1)) * 60);
        if app.settings.devices_auto_scan
            && self.scan.is_none()
            && !app.still()
            && self.timer.is_none_or(|t| t.elapsed() >= every)
        {
            self.timer = Some(Instant::now());
            self.start_scan(app, ctx, true);
        }
    }
}

impl App {
    /// Called every frame, also while another page is shown: pick up results
    /// of background work here.
    pub(super) fn devices_poll(&mut self, ctx: &egui::Context) {
        let mut page = std::mem::take(&mut self.devices);
        page.poll(self, ctx);
        self.devices = page;
    }

    /// Called when the program closes: stop background work.
    pub(super) fn devices_exit(&mut self) {
        if let Some(s) = &self.devices.scan {
            s.cancel.store(true, Ordering::SeqCst);
        }
        self.devices.commit_edits();
        if !self.demo && !self.devices.book.devices.is_empty() {
            let _ = self.devices.book.save(&self.devices.path);
        }
    }

    pub(super) fn devices_ui(&mut self, ui: &mut Ui) {
        let mut page = std::mem::take(&mut self.devices);
        page.ui(self, ui);
        self.devices = page;
    }
}

// --------------------------------------------------------------------------------------
// The page
// --------------------------------------------------------------------------------------

const ROW_H: f32 = 46.0;
/// Width of the details panel next to the list.
const DETAIL_W: f32 = 372.0;

enum RowAction {
    Star(String, bool),
    Select(String),
    Forget(String),
}

impl DevicesPage {
    fn ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        if let Some(key) = app.confirmed_prefix("devices.forget:") {
            self.book.forget(&key);
            self.fresh.remove(&key.to_ascii_uppercase());
            if self.selected.as_deref() == Some(key.as_str()) {
                self.selected = None;
            }
            self.save(app);
            app.toast("The device was removed from the list.", false);
        }
        if app.confirmed("devices.clear-history") {
            self.book.clear_history();
            self.save(app);
            app.toast("The history was cleared. The devices stay in the list.", false);
        }

        // The network shown is the one with the default route.
        let network: Option<(Subnet, String)> = if self.demo {
            None
        } else {
            app.primary_adapter().and_then(|a| {
                a.ipv4.first().map(|n| {
                    (
                        Subnet {
                            addr: n.addr,
                            prefix: n.prefix,
                        },
                        a.name.clone(),
                    )
                })
            })
        };
        let custom = targets::parse_ranges(&app.settings.devices_ranges).unwrap_or_default();
        let (cidr, adapter, refusal) = if self.demo {
            (
                Some(crate::demo::wifi::SUBNET.to_string()),
                crate::demo::wifi::ADAPTER.to_string(),
                None,
            )
        } else if !custom.is_empty() {
            (
                Some(custom.iter().map(targets::Range::text).collect::<Vec<_>>().join(", ")),
                String::new(),
                None,
            )
        } else {
            match &network {
                Some((s, name)) => (Some(s.cidr()), name.clone(), s.scan_refusal()),
                None => (None, String::new(), None),
            }
        };
        let online = self.book.devices.iter().filter(|d| d.online).count();
        let subtitle = devices_subtitle(
            cidr.as_deref().map(|c| (c, adapter.as_str())),
            self.book.devices.len(),
            online,
            self.scanned_at.is_some(),
        );
        let scanning = self.scanning();
        let can_scan = cidr.is_some() && refusal.is_none();
        let (mut start, mut stop, mut do_export) = (false, false, false);
        let can_export = match self.view {
            DevView::ThisPc => self.inventory.is_some(),
            DevView::History => !self.book.events.is_empty() || !self.book.scans.is_empty(),
            _ => !self.book.devices.is_empty(),
        };
        widgets::page_header(ui, "Devices", &subtitle, |ui| {
            ui.add_enabled_ui(can_export, |ui| {
                if widgets::ghost_button(ui, &Icon::EXPORT.with("Export"))
                    .on_hover_text(match self.view {
                        DevView::ThisPc => "Save the inventory of this PC as CSV, HTML or JSON.",
                        DevView::History => "Save the history as CSV, HTML or JSON.",
                        _ => "Save the device list as CSV, HTML or JSON. The export contains device names and addresses.",
                    })
                    .clicked()
                {
                    do_export = true;
                }
            });
            if scanning {
                if widgets::ghost_button(ui, &Icon::STOP.with("Stop"))
                    .on_hover_text("Stop the scan. The list stays as it was.")
                    .clicked()
                {
                    stop = true;
                }
            } else if widgets::primary_button(ui, &Icon::SEARCH.with("Scan"), can_scan)
                .on_hover_text(if can_scan {
                    "Ask every address on your own network who is there. Takes under a minute."
                } else {
                    "There is no network that may be scanned."
                })
                .clicked()
            {
                start = true;
            }
        });
        if start {
            if self.demo {
                app.toast("Demo mode: nothing is scanned.", false);
            } else {
                self.start_scan(app, &ctx, false);
            }
        }
        if stop {
            self.stop_scan();
        }
        if do_export {
            match self.view {
                DevView::ThisPc => {
                    if let Some(pc) = &self.inventory {
                        let tables = super::thispc_view::inventory_tables(pc, &app.adapters);
                        app.export(&tables, "Inventory of this PC", "wireforge-this-pc");
                    }
                }
                DevView::History => {
                    let tables = super::devices_map::history_tables(&self.book, app.offset);
                    app.export(&tables, "Device history", "wireforge-device-history");
                }
                _ => {
                    let mut list = self.book.devices.clone();
                    sort_devices(&mut list, self.sort);
                    app.export(
                        &[devices_table(&list, &self.fresh, app.offset)],
                        "Devices on my network",
                        "wireforge-devices",
                    );
                }
            }
        }

        if let Some(reason) = &refusal {
            widgets::notice(
                ui,
                Icon::SHIELD,
                p.warn,
                &format!(
                    "{reason} WireForge only scans private networks, so the Scan button is off. \
                     You can type other private ranges under Scan options."
                ),
            );
            ui.add_space(10.0);
        }
        if let Some(e) = self.error.clone() {
            let mut dismiss = false;
            widgets::notice_with(
                ui,
                Icon::WARNING,
                p.warn,
                &format!("The scan did not finish. {e}"),
                |ui| {
                    if widgets::ghost_button(ui, "Dismiss").clicked() {
                        dismiss = true;
                    }
                },
            );
            if dismiss {
                self.error = None;
            }
            ui.add_space(10.0);
        }

        // The view switcher.
        let current = VIEWS.iter().position(|(v, _)| *v == self.view).unwrap_or(0);
        let labels: Vec<&str> = VIEWS.iter().map(|(_, l)| *l).collect();
        if let Some(i) = widgets::segmented(ui, &labels, current) {
            self.view = VIEWS[i].0;
        }
        ui.add_space(10.0);

        match self.view {
            DevView::List => {
                self.scan_card(app, ui);
                ui.add_space(10.0);
                self.list_ui(app, ui);
            }
            DevView::Map => self.map_ui(app, ui),
            DevView::History => self.history_ui(app, ui),
            DevView::ThisPc => self.thispc_ui(app, ui),
        }
    }

    fn list_ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let counts = filter_counts(&self.book.devices, &self.fresh);
        ui.horizontal(|ui| {
            let chips = [
                ("All", DevFilter::All, "Every device ever seen"),
                ("Online", DevFilter::Online, "Devices that answered in the last scan"),
                ("New", DevFilter::New, "Seen for the first time in the last scan"),
                ("Unknown", DevFilter::Unknown, "Devices you have not starred as known"),
                ("Watched", DevFilter::Watched, "Devices you get an alert for when they go offline"),
            ];
            for (i, (label, filter, tip)) in chips.into_iter().enumerate() {
                if widgets::chip(ui, label, Some(counts[i]), self.query.filter == filter)
                    .on_hover_text(tip)
                    .clicked()
                {
                    self.query.filter = filter;
                }
            }
            ui.add_space(4.0);
            let kinds: Vec<DeviceType> = DeviceType::ALL
                .into_iter()
                .filter(|k| self.book.devices.iter().any(|d| device_type(d) == *k))
                .collect();
            egui::ComboBox::from_id_salt("dev-kind")
                .selected_text(self.query.kind.map(|k| k.word()).unwrap_or("All types"))
                .width(150.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.query.kind, None, "All types");
                    for k in kinds {
                        ui.selectable_value(&mut self.query.kind, Some(k), format!("{}  {}", type_icon(k).glyph(), k.word()));
                    }
                });
            let tags = self.book.all_tags();
            if !tags.is_empty() {
                egui::ComboBox::from_id_salt("dev-tag")
                    .selected_text(self.query.tag.clone().unwrap_or_else(|| "All tags".into()))
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.query.tag, None, "All tags");
                        for t in tags {
                            ui.selectable_value(&mut self.query.tag, Some(t.clone()), t);
                        }
                    });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let w = (ui.available_width() - 24.0).clamp(120.0, 240.0);
                widgets::search_box(ui, &mut self.query.search, "Search name, address, notes", w);
            });
        });
        ui.add_space(8.0);

        let mut list: Vec<KnownDevice> = self
            .book
            .devices
            .iter()
            .filter(|d| device_matches(d, &self.query, &self.fresh))
            .cloned()
            .collect();
        sort_devices(&mut list, self.sort);

        let selected = self
            .selected
            .clone()
            .filter(|k| self.book.get(k).is_some());
        if selected.is_none() {
            self.selected = None;
        }
        let height = (ui.available_height() - 4.0).max(160.0);
        if let Some(key) = selected {
            let total_w = ui.available_width();
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(total_w - DETAIL_W - 12.0, height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| self.table_ui(app, ui, &list, height),
                );
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(
                    vec2(DETAIL_W, height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(DETAIL_W);
                        self.detail_ui(app, ui, &key, height);
                    },
                );
            });
        } else {
            self.table_ui(app, ui, &list, height);
        }
        let _ = p;
    }

    fn table_ui(&mut self, app: &mut App, ui: &mut Ui, list: &[KnownDevice], height: f32) {
        let p = pal(ui);
        let wide = ui.available_width() >= 900.0;
        let (cols, sorts): (Vec<Col>, Vec<Option<DevSort>>) = if wide {
            (
                vec![
                    Col::fixed("", 14.0),
                    Col::flex("Device", 2.0),
                    Col::fixed("IP address", 104.0),
                    Col::flex("MAC address", 0.9),
                    Col::flex("Vendor", 0.85),
                    Col::flex("Services", 0.85),
                    Col::fixed("Last seen", 82.0),
                    Col::fixed("", 62.0),
                ],
                vec![
                    None,
                    Some(DevSort::Name),
                    Some(DevSort::Ip),
                    Some(DevSort::Mac),
                    Some(DevSort::Vendor),
                    Some(DevSort::Services),
                    Some(DevSort::Last),
                    None,
                ],
            )
        } else {
            (
                vec![
                    Col::fixed("", 14.0),
                    Col::flex("Device", 1.5),
                    Col::fixed("IP address", 104.0),
                    Col::fixed("Last seen", 78.0),
                    Col::fixed("", 62.0),
                ],
                vec![None, Some(DevSort::Name), Some(DevSort::Ip), Some(DevSort::Last), None],
            )
        };
        let table_h = (height - 32.0 - 30.0).max(120.0);
        let (now, offset) = (app.now, app.offset);
        let scanning = self.scanning();
        let mut actions: Vec<RowAction> = Vec::new();
        widgets::card(ui, |ui| {
            let sorted = sorts
                .iter()
                .position(|s| *s == Some(self.sort.0))
                .map(|i| (i, self.sort.1));
            if let Some(s) = widgets::table_header(ui, &cols, sorted).and_then(|i| sorts[i]) {
                self.sort = if self.sort.0 == s {
                    (s, !self.sort.1)
                } else {
                    // Dates start with the most recent.
                    (s, s != DevSort::Last)
                };
            }
            if list.is_empty() {
                ui.allocate_ui(vec2(ui.available_width(), table_h), |ui| {
                    if self.book.devices.is_empty() {
                        widgets::empty_state(
                            ui,
                            Icon::DEVICES,
                            p.muted,
                            "No devices yet",
                            if scanning {
                                "The scan is running. Devices appear here when it has finished."
                            } else {
                                "Press Scan to see which phones, computers, TVs and other devices \
                                 are on your network right now."
                            },
                        );
                    } else {
                        widgets::empty_state(
                            ui,
                            Icon::DEVICES,
                            p.muted,
                            "Nothing matches",
                            "Pick another filter or clear the search to see more devices.",
                        );
                    }
                });
                return;
            }
            let last = cols.len() - 1;
            egui::ScrollArea::vertical()
                .id_salt("devices")
                .auto_shrink([false, false])
                .max_height(table_h)
                .show_rows(ui, ROW_H, list.len(), |ui, range| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for d in &list[range] {
                        let key = device_key(d).to_string();
                        let is_selected = self.selected.as_deref() == Some(key.as_str());
                        let (cells, row) = widgets::table_row(ui, &cols, ROW_H, is_selected);
                        // Status
                        let c = cells[0].center();
                        if d.online {
                            ui.painter().circle_filled(c, 4.5, p.good);
                        } else {
                            ui.painter().circle_stroke(c, 4.0, Stroke::new(1.5_f32, p.faint));
                        }
                        ui.interact(cells[0].expand2(vec2(6.0, 0.0)), ui.id().with((&key, "dot")), Sense::hover())
                            .on_hover_text(if d.online {
                                match d.rtt_ms {
                                    Some(ms) => format!("Online in the last scan (answered in {ms} ms)"),
                                    None => "Online in the last scan".to_string(),
                                }
                            } else {
                                format!("Offline: last seen {}", fmt::ago(now, d.last_seen))
                            });
                        // Device
                        let cell = cells[1];
                        let kind = device_type(d);
                        let icon = Rect::from_center_size(cell.left_center() + vec2(13.0, 0.0), vec2(26.0, 26.0));
                        ui.painter().text(
                            icon.center(),
                            Align2::CENTER_CENTER,
                            type_icon(kind).glyph(),
                            regular(17.0),
                            if d.online { p.muted } else { p.faint },
                        );
                        let text = Rect::from_min_max(pos2(cell.left() + 34.0, cell.top()), cell.right_bottom());
                        let mut badges: Vec<(String, egui::Color32)> = [
                            (d.is_self, "This PC", p.accent),
                            (d.is_gateway, "Router", p.info),
                            (is_new(d, &self.fresh), "New", p.warn),
                                                    ]
                        .into_iter()
                        .filter(|b| b.0)
                        .map(|b| (b.1.to_string(), b.2))
                        .collect();
                        if let Some(tag) = d.tags.first().filter(|_| badges.is_empty()) {
                            badges.push((tag.clone(), p.accent));
                        }
                        let name = display_name(d);
                        let named = !d.label.trim().is_empty() || d.name.is_some() || d.vendor.is_some() || d.snmp_name.is_some();
                        let sub = match (&d.name, d.label.trim().is_empty()) {
                            // The user's label is shown: keep the discovered name visible.
                            (Some(n), false) => Some(format!("{} \u{b7} {n}", kind.word())),
                            _ => Some(kind.word().to_string()),
                        };
                        let (top, bottom) = if sub.is_some() { two_lines(text) } else { (text, text) };
                        let font = if named { semibold(13.5) } else { regular(13.5) };
                        let color = if !named || !d.online { p.muted } else { p.text };
                        let reserve: f32 = badges.iter().map(|b| b.0.chars().count() as f32 * 6.0 + 18.0).sum();
                        let name_w = (top.width() - reserve).max(60.0);
                        let w = if super::bidi::needs_native(&name) {
                            // Right-to-left names are not shortened when they can
                            // fit: the badges give way instead.
                            let natural = super::bidi::measure(ui, &name, 13.5, named).map(|m| m.x + 2.0);
                            let w = natural
                                .map(|n| n.min(name_w.max(top.width() - 8.0)))
                                .unwrap_or(name_w);
                            let r = Rect::from_min_size(top.min, vec2(w, top.height()));
                            widgets::text_in(ui, r, &name, font.clone(), color);
                            w
                        } else {
                            let galley = widgets::elided(ui, &name, font, color, name_w);
                            let w = galley.size().x;
                            ui.painter()
                                .galley(pos2(top.left(), top.center().y - galley.size().y / 2.0), galley, color);
                            w
                        };
                        let mut x = top.left() + w + 8.0;
                        for (label, color) in badges {
                            let r = Rect::from_min_max(pos2(x, top.top()), pos2(cell.right(), top.bottom()));
                            if r.width() >= label.chars().count() as f32 * 6.0 + 18.0 {
                                x += badge_in(ui, r, &label, color) + 5.0;
                            }
                        }
                        if let Some(sub) = sub {
                            widgets::text_in(ui, bottom, &sub, regular(11.5), p.faint);
                        }
                        // IP address
                        widgets::text_in(ui, cells[2], &d.last_ip, regular(13.5), p.text);
                        let mut next = 3;
                        if wide {
                            // MAC address
                            if d.mac.is_empty() {
                                widgets::text_in(ui, cells[3], "Not known", regular(13.0), p.faint);
                            } else if d.random_mac {
                                let (top, bottom) = two_lines(cells[3]);
                                widgets::text_in(ui, top, &d.mac, regular(13.0), p.muted);
                                widgets::text_in(ui, bottom, "private address", regular(11.5), p.faint);
                                ui.interact(cells[3], ui.id().with((&key, "mac")), Sense::hover()).on_hover_text(
                                    "A private (randomised) address: phones and tablets invent one per \
                                     network to be harder to track, so it does not reveal the maker.",
                                );
                            } else {
                                widgets::text_in(ui, cells[3], &d.mac, regular(13.0), p.muted);
                            }
                            match &d.vendor {
                                Some(v) => widgets::text_in(ui, cells[4], v, regular(13.0), p.muted),
                                None => widgets::text_in(ui, cells[4], "Unknown", regular(13.0), p.faint),
                            };
                            let services = services_text(d, 2);
                            if services.is_empty() {
                                widgets::text_in(
                                    ui,
                                    cells[5],
                                    if d.ports_at == 0 { "Not checked" } else { "None open" },
                                    regular(13.0),
                                    p.faint,
                                );
                            } else {
                                widgets::text_in(ui, cells[5], &services, regular(13.0), p.muted);
                            }
                            next = 6;
                        }
                        widgets::text_in(ui, cells[next], &fmt::ago(now, d.last_seen), regular(13.0), p.muted);
                        ui.interact(cells[next], ui.id().with((&key, "last")), Sense::hover())
                            .on_hover_text(format!(
                                "Last seen {}, first seen {}",
                                fmt::date_time(d.last_seen, offset),
                                fmt::date_time(d.first_seen, offset)
                            ));
                        // Actions
                        let cell = cells[last];
                        let slot = |i: f32| {
                            Rect::from_center_size(
                                pos2(cell.left() + 15.0 + 31.0 * i, cell.center().y),
                                vec2(29.0, 29.0),
                            )
                        };
                        if icon_at(
                            ui,
                            slot(0.0),
                            (&key, "star"),
                            if d.known { Icon::STAR_FILLED } else { Icon::STAR },
                            if d.known { p.warn } else { p.faint },
                            true,
                            if d.known {
                                "Known device. Click to remove the mark."
                            } else {
                                "Mark as known: a device you recognise and trust"
                            },
                        )
                        .clicked()
                        {
                            actions.push(RowAction::Star(key.clone(), !d.known));
                        }
                        if icon_at(
                            ui,
                            slot(1.0),
                            (&key, "forget"),
                            Icon::DELETE,
                            p.muted,
                            true,
                            "Forget this device (it comes back when a scan sees it again)",
                        )
                        .clicked()
                        {
                            actions.push(RowAction::Forget(key.clone()));
                        } else if row.clicked() {
                            actions.push(RowAction::Select(key.clone()));
                        }
                    }
                });
        });

        for action in actions {
            match action {
                RowAction::Star(key, known) => {
                    self.book.set_known(&key, known);
                    self.save(app);
                }
                RowAction::Select(key) => {
                    if self.selected.as_deref() == Some(key.as_str()) {
                        self.selected = None;
                    } else {
                        self.select(&key);
                    }
                }
                RowAction::Forget(key) => self.ask_forget(app, &key),
            }
        }
    }

    pub(super) fn ask_forget(&mut self, app: &mut App, key: &str) {
        let Some(d) = self.book.get(key) else {
            return;
        };
        let mut lines = vec![format!("{} at {}", display_name(d), d.last_ip)];
        if !d.mac.is_empty() {
            lines.push(format!("MAC address {}", d.mac));
        }
        app.ask(Confirm {
            title: "Forget this device?".into(),
            intro: "The device, its name, notes and tags are removed from WireForge's list. \
                    Nothing changes on the network: if the device is still there, the next \
                    scan lists it again as new."
                .into(),
            lines,
            button: "Forget".into(),
            danger: true,
            tag: format!("devices.forget:{key}"),
        });
    }

    /// What a scan does, its switches and its progress.
    fn scan_card(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        let progress = match (&self.scan, self.demo_progress) {
            (Some(s), _) => Some((
                phase_from(s.phase.load(Ordering::Relaxed)),
                s.done.load(Ordering::Relaxed),
                s.total.load(Ordering::Relaxed),
            )),
            (None, demo) => demo,
        };
        let online = self.book.devices.iter().filter(|d| d.online).count();
        let mut toggle_options = false;
        widgets::card(ui, |ui| {
            widgets::columns_weighted(ui, &[2.0, 1.0], |col, ui| {
                if col == 0 {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "A scan asks each address on your own network who is there, like the \
                                 device list in a router, then checks a few common ports and asks each \
                                 device its name. It never looks outside private networks and sends \
                                 nothing to the internet.",
                            )
                            .size(13.0)
                            .color(p.muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(2.0);
                    match progress {
                        Some((phase, done, total)) => {
                            let (fraction, text) = progress_text(phase, done, total);
                            charts::meter_bar(ui, fraction, p.accent, 8.0);
                            ui.label(RichText::new(text).font(semibold(13.0)));
                        }
                        None => {
                            let line = match self.scanned_at {
                                Some(t) => format!(
                                    "Last scan {}: {online} {} online.",
                                    fmt::ago(app.now, t),
                                    if online == 1 { "device" } else { "devices" }
                                ),
                                None => "No scan yet since WireForge started.".to_string(),
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(line).font(semibold(13.0)));
                                if ui
                                    .link(if self.options_open { "Hide scan options" } else { "Scan options" })
                                    .clicked()
                                {
                                    toggle_options = true;
                                }
                            });
                        }
                    }
                } else {
                    let row = |ui: &mut Ui, on: bool, label: &str, tip: &str| -> bool {
                        let mut clicked = false;
                        ui.horizontal(|ui| {
                            clicked = widgets::toggle(ui, on, true).on_hover_text(tip).clicked();
                            ui.add(egui::Label::new(RichText::new(label).size(13.5)).truncate())
                                .on_hover_text(tip);
                        });
                        clicked
                    };
                    ui.add_space(2.0);
                    if row(
                        ui,
                        app.settings.devices_names,
                        "Look up device names",
                        "Asks the devices found for their names (mDNS, NetBIOS, LLMNR, SSDP, \
                         WS-Discovery and your DNS server). Small queries on the local network only.",
                    ) {
                        app.settings.devices_names = !app.settings.devices_names;
                        app.save_settings();
                    }
                    if row(
                        ui,
                        app.settings.devices_ports,
                        "Check common ports",
                        "Tries a short list of well-known ports (web page, file sharing, Remote \
                         Desktop, printing…) on each device found, to tell what it is and what it \
                         offers. Nothing is logged in to.",
                    ) {
                        app.settings.devices_ports = !app.settings.devices_ports;
                        app.save_settings();
                    }
                    ui.horizontal(|ui| {
                        let tip = "Repeats the scan regularly while WireForge runs, so a new device \
                                   is noticed soon after it joins and watched devices are followed.";
                        if widgets::toggle(ui, app.settings.devices_auto_scan, true)
                            .on_hover_text(tip)
                            .clicked()
                        {
                            app.settings.devices_auto_scan = !app.settings.devices_auto_scan;
                            app.save_settings();
                            self.timer = Some(Instant::now());
                        }
                        ui.label(RichText::new("Scan every").size(13.5)).on_hover_text(tip);
                        let mut minutes = app.settings.devices_scan_minutes;
                        egui::ComboBox::from_id_salt("dev-every")
                            .selected_text(format!("{minutes} min"))
                            .width(70.0)
                            .show_ui(ui, |ui| {
                                for m in crate::settings::SCAN_MINUTES {
                                    ui.selectable_value(&mut minutes, m, format!("{m} min"));
                                }
                            });
                        if minutes != app.settings.devices_scan_minutes {
                            app.settings.devices_scan_minutes = minutes;
                            app.save_settings();
                            self.timer = Some(Instant::now());
                        }
                    });
                }
            });
            if self.options_open {
                ui.add_space(6.0);
                widgets::divider(ui);
                ui.add_space(6.0);
                self.options_ui(app, ui);
            }
        });
        if toggle_options {
            self.options_open = !self.options_open;
            if self.options_open {
                self.ranges_text = app.settings.devices_ranges.clone();
                self.community_text.clear();
            }
        }
    }

    /// Custom ranges, SNMP and offline alerts.
    fn options_ui(&mut self, app: &mut App, ui: &mut Ui) {
        let p = pal(ui);
        widgets::columns_weighted(ui, &[1.2, 1.0], |col, ui| {
            if col == 0 {
                ui.label(RichText::new("Addresses to scan").font(semibold(13.5)));
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Leave empty to scan the network this PC is on. Or type private ranges, \
                             for example 192.168.1.0/24, 10.0.0.20-60 or 10.0.5.9 (at most 1,024 \
                             addresses). Networks behind a router are found by ping and a few ports, \
                             without MAC addresses.",
                        )
                        .size(12.5)
                        .color(p.muted),
                    )
                    .wrap(),
                );
                let parsed = targets::parse_ranges(&self.ranges_text);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ranges_text)
                            .hint_text("The network this PC is on")
                            .desired_width((ui.available_width() - 90.0).max(120.0))
                            .margin(egui::Margin::symmetric(10, 6)),
                    );
                    let changed = self.ranges_text.trim() != app.settings.devices_ranges.trim();
                    if widgets::primary_button(ui, "Use", parsed.is_ok() && changed).clicked() {
                        app.settings.devices_ranges = self.ranges_text.trim().to_string();
                        app.save_settings();
                        app.toast(
                            if app.settings.devices_ranges.is_empty() {
                                "Scans cover the network this PC is on.".to_string()
                            } else {
                                format!(
                                    "Scans cover {} addresses.",
                                    targets::total_addresses(&parsed.clone().unwrap_or_default())
                                )
                            },
                            false,
                        );
                    }
                });
                match parsed {
                    Err(e) => {
                        ui.label(RichText::new(e).size(12.5).color(p.warn));
                    }
                    Ok(r) if !r.is_empty() => {
                        ui.label(
                            RichText::new(format!("{} addresses", targets::total_addresses(&r)))
                                .size(12.5)
                                .color(p.faint),
                        );
                    }
                    Ok(_) => {}
                }
            } else {
                ui.label(RichText::new("SNMP descriptions").font(semibold(13.5)));
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Printers, switches and storage boxes can describe themselves over SNMP \
                             (read only). It needs the community string set on those devices; it is \
                             kept encrypted for your Windows account and never exported.",
                        )
                        .size(12.5)
                        .color(p.muted),
                    )
                    .wrap(),
                );
                ui.horizontal(|ui| {
                    if widgets::toggle(ui, app.settings.devices_snmp, true).clicked() {
                        app.settings.devices_snmp = !app.settings.devices_snmp;
                        app.save_settings();
                    }
                    ui.label(RichText::new("Ask SNMP").size(13.5));
                    let stored = !app.settings.devices_snmp_community.is_empty();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.community_text)
                            .password(true)
                            .hint_text(if stored { "Saved (type to replace)" } else { "Community string" })
                            .desired_width(150.0)
                            .margin(egui::Margin::symmetric(10, 6)),
                    );
                    if widgets::ghost_button_enabled(ui, "Save", !self.community_text.trim().is_empty()).clicked() {
                        match wf_inventory::secret::protect(self.community_text.trim()) {
                            Ok(stored) => {
                                app.settings.devices_snmp_community = stored;
                                app.save_settings();
                                self.community_text.clear();
                                app.toast("The community string was saved, encrypted.", false);
                            }
                            Err(e) => app.toast(e, true),
                        }
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if widgets::toggle(ui, app.settings.alert_device_offline, true).clicked() {
                        app.settings.alert_device_offline = !app.settings.alert_device_offline;
                        app.save_settings();
                    }
                    ui.label(RichText::new("Alert when a watched device goes offline or comes back").size(13.5));
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wf_wifi::OpenPort;

    fn dev(ip: &str, mac: &str) -> KnownDevice {
        KnownDevice {
            mac: mac.into(),
            last_ip: ip.into(),
            online: true,
            ..Default::default()
        }
    }

    #[test]
    fn typed_names_and_notes_survive_a_click_elsewhere() {
        const A: &str = "00:00:5E:00:53:0A";
        const B: &str = "00:00:5E:00:53:0B";
        let mut page = DevicesPage::default();
        page.book.devices = vec![dev("192.0.2.1", A), dev("192.0.2.2", B)];
        page.select(A);
        assert!(!page.unsaved, "nothing was typed");
        page.edits.label = "Printer ".into();
        page.edits.notes = "Upstairs\n".into();
        page.edits.tags = "work, Work, home".into();
        // The user clicks another device while the field still has the focus.
        page.select(B);
        assert!(page.unsaved);
        let a = page.book.get(A).unwrap();
        assert_eq!((a.label.as_str(), a.notes.as_str()), ("Printer", "Upstairs"));
        assert_eq!(a.tags, ["work", "home"]);
        assert_eq!(page.book.get(B).unwrap().label, "");
        assert!(!page.commit_edits());
        // A device that was forgotten in the meantime is not brought back.
        page.select(A);
        page.edits.label = "Ghost".into();
        page.book.forget(A);
        assert!(!page.commit_edits());
        assert_eq!(page.book.devices.len(), 1);
    }

    fn q(filter: DevFilter) -> ListQuery {
        ListQuery {
            filter,
            ..ListQuery::default()
        }
    }

    fn ports(list: &[u16]) -> Vec<OpenPort> {
        list.iter()
            .map(|p| OpenPort {
                port: *p,
                service: probes::service_name(*p),
                detail: None,
            })
            .collect()
    }

    #[test]
    fn ip_addresses_sort_numerically() {
        assert!(ip_number("192.168.1.9") < ip_number("192.168.1.10"));
        assert!(ip_number("192.168.1.200") < ip_number("192.168.2.1"));
        assert_eq!(ip_number("not an address"), u32::MAX);
        assert_eq!(ip_number(""), u32::MAX);
        let mut list = vec![
            dev("192.168.1.100", "A"),
            dev("192.168.1.9", "B"),
            dev("", "C"),
            dev("192.168.1.23", "D"),
        ];
        sort_devices(&mut list, (DevSort::Ip, true));
        let ips: Vec<&str> = list.iter().map(|d| d.last_ip.as_str()).collect();
        assert_eq!(ips, vec!["192.168.1.9", "192.168.1.23", "192.168.1.100", ""]);
        sort_devices(&mut list, (DevSort::Ip, false));
        assert_eq!(list[1].last_ip, "192.168.1.100");
    }

    #[test]
    fn names_fall_back_in_order() {
        let mut d = dev("192.168.1.5", "AA:BB:CC:00:00:01");
        assert_eq!(display_name(&d), "Unknown device");
        d.vendor = Some("Northwind Devices".into());
        assert_eq!(display_name(&d), "Northwind Devices device");
        d.snmp_name = Some("NW-1".into());
        assert_eq!(display_name(&d), "NW-1");
        d.name = Some("attic-storage".into());
        assert_eq!(display_name(&d), "attic-storage");
        d.label = "  Attic box ".into();
        assert_eq!(display_name(&d), "Attic box");
        d.label = "   ".into();
        assert_eq!(display_name(&d), "attic-storage");
        assert_eq!(device_key(&d), "AA:BB:CC:00:00:01");
        d.mac.clear();
        assert_eq!(device_key(&d), "192.168.1.5");
        // Kurdish and Arabic labels are kept as typed.
        d.label = "تەلەفزیۆنی ژووری دانیشتن".into();
        assert_eq!(display_name(&d), "تەلەفزیۆنی ژووری دانیشتن");
    }

    #[test]
    fn every_type_has_an_icon() {
        for t in DeviceType::ALL {
            assert!(t == DeviceType::ThisPc || t == DeviceType::Computer || type_icon(t) != Icon::PC);
        }
        assert!(type_icon(DeviceType::Tv) == Icon::TV);
        assert!(type_icon(DeviceType::Camera) == Icon::CAMERA);
    }

    #[test]
    fn filters_search_and_counts() {
        let mut a = dev("192.168.1.2", "AA:00:00:00:00:01");
        a.known = true;
        a.tags = vec!["Family".into()];
        let mut b = dev("192.168.1.3", "AA:00:00:00:00:02");
        b.online = false;
        b.watch = true;
        b.notes = "Behind the sofa".into();
        let mut c = dev("192.168.1.4", "aa:00:00:00:00:03");
        c.ports = ports(&[9100]);
        let mut me = dev("192.168.1.9", "AA:00:00:00:00:09");
        me.is_self = true;
        let fresh: HashSet<String> = ["AA:00:00:00:00:03".to_string(), "AA:00:00:00:00:01".to_string()]
            .into_iter()
            .collect();
        let list = vec![a.clone(), b.clone(), c.clone(), me.clone()];
        assert_eq!(filter_counts(&list, &fresh), [4, 3, 1, 2, 1]);
        assert!(is_new(&c, &fresh));
        assert!(!is_new(&a, &fresh), "marked as known");
        assert!(!device_matches(&me, &q(DevFilter::Unknown), &fresh), "this PC is never unknown");
        let search = |s: &str| ListQuery {
            search: s.into(),
            ..ListQuery::default()
        };
        assert!(device_matches(&b, &search("00:02"), &fresh));
        assert!(device_matches(&b, &search("1.3"), &fresh));
        assert!(device_matches(&b, &search("SOFA"), &fresh), "notes are searched");
        assert!(device_matches(&a, &search("family"), &fresh), "tags are searched");
        assert!(device_matches(&c, &search("printer"), &fresh), "types and ports are searched");
        assert!(device_matches(&c, &search("9100"), &fresh));
        assert!(!device_matches(&b, &q(DevFilter::Online), &fresh));
        let by_kind = ListQuery {
            kind: Some(DeviceType::Printer),
            ..ListQuery::default()
        };
        assert!(device_matches(&c, &by_kind, &fresh));
        assert!(!device_matches(&a, &by_kind, &fresh));
        let by_tag = ListQuery {
            tag: Some("family".into()),
            ..ListQuery::default()
        };
        assert!(device_matches(&a, &by_tag, &fresh));
        assert!(!device_matches(&b, &by_tag, &fresh));
    }

    #[test]
    fn sorting_by_name_services_and_dates() {
        let mut a = dev("192.168.1.9", "A");
        a.label = "zebra".into();
        a.last_seen = 10;
        let mut b = dev("192.168.1.3", "B");
        b.name = Some("Apple-tree".into());
        b.last_seen = 30;
        b.ports = ports(&[80, 443, 22]);
        let mut c = dev("192.168.1.5", "C");
        c.last_seen = 20;
        let mut list = vec![a, b, c];
        sort_devices(&mut list, (DevSort::Name, true));
        assert_eq!(
            list.iter().map(display_name).collect::<Vec<_>>(),
            vec!["Apple-tree", "Unknown device", "zebra"]
        );
        sort_devices(&mut list, (DevSort::Last, false));
        assert_eq!(list.iter().map(|d| d.last_seen).collect::<Vec<_>>(), vec![30, 20, 10]);
        sort_devices(&mut list, (DevSort::Services, true));
        assert_eq!(list[0].last_ip, "192.168.1.3", "most open ports first");
        sort_devices(&mut list, (DevSort::Vendor, true));
        assert_eq!(list[0].last_ip, "192.168.1.3");
    }

    #[test]
    fn subtitles() {
        assert_eq!(
            devices_subtitle(Some(("192.168.50.0/24", "Wi-Fi")), 12, 10, true),
            "Network 192.168.50.0/24 on Wi-Fi. 10 of 12 devices online in the last scan."
        );
        assert_eq!(
            devices_subtitle(Some(("10.0.0.0/24", "")), 1, 1, true),
            "Network 10.0.0.0/24. 1 of 1 device online in the last scan."
        );
        assert_eq!(
            devices_subtitle(Some(("10.0.0.0/24", "Ethernet")), 3, 0, false),
            "Network 10.0.0.0/24 on Ethernet. 3 devices remembered from earlier scans."
        );
        assert_eq!(devices_subtitle(None, 0, 0, false), "Not connected to a network. Not scanned yet.");
    }

    #[test]
    fn alerts_summarise() {
        let mut named = dev("192.168.1.7", "AA:00:00:00:00:07");
        named.name = Some("Hallway printer".into());
        let bare = dev("192.168.1.8", "AA:00:00:00:00:08");
        let mut third = dev("192.168.1.9", "AA:00:00:00:00:09");
        third.vendor = Some("Bluepine Labs".into());
        let book = DeviceBook {
            devices: vec![named, bare, third],
            ..Default::default()
        };
        assert_eq!(new_device_alert(&book, &[]), None);
        assert_eq!(new_device_alert(&book, &["FF:FF:FF:FF:FF:FF".into()]), None);
        assert_eq!(
            new_device_alert(&book, &["aa:00:00:00:00:07".into()]).unwrap_or_default(),
            "Hallway printer joined at 192.168.1.7"
        );
        assert_eq!(
            new_device_alert(&book, &["AA:00:00:00:00:08".into()]).unwrap_or_default(),
            "AA:00:00:00:00:08 joined at 192.168.1.8"
        );
        let all: Vec<String> = book.devices.iter().map(|d| d.mac.clone()).collect();
        assert!(new_device_alert(&book, &all[..2]).unwrap_or_default().starts_with("2 new devices joined: "));
        assert_eq!(
            new_device_alert(&book, &all).unwrap_or_default(),
            "3 new devices joined: Hallway printer, AA:00:00:00:00:08 and 1 more"
        );
    }

    #[test]
    fn watch_alerts_only_for_watched_devices() {
        let mut a = dev("192.168.1.7", "AA:00:00:00:00:07");
        a.label = "Nan's tablet".into();
        a.watch = true;
        let b = dev("192.168.1.8", "AA:00:00:00:00:08");
        let mut c = dev("192.168.1.9", "AA:00:00:00:00:09");
        c.watch = true;
        c.vendor = Some("Bluepine Labs".into());
        let book = DeviceBook {
            devices: vec![a, b, c],
            ..Default::default()
        };
        let report = MergeReport {
            offline: vec!["AA:00:00:00:00:07".into(), "AA:00:00:00:00:08".into()],
            back: vec!["AA:00:00:00:00:09".into()],
            ..Default::default()
        };
        let alerts = watch_alerts(&book, &report);
        assert_eq!(
            alerts,
            vec![
                ("Device offline".to_string(), "Nan's tablet has not answered the last 2 scans".to_string()),
                ("Device back online".to_string(), "Bluepine Labs device is back on the network".to_string()),
            ]
        );
        let none = MergeReport {
            offline: vec!["AA:00:00:00:00:08".into()],
            ..Default::default()
        };
        assert!(watch_alerts(&book, &none).is_empty());
    }

    #[test]
    fn actions_offered() {
        let mut d = dev("192.168.1.7", "AA:00:00:00:00:07");
        assert_eq!(web_url(&d), None);
        d.is_gateway = true;
        assert_eq!(web_url(&d).as_deref(), Some("http://192.168.1.7/"), "the router's page by default");
        d.ports_at = 100;
        assert_eq!(web_url(&d), None, "ports were checked and none is a web port");
        d.ports = ports(&[22, 8443]);
        assert_eq!(web_url(&d).as_deref(), Some("https://192.168.1.7:8443/"));
        d.ports = ports(&[443, 80]);
        assert_eq!(web_url(&d).as_deref(), Some("http://192.168.1.7/"));
        assert!(crate::sys::is_web_url(&web_url(&d).unwrap_or_default()));
        d.last_ip = "not an ip".into();
        assert_eq!(web_url(&d), None);
        assert!(has_port(&dev_with_ports(&[3389]), &[3389]));
        assert!(!has_port(&dev_with_ports(&[80]), &[445, 139]));
        assert_eq!(crate::sys::share_path("192.168.1.7").as_deref(), Some(r"\\192.168.1.7"));
        assert_eq!(crate::sys::share_path("evil\\path"), None);
    }

    fn dev_with_ports(list: &[u16]) -> KnownDevice {
        KnownDevice {
            ports: ports(list),
            ..dev("192.168.1.2", "AA:00:00:00:00:02")
        }
    }

    #[test]
    fn copied_report() {
        let mut d = dev("192.168.1.41", "00:00:5E:00:53:41");
        d.name = Some("hallway-printer".into());
        d.names = vec![("hallway-printer".into(), "mDNS".into())];
        d.ports = vec![OpenPort { port: 80, service: "Web page".into(), detail: Some("Printer Home".into()) }];
        d.tags = vec!["office".into()];
        d.notes = "Toner in the drawer".into();
        d.first_seen = 0;
        d.last_seen = 86_400;
        let text = device_report(&d, 90_000, 0);
        assert!(text.starts_with("hallway-printer\r\n"));
        assert!(text.contains("Type: Printer (It describes itself as a printer"));
        assert!(text.contains("Open ports: 80 Web page \"Printer Home\""));
        assert!(text.contains("Tags: office"));
        assert!(text.contains("Notes: Toner in the drawer"));
        assert!(text.contains("First seen: 1970-01-01 00:00"));
        assert!(!text.contains("SNMP"), "empty fields are left out");
        d.user_kind = Some("camera".into());
        assert!(device_report(&d, 90_000, 0).contains("Type: Camera (chosen by you)"));
        assert_eq!(services_text(&dev_with_ports(&[80, 8080, 22, 445]), 2), "Web page, SSH +1");
    }

    #[test]
    fn export_table_shape() {
        let mut d = dev("192.168.1.7", "AA:00:00:00:00:07");
        d.first_seen = 0;
        d.last_seen = 86_400;
        d.rtt_ms = Some(3);
        d.ports = vec![OpenPort { port: 80, service: "Web page".into(), detail: Some("Router".into()) }];
        let fresh: HashSet<String> = [d.mac.clone()].into_iter().collect();
        let t = devices_table(&[d], &fresh, 0);
        assert_eq!(t.rows.len(), 1);
        assert_eq!(t.rows[0].len(), t.columns.len());
        assert_eq!(t.rows[0][0], "Unknown device");
        assert_eq!(t.rows[0][2], "Online");
        assert_eq!(t.rows[0][9], "80 (Web page)");
        assert_eq!(t.rows[0][10], "Router");
        assert_eq!(t.rows[0][17], "Yes");
        assert_eq!(t.rows[0][18], "1970-01-01 00:00");
        assert_eq!(t.rows[0][20], "3");
    }

    #[test]
    fn progress_sentences() {
        assert_eq!(progress_text(Phase::Sweep, 0, 0), (0.0, "Starting the scan".to_string()));
        let (f, text) = progress_text(Phase::Sweep, 152, 254);
        assert!((f - 0.598).abs() < 0.01);
        assert_eq!(text, "152 of 254 addresses checked");
        let (f, text) = progress_text(Phase::Sweep, 300, 254);
        assert_eq!(f, 1.0);
        assert!(text.starts_with("All 254 addresses checked"));
        assert_eq!(progress_text(Phase::Ports, 50, 200).1, "Checking common ports on the devices found (25 %)");
        assert!(progress_text(Phase::Names, 0, 1).1.contains("names"));
        assert!(progress_text(Phase::Snmp, 0, 1).1.contains("SNMP"));
        for p in [Phase::Sweep, Phase::Ports, Phase::Names, Phase::Snmp] {
            assert_eq!(phase_from(phase_code(p)), p);
        }
    }

    #[test]
    fn demo_page() {
        let dir = std::path::Path::new("Z:\\nowhere");
        let page = DevicesPage::new(true, "devices", dir);
        assert!(page.book.devices.len() >= 14);
        assert!(page.count().unwrap_or(0) >= 10);
        assert!(!page.scanning());
        let counts = filter_counts(&page.book.devices, &page.fresh);
        assert_eq!(counts[2], 1, "one new device");
        let me = page.book.devices.iter().find(|d| d.is_self).cloned().unwrap_or_default();
        assert_eq!((me.last_ip.as_str(), me.mac.as_str()), ("192.168.50.23", "3C:9A:77:2B:19:5C"));
        assert_eq!(device_type(&me), DeviceType::ThisPc);
        assert!(page.book.devices.iter().any(|d| d.random_mac));
        // Every type appears in the demo, so every map group can be shown.
        for t in DeviceType::ALL {
            assert!(page.book.devices.iter().any(|d| device_type(d) == t), "{t:?}");
        }
        assert!(page.book.devices.iter().any(|d| super::super::bidi::needs_native(&d.label)));
        assert!(!page.book.events.is_empty() && !page.book.scans.is_empty());
        assert!(page.inventory.is_some());
        let scan = DevicesPage::new(true, "devices-scan", dir);
        assert!(scan.scanning());
        let details = DevicesPage::new(true, "devices-details", dir);
        assert!(details.selected.is_some());
        assert_eq!(DevicesPage::new(true, "devices-map", dir).view, DevView::Map);
        assert_eq!(DevicesPage::new(true, "devices-history", dir).view, DevView::History);
        assert_eq!(DevicesPage::new(true, "devices-thispc", dir).view, DevView::ThisPc);
    }
}
