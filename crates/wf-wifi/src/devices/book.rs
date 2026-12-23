//! Devices remembered between scans.

use crate::types::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Format version written to the file.
const VERSION: u32 = 1;

/// Scans in a row a device must be missing from before it counts as gone
/// (one missed scan is normal for a phone that is asleep).
pub const OFFLINE_AFTER: u32 = 2;
/// History entries kept at most (oldest dropped first).
pub const MAX_EVENTS: usize = 2000;
/// Scan records kept at most.
pub const MAX_SCANS: usize = 1000;

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct BookFile {
    version: u32,
    devices: Vec<KnownDevice>,
    events: Vec<DeviceEvent>,
    scans: Vec<ScanRecord>,
}

/// What one scan changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// MACs never seen before (not on the very first scan, never this PC).
    pub new: Vec<String>,
    /// Keys of devices that just reached [`OFFLINE_AFTER`] missed scans.
    pub offline: Vec<String>,
    /// Keys of devices that are back after being offline.
    pub back: Vec<String>,
    /// Keys of devices that answered at another IP address.
    pub moved: Vec<String>,
}

fn write_then_rename(tmp: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, path)
}

/// Devices remembered between scans, with the user's names for them.
///
/// A device is identified by its MAC address. A device for which no MAC is
/// known is identified by its IP address instead: its `mac` field is empty
/// and `set_label` / `set_known` / `forget` accept the IP in place of the MAC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceBook {
    pub devices: Vec<KnownDevice>,
    /// What happened, oldest first.
    pub events: Vec<DeviceEvent>,
    /// Devices online per scan, oldest first.
    pub scans: Vec<ScanRecord>,
}

/// The key a device is known by: its MAC, or its IP when it has none.
pub fn key_of(d: &KnownDevice) -> &str {
    if d.mac.is_empty() {
        &d.last_ip
    } else {
        &d.mac
    }
}

/// The network a scan was of: the MAC address of the router it found
/// (empty when no router answered with one).
pub fn network_of(found: &[FoundDevice]) -> String {
    found
        .iter()
        .filter(|f| f.is_gateway && !f.is_self)
        .map(|f| f.mac.trim().to_ascii_uppercase())
        .find(|m| !m.is_empty())
        .unwrap_or_default()
}

/// The user's label, else the discovered name, else the vendor (may be empty).
fn short_name(d: &KnownDevice) -> String {
    let pick = [
        Some(d.label.trim()),
        d.name.as_deref().map(str::trim),
        d.snmp_name.as_deref().map(str::trim),
        d.vendor.as_deref().map(str::trim),
    ];
    pick.into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

impl DeviceBook {
    /// A missing or damaged file gives an empty book.
    pub fn load(path: &Path) -> DeviceBook {
        let Ok(bytes) = std::fs::read(path) else {
            return DeviceBook::default();
        };
        match serde_json::from_slice::<BookFile>(&bytes) {
            // A file from a newer version of the program is not read (that
            // could silently drop what this version does not know); the
            // program puts it aside first, see `readable`.
            Ok(file) if file.version <= VERSION => DeviceBook {
                devices: file.devices,
                events: file.events,
                scans: file.scans,
            },
            _ => DeviceBook::default(),
        }
    }

    /// Whether [`DeviceBook::load`] understands this file.
    pub fn readable(bytes: &[u8]) -> bool {
        serde_json::from_slice::<BookFile>(bytes).is_ok_and(|f| f.version <= VERSION)
    }

    /// Writes the book as JSON: first to a temporary file next to `path`,
    /// then renamed over it, so a crash never leaves half a file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let file = BookFile {
            version: VERSION,
            devices: self.devices.clone(),
            events: self.events.clone(),
            scans: self.scans.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("The device list could not be prepared for saving ({e})."))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("The folder for the device list could not be created ({e}).")
                })?;
            }
        }
        let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
        tmp_name.push(format!(".{}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp_name);
        write_then_rename(&tmp, path, &json).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("The device list could not be saved ({e}).")
        })
    }

    fn position(&self, key: &str) -> Option<usize> {
        let key = key.trim();
        if key.is_empty() {
            return None;
        }
        self.devices
            .iter()
            .position(|d| !d.mac.is_empty() && d.mac.eq_ignore_ascii_case(key))
            .or_else(|| {
                self.devices
                    .iter()
                    .position(|d| d.mac.is_empty() && d.last_ip == key)
            })
    }

    /// Folds a scan result in and returns the MACs never seen before; see
    /// [`DeviceBook::merge_report`].
    pub fn merge(&mut self, found: &[FoundDevice], now_unix: i64) -> Vec<String> {
        self.merge_report(found, now_unix).new
    }

    /// Folds a scan result in (keyed by MAC, by IP when there is no MAC):
    /// updates last seen / IP / names, marks everything else offline and
    /// reports what changed. The very first scan (empty book) reports no
    /// "new" devices.
    ///
    /// A label, notes, tags, the user's type, the "known" and "watch" marks
    /// are never touched. A name, vendor or hint is only replaced when the
    /// scan found one; ports only when the scan checked ports. A device
    /// first seen without a MAC and later, at the same address, with one
    /// keeps its entry (and label) and is not reported as new. This PC
    /// itself is never reported as new.
    ///
    /// A device counts as gone after [`OFFLINE_AFTER`] missed scans in a
    /// row; that, its return, a new device and an address change are written
    /// to the history.
    pub fn merge_report(&mut self, found: &[FoundDevice], now_unix: i64) -> MergeReport {
        let net = network_of(found);
        // A book from before devices were tied to a network: when this
        // network's router is in it, its devices are this network's.
        if !net.is_empty()
            && self
                .devices
                .iter()
                .any(|d| d.network.is_empty() && d.mac.eq_ignore_ascii_case(&net))
        {
            for d in self.devices.iter_mut().filter(|d| d.network.is_empty()) {
                d.network = net.clone();
            }
        }
        // The first scan of a network reports no "new" devices.
        let first_scan = !self.devices.iter().any(|d| d.network == net);
        // A scan that found nothing but this PC (adapter still waking up,
        // Wi-Fi not connected yet) says nothing about who left.
        let conclusive = found.iter().any(|f| !f.is_self);
        let found_macs: Vec<String> = found
            .iter()
            .map(|f| f.mac.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();
        let mut report = MergeReport::default();
        let mut seen = vec![false; self.devices.len()];
        let mut events: Vec<DeviceEvent> = Vec::new();
        for f in found {
            let mac = f.mac.trim().to_ascii_uppercase();
            let index = if mac.is_empty() {
                if f.ip.is_empty() {
                    continue;
                }
                self.devices
                    .iter()
                    .position(|d| d.mac.is_empty() && d.last_ip == f.ip && d.network == net)
            } else {
                self.devices
                    .iter()
                    .position(|d| d.mac.eq_ignore_ascii_case(&mac))
                    .or_else(|| {
                        // Seen before at this address, but without a MAC.
                        self.devices.iter().position(|d| {
                            d.mac.is_empty() && !f.ip.is_empty() && d.last_ip == f.ip && d.network == net
                        })
                    })
                    .or_else(|| {
                        // A phone that picked a new private (random) MAC:
                        // the one device of this network with the same name
                        // and a private MAC that is not here under its old one.
                        let name = f.name.as_deref().map(str::trim).filter(|n| !n.is_empty())?;
                        if !f.random_mac || f.is_self {
                            return None;
                        }
                        let mut same = self.devices.iter().enumerate().filter(|(i, d)| {
                            d.random_mac
                                && !d.is_self
                                && d.network == net
                                && !d.mac.is_empty()
                                && !seen.get(*i).copied().unwrap_or(false)
                                && !found_macs.iter().any(|m| m.eq_ignore_ascii_case(&d.mac))
                                && d.name.as_deref().is_some_and(|n| n.trim().eq_ignore_ascii_case(name))
                        });
                        match (same.next(), same.next()) {
                            (Some((i, _)), None) => Some(i),
                            _ => None,
                        }
                    })
            };
            let (index, fresh) = match index {
                Some(i) => (i, false),
                None => {
                    self.devices.push(KnownDevice {
                        first_seen: now_unix,
                        ..KnownDevice::default()
                    });
                    seen.push(false);
                    (self.devices.len() - 1, true)
                }
            };
            if seen.get(index).copied().unwrap_or(false) {
                // The same device listed twice in one scan.
                continue;
            }
            if let Some(s) = seen.get_mut(index) {
                *s = true;
            }
            let Some(d) = self.devices.get_mut(index) else {
                continue;
            };
            if !mac.is_empty() {
                d.mac = mac.clone();
            }
            // An address on another network is not an address change.
            let same_network = net.is_empty() || d.network == net;
            if !net.is_empty() {
                d.network = net.clone();
            }
            let old_ip = d.last_ip.clone();
            d.last_seen = now_unix;
            if !f.ip.is_empty() {
                d.last_ip = f.ip.clone();
            }
            if f.vendor.is_some() {
                d.vendor = f.vendor.clone();
            }
            if f.name.is_some() {
                d.name = f.name.clone();
                d.name_source = f.name_source.clone();
            }
            if f.kind_hint.is_some() {
                d.kind_hint = f.kind_hint.clone();
            }
            if !f.names.is_empty() {
                d.names = f.names.clone();
            }
            if !f.services.is_empty() {
                d.services = f.services.clone();
            }
            if f.snmp_name.is_some() || f.snmp_descr.is_some() {
                d.snmp_name = f.snmp_name.clone();
                d.snmp_descr = f.snmp_descr.clone();
            }
            if f.probed {
                d.ports = f.ports.clone();
                d.ports_at = now_unix;
            }
            d.is_gateway = f.is_gateway;
            d.is_self = f.is_self;
            d.random_mac = f.random_mac;
            d.online = true;
            d.rtt_ms = f.rtt_ms;
            d.missed = 0;
            let key = key_of(d).to_string();
            let name = short_name(d);
            if fresh {
                if !first_scan && !mac.is_empty() && !f.is_self && !report.new.contains(&mac) {
                    report.new.push(mac.clone());
                }
                if !first_scan && !f.is_self {
                    events.push(DeviceEvent {
                        at: now_unix,
                        kind: EventKind::Joined,
                        key: key.clone(),
                        name: name.clone(),
                        ip: d.last_ip.clone(),
                        old_ip: String::new(),
                    });
                }
            } else {
                if d.gone {
                    d.gone = false;
                    report.back.push(key.clone());
                    events.push(DeviceEvent {
                        at: now_unix,
                        kind: EventKind::Back,
                        key: key.clone(),
                        name: name.clone(),
                        ip: d.last_ip.clone(),
                        old_ip: String::new(),
                    });
                }
                if same_network
                    && !old_ip.is_empty()
                    && !f.ip.is_empty()
                    && old_ip != f.ip
                    && !d.mac.is_empty()
                {
                    report.moved.push(key.clone());
                    events.push(DeviceEvent {
                        at: now_unix,
                        kind: EventKind::IpChanged,
                        key,
                        name,
                        ip: f.ip.clone(),
                        old_ip,
                    });
                }
            }
        }
        // Everything this scan did not see. Devices of other networks are
        // not here to answer, but they have not left their own network.
        for (i, d) in self.devices.iter_mut().enumerate() {
            if seen.get(i).copied().unwrap_or(false) {
                continue;
            }
            d.online = false;
            d.rtt_ms = None;
            if d.network != net || !conclusive {
                continue;
            }
            d.missed = d.missed.saturating_add(1);
            if d.missed == OFFLINE_AFTER && !d.gone {
                d.gone = true;
                let key = key_of(d).to_string();
                report.offline.push(key.clone());
                events.push(DeviceEvent {
                    at: now_unix,
                    kind: EventKind::Offline,
                    key,
                    name: short_name(d),
                    ip: d.last_ip.clone(),
                    old_ip: String::new(),
                });
            }
        }
        self.events.extend(events);
        if self.events.len() > MAX_EVENTS {
            let extra = self.events.len() - MAX_EVENTS;
            self.events.drain(..extra);
        }
        self.scans.push(ScanRecord {
            at: now_unix,
            online: self.devices.iter().filter(|d| d.online).count() as u32,
            total: self.devices.iter().filter(|d| d.network == net).count() as u32,
        });
        if self.scans.len() > MAX_SCANS {
            let extra = self.scans.len() - MAX_SCANS;
            self.scans.drain(..extra);
        }
        report
    }

    /// The device with this key (MAC, or IP for a device without one).
    pub fn get(&self, key: &str) -> Option<&KnownDevice> {
        self.position(key).and_then(|i| self.devices.get(i))
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut KnownDevice> {
        self.position(key).and_then(|i| self.devices.get_mut(i))
    }

    /// Sets the user's notes (kept as typed, cut at 2,000 characters).
    pub fn set_notes(&mut self, key: &str, notes: &str) {
        if let Some(d) = self.get_mut(key) {
            d.notes = notes.trim_end().chars().take(2000).collect();
        }
    }

    /// Sets the tags from text such as "family, upstairs": trimmed, without
    /// duplicates (ignoring case), at most 12 of at most 32 characters.
    pub fn set_tags(&mut self, key: &str, text: &str) {
        if let Some(d) = self.get_mut(key) {
            d.tags = parse_tags(text);
        }
    }

    /// The type the user picked (`None` to go back to the guess).
    pub fn set_kind(&mut self, key: &str, code: Option<&str>) {
        if let Some(d) = self.get_mut(key) {
            d.user_kind = code.map(str::to_string);
        }
    }

    /// Tell the user when the device goes offline or comes back.
    pub fn set_watch(&mut self, key: &str, watch: bool) {
        if let Some(d) = self.get_mut(key) {
            d.watch = watch;
        }
    }

    /// Every tag in use, sorted, each once.
    pub fn all_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = Vec::new();
        for d in &self.devices {
            for t in &d.tags {
                if !tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    tags.push(t.clone());
                }
            }
        }
        tags.sort_by_key(|t| t.to_lowercase());
        tags
    }

    /// Empties the history (devices stay).
    pub fn clear_history(&mut self) {
        self.events.clear();
        self.scans.clear();
    }

    /// Sets the user's name for a device (MAC, or IP for a device without one).
    pub fn set_label(&mut self, mac: &str, label: &str) {
        if let Some(d) = self.position(mac).and_then(|i| self.devices.get_mut(i)) {
            d.label = label.trim().to_string();
        }
    }

    pub fn set_known(&mut self, mac: &str, known: bool) {
        if let Some(d) = self.position(mac).and_then(|i| self.devices.get_mut(i)) {
            d.known = known;
        }
    }

    pub fn forget(&mut self, mac: &str) {
        if let Some(i) = self.position(mac) {
            self.devices.remove(i);
        }
    }
}

/// See [`DeviceBook::set_tags`].
pub fn parse_tags(text: &str) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for t in text.split([',', ';', '\n']) {
        let t: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
        let t: String = t.chars().take(32).collect();
        if !t.is_empty() && !tags.iter().any(|x| x.eq_ignore_ascii_case(&t)) && tags.len() < 12 {
            tags.push(t);
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(ip: &str, mac: &str) -> FoundDevice {
        FoundDevice {
            ip: ip.into(),
            mac: mac.into(),
            ..Default::default()
        }
    }

    const A: &str = "00:00:5E:00:53:0A";
    const B: &str = "00:00:5E:00:53:0B";
    const C: &str = "00:00:5E:00:53:0C";

    #[test]
    fn first_scan_reports_nothing_new() {
        let mut book = DeviceBook::default();
        let new = book.merge(&[found("192.0.2.1", A), found("192.0.2.2", B)], 1000);
        assert!(new.is_empty());
        assert_eq!(book.devices.len(), 2);
        assert!(book
            .devices
            .iter()
            .all(|d| d.online && d.first_seen == 1000 && d.last_seen == 1000 && !d.known));
    }

    #[test]
    fn later_unknown_mac_is_new() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A)], 1000);
        let new = book.merge(
            &[
                found("192.0.2.1", A),
                found("192.0.2.3", "00:00:5e:00:53:0c"),
            ],
            2000,
        );
        assert_eq!(new, vec![C.to_string()]);
        // Seen again: not new any more.
        let new = book.merge(&[found("192.0.2.1", A), found("192.0.2.3", C)], 3000);
        assert!(new.is_empty());
        let c = book
            .devices
            .iter()
            .find(|d| d.mac == C)
            .cloned()
            .unwrap_or_default();
        assert_eq!((c.first_seen, c.last_seen), (2000, 3000));
        // The same new MAC listed twice is reported once.
        let new = book.merge(&[found("192.0.2.9", B), found("192.0.2.9", B)], 4000);
        assert_eq!(new, vec![B.to_string()]);
        assert_eq!(book.devices.iter().filter(|d| d.mac == B).count(), 1);
    }

    #[test]
    fn this_pc_is_never_new() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A)], 1000);
        let me = FoundDevice {
            is_self: true,
            ..found("192.0.2.50", B)
        };
        assert!(book.merge(&[found("192.0.2.1", A), me], 2000).is_empty());
        assert!(book.devices.iter().any(|d| d.mac == B && d.is_self));
    }

    #[test]
    fn label_and_known_survive() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A)], 1000);
        book.set_label("00-00-5e-00-53-0a", "  Kitchen speaker ");
        book.set_label(A, "Kitchen speaker");
        book.set_known(A, true);
        let scan = FoundDevice {
            name: Some("speaker-7".into()),
            name_source: Some("mDNS".into()),
            vendor: Some("Example Audio".into()),
            kind_hint: Some("AirPlay speaker".into()),
            rtt_ms: Some(4),
            ..found("192.0.2.1", A)
        };
        book.merge(&[scan], 2000);
        // A later scan without a name keeps the one found before.
        book.merge(&[found("192.0.2.1", A)], 3000);
        let d = book.devices.first().cloned().unwrap_or_default();
        assert_eq!(d.label, "Kitchen speaker");
        assert!(d.known);
        assert_eq!(d.name.as_deref(), Some("speaker-7"));
        assert_eq!(d.name_source.as_deref(), Some("mDNS"));
        assert_eq!(d.vendor.as_deref(), Some("Example Audio"));
        assert_eq!(d.kind_hint.as_deref(), Some("AirPlay speaker"));
        assert_eq!(d.rtt_ms, None);
        assert_eq!((d.first_seen, d.last_seen), (1000, 3000));
        // Labelling an unknown device does nothing.
        book.set_label(B, "ghost");
        book.set_label("", "ghost");
        assert_eq!(book.devices.len(), 1);
    }

    fn router(ip: &str, mac: &str) -> FoundDevice {
        FoundDevice {
            is_gateway: true,
            ..found(ip, mac)
        }
    }

    const HOME_GW: &str = "00:00:5E:00:53:01";
    const CAFE_GW: &str = "00:00:5E:00:53:91";

    #[test]
    fn another_network_neither_floods_new_nor_marks_home_offline() {
        let mut book = DeviceBook::default();
        let home = [router("192.0.2.1", HOME_GW), found("192.0.2.2", A), found("192.0.2.3", B)];
        book.merge_report(&home, 1000);
        book.set_watch(B, true);
        assert!(book.devices.iter().all(|d| d.network == HOME_GW));
        // The laptop goes to a cafe: regular scans there.
        let cafe = [
            router("198.51.100.1", CAFE_GW),
            found("198.51.100.20", C),
            found("198.51.100.21", "00:00:5E:00:53:D1"),
        ];
        for t in [2000, 3000, 4000, 5000] {
            let r = book.merge_report(&cafe, t);
            assert!(r.new.is_empty(), "the first visit to a network reports nobody as new");
            assert!(r.offline.is_empty(), "home devices did not leave home");
            assert!(r.back.is_empty() && r.moved.is_empty());
        }
        let b = book.get(B).cloned().unwrap_or_default();
        assert!(!b.online && !b.gone && b.missed == 0);
        assert_eq!(b.network, HOME_GW);
        // Back home: nothing came back because nothing left.
        let r = book.merge_report(&home, 6000);
        assert_eq!(r, MergeReport::default());
        assert!(book.events.is_empty(), "{:?}", book.events);
        // A new device at the cafe on a later visit is new there.
        let mut cafe2 = cafe.to_vec();
        cafe2.push(found("198.51.100.30", "00:00:5E:00:53:D2"));
        let r = book.merge_report(&cafe2, 7000);
        assert_eq!(r.new, vec!["00:00:5E:00:53:D2".to_string()]);
        // Scan records count the scanned network only.
        assert_eq!(book.scans.last().map(|s| (s.online, s.total)), Some((4, 4)));
    }

    #[test]
    fn a_device_that_travels_is_not_an_address_change() {
        let mut book = DeviceBook::default();
        book.merge_report(&[router("192.0.2.1", HOME_GW), found("192.0.2.2", A)], 1000);
        book.merge_report(&[router("198.51.100.1", CAFE_GW)], 2000);
        let r = book.merge_report(&[router("198.51.100.1", CAFE_GW), found("198.51.100.7", A)], 3000);
        assert!(r.moved.is_empty() && r.new.is_empty());
        assert_eq!(book.get(A).map(|d| d.network.clone()), Some(CAFE_GW.to_string()));
        assert_eq!(book.devices.iter().filter(|d| d.mac == A).count(), 1);
    }

    #[test]
    fn devices_from_an_older_book_join_their_network() {
        // A book from 1.2.0: no network recorded.
        let mut book = DeviceBook::default();
        book.merge_report(&[found("192.0.2.1", HOME_GW), found("192.0.2.2", A), found("192.0.2.3", B)], 1000);
        assert!(book.devices.iter().all(|d| d.network.is_empty()));
        // The router is recognised: every old device belongs to its network,
        // so B is missed as before and A is not new.
        let home = [router("192.0.2.1", HOME_GW), found("192.0.2.2", A)];
        let r = book.merge_report(&home, 2000);
        assert!(r.new.is_empty());
        book.merge_report(&home, 3000);
        assert_eq!(book.get(B).map(|d| (d.gone, d.network.clone())), Some((true, HOME_GW.to_string())));
    }

    #[test]
    fn a_scan_that_finds_nobody_marks_nobody_gone() {
        let mut book = DeviceBook::default();
        let me = FoundDevice {
            is_self: true,
            ..found("192.0.2.50", C)
        };
        book.merge_report(&[router("192.0.2.1", HOME_GW), found("192.0.2.2", A), me.clone()], 1000);
        book.set_watch(A, true);
        // Just after waking from sleep the adapter answers nothing yet.
        for t in [2000, 3000, 4000] {
            let r = book.merge_report(std::slice::from_ref(&me), t);
            assert!(r.offline.is_empty());
        }
        assert_eq!(book.get(A).map(|d| (d.online, d.missed, d.gone)), Some((false, 0, false)));
        assert!(book.events.is_empty());
    }

    #[test]
    fn a_phone_with_a_new_private_mac_is_the_same_phone() {
        let phone = |mac: &str, ip: &str| FoundDevice {
            name: Some("Ava's Phone".into()),
            random_mac: true,
            ..found(ip, mac)
        };
        let mut book = DeviceBook::default();
        book.merge_report(&[router("192.0.2.1", HOME_GW), phone("DA:00:00:00:00:01", "192.0.2.40")], 1000);
        let old_key = "DA:00:00:00:00:01";
        book.set_label(old_key, "Ava");
        book.set_watch(old_key, true);
        // The phone rotates its private address.
        let r = book.merge_report(&[router("192.0.2.1", HOME_GW), phone("DA:00:00:00:00:02", "192.0.2.41")], 2000);
        assert!(r.new.is_empty(), "{r:?}");
        assert_eq!(book.devices.len(), 2);
        let d = book.get("DA:00:00:00:00:02").cloned().unwrap_or_default();
        assert_eq!((d.label.as_str(), d.watch, d.first_seen), ("Ava", true, 1000));
        assert!(book.get(old_key).is_none());
        // Two phones online together with the same name stay two devices.
        let r = book.merge_report(
            &[
                router("192.0.2.1", HOME_GW),
                phone("DA:00:00:00:00:02", "192.0.2.41"),
                phone("DA:00:00:00:00:03", "192.0.2.42"),
            ],
            3000,
        );
        assert_eq!(r.new, vec!["DA:00:00:00:00:03".to_string()]);
        // A private MAC without a name, or a name on a fixed MAC, is not guessed.
        let r = book.merge_report(
            &[router("192.0.2.1", HOME_GW), found("192.0.2.43", "DA:00:00:00:00:04")],
            4000,
        );
        assert_eq!(r.new.len(), 1);
    }

    #[test]
    fn missing_devices_go_offline_and_come_back() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A), found("192.0.2.2", B)], 1000);
        book.merge(&[found("192.0.2.1", A)], 2000);
        let b = book
            .devices
            .iter()
            .find(|d| d.mac == B)
            .cloned()
            .unwrap_or_default();
        assert!(!b.online);
        assert_eq!(b.last_seen, 1000);
        assert!(book.devices.iter().any(|d| d.mac == A && d.online));
        book.merge(&[], 3000);
        assert!(book.devices.iter().all(|d| !d.online));
        assert_eq!(book.devices.len(), 2);
        assert!(book.merge(&[found("192.0.2.2", B)], 4000).is_empty());
        assert!(book
            .devices
            .iter()
            .any(|d| d.mac == B && d.online && d.last_seen == 4000));
    }

    #[test]
    fn device_without_mac_is_keyed_by_ip() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A)], 1000);
        let new = book.merge(&[found("192.0.2.1", A), found("192.0.2.7", "")], 2000);
        assert!(new.is_empty(), "only MACs are reported as new");
        assert_eq!(book.devices.len(), 2);
        book.set_label("192.0.2.7", "Mystery box");
        book.merge(&[found("192.0.2.7", "")], 3000);
        assert_eq!(book.devices.len(), 2);
        let d = book
            .devices
            .iter()
            .find(|d| d.last_ip == "192.0.2.7")
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            (d.label.as_str(), d.first_seen, d.last_seen, d.online),
            ("Mystery box", 2000, 3000, true)
        );
        // Another address without a MAC is another entry.
        book.merge(&[found("192.0.2.8", "")], 4000);
        assert_eq!(book.devices.len(), 3);
        // The MAC turns up later at the same address: same entry, not new.
        let new = book.merge(&[found("192.0.2.7", B)], 5000);
        assert!(new.is_empty());
        assert_eq!(book.devices.len(), 3);
        let d = book
            .devices
            .iter()
            .find(|d| d.mac == B)
            .cloned()
            .unwrap_or_default();
        assert_eq!(d.label, "Mystery box");
        // Entries with neither MAC nor IP are ignored.
        book.merge(&[found("", "")], 6000);
        assert_eq!(book.devices.len(), 3);
        book.forget("192.0.2.8");
        assert_eq!(book.devices.len(), 2);
    }

    #[test]
    fn ip_change_of_a_known_mac() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A), found("192.0.2.2", B)], 1000);
        book.set_label(B, "Laptop");
        let new = book.merge(&[found("192.0.2.1", A), found("192.0.2.99", B)], 2000);
        assert!(new.is_empty());
        assert_eq!(book.devices.len(), 2);
        let b = book
            .devices
            .iter()
            .find(|d| d.mac == B)
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            (b.last_ip.as_str(), b.label.as_str(), b.first_seen),
            ("192.0.2.99", "Laptop", 1000)
        );
        // Two devices swapping addresses stay two devices.
        book.merge(&[found("192.0.2.99", A), found("192.0.2.1", B)], 3000);
        assert_eq!(book.devices.len(), 2);
        assert!(book
            .devices
            .iter()
            .any(|d| d.mac == A && d.last_ip == "192.0.2.99"));
    }

    #[test]
    fn forget_and_known() {
        let mut book = DeviceBook::default();
        book.merge(&[found("192.0.2.1", A), found("192.0.2.2", B)], 1000);
        book.set_known(B, true);
        book.set_known(B, false);
        assert!(book.devices.iter().all(|d| !d.known));
        book.forget(A);
        book.forget(C);
        assert_eq!(book.devices.len(), 1);
        // A forgotten device that shows up again is new again.
        assert_eq!(
            book.merge(&[found("192.0.2.1", A)], 2000),
            vec![A.to_string()]
        );
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("wf-wifi-book-test-{}", std::process::id()));
        let path = dir.join("nested").join("devices.json");
        let mut book = DeviceBook::default();
        book.merge(
            &[
                FoundDevice {
                    name: Some("caf\u{e9} \u{1F4F6}".into()),
                    ..found("192.0.2.1", A)
                },
                found("192.0.2.2", ""),
            ],
            1000,
        );
        book.set_label(A, "Kitchen \"speaker\"");
        book.set_known(A, true);
        assert_eq!(book.save(&path), Ok(()));
        assert_eq!(
            book.save(&path),
            Ok(()),
            "saving over an existing file works"
        );
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(text.contains("\"version\": 1"));
        assert_eq!(DeviceBook::load(&path), book);
        // No temporary file is left behind.
        let leftovers = std::fs::read_dir(dir.join("nested"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(leftovers, 1);

        // Missing, damaged, and too-new files all give an empty book.
        assert_eq!(
            DeviceBook::load(&dir.join("absent.json")),
            DeviceBook::default()
        );
        let _ = std::fs::write(&path, b"{ not json");
        assert_eq!(DeviceBook::load(&path), DeviceBook::default());
        let _ = std::fs::write(&path, b"{\"version\": 99, \"devices\": [{\"mac\": \"x\"}]}");
        assert_eq!(DeviceBook::load(&path), DeviceBook::default());
        // Unknown fields and missing fields are tolerated.
        let _ = std::fs::write(&path, b"{\"version\": 1, \"future\": true, \"devices\": [{\"mac\": \"00:00:5E:00:53:0A\", \"extra\": 1}]}");
        let loaded = DeviceBook::load(&path);
        assert_eq!(loaded.devices.len(), 1);
        assert_eq!(loaded.devices.first().map(|d| d.mac.as_str()), Some(A));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_after_two_missed_scans_then_back() {
        let mut book = DeviceBook::default();
        book.merge_report(&[found("192.0.2.1", A), found("192.0.2.2", B)], 1000);
        book.set_watch(B, true);
        // One missed scan: offline in the list, but not "gone" yet.
        let r = book.merge_report(&[found("192.0.2.1", A)], 2000);
        assert!(r.offline.is_empty());
        let b = book.get(B).cloned().unwrap_or_default();
        assert!(!b.online && b.missed == 1 && !b.gone);
        // Second miss: gone, reported once.
        let r = book.merge_report(&[found("192.0.2.1", A)], 3000);
        assert_eq!(r.offline, vec![B.to_string()]);
        let r = book.merge_report(&[found("192.0.2.1", A)], 4000);
        assert!(r.offline.is_empty(), "reported only once");
        assert_eq!(book.get(B).map(|d| d.missed), Some(3));
        // Back again.
        let r = book.merge_report(&[found("192.0.2.1", A), found("192.0.2.2", B)], 5000);
        assert_eq!(r.back, vec![B.to_string()]);
        assert!(r.new.is_empty());
        let b = book.get(B).cloned().unwrap_or_default();
        assert!(b.online && !b.gone && b.missed == 0 && b.watch);
        // A device back after a single miss is not "back" (it never left).
        book.merge_report(&[found("192.0.2.1", A)], 6000);
        let r = book.merge_report(&[found("192.0.2.1", A), found("192.0.2.2", B)], 7000);
        assert!(r.back.is_empty());
        let kinds: Vec<EventKind> = book.events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![EventKind::Offline, EventKind::Back]);
        assert_eq!(book.events[0].at, 3000);
        assert_eq!(book.events[1].key, B);
    }

    #[test]
    fn history_records_joins_and_moves() {
        let mut book = DeviceBook::default();
        // The first scan writes no "joined" entries (everything is new then).
        book.merge_report(&[found("192.0.2.1", A)], 1000);
        assert!(book.events.is_empty());
        let named = FoundDevice {
            vendor: Some("Example Audio".into()),
            ..found("192.0.2.3", C)
        };
        let r = book.merge_report(&[found("192.0.2.1", A), named], 2000);
        assert_eq!(r.new, vec![C.to_string()]);
        let r = book.merge_report(&[found("192.0.2.9", A), found("192.0.2.3", C)], 3000);
        assert_eq!(r.moved, vec![A.to_string()]);
        assert_eq!(book.events.len(), 2);
        let joined = &book.events[0];
        assert_eq!(
            (joined.kind, joined.name.as_str(), joined.ip.as_str()),
            (EventKind::Joined, "Example Audio", "192.0.2.3")
        );
        let moved = &book.events[1];
        assert_eq!(
            (moved.kind, moved.ip.as_str(), moved.old_ip.as_str()),
            (EventKind::IpChanged, "192.0.2.9", "192.0.2.1")
        );
        // Scans are recorded with their online counts.
        assert_eq!(
            book.scans,
            vec![
                ScanRecord { at: 1000, online: 1, total: 1 },
                ScanRecord { at: 2000, online: 2, total: 2 },
                ScanRecord { at: 3000, online: 2, total: 2 },
            ]
        );
        book.clear_history();
        assert!(book.events.is_empty() && book.scans.is_empty());
        assert_eq!(book.devices.len(), 2);
    }

    #[test]
    fn history_is_capped() {
        let mut book = DeviceBook::default();
        book.merge_report(&[found("192.0.2.1", A)], 0);
        for i in 0..(MAX_SCANS as i64 + 50) {
            // Alternate addresses so every scan writes an event.
            let ip = if i % 2 == 0 { "192.0.2.2" } else { "192.0.2.1" };
            book.merge_report(&[found(ip, A)], i + 1);
        }
        assert_eq!(book.scans.len(), MAX_SCANS);
        assert_eq!(book.scans.last().map(|s| s.at), Some(MAX_SCANS as i64 + 50));
        assert!(book.events.len() <= MAX_EVENTS);
    }

    #[test]
    fn scan_details_are_kept_until_replaced() {
        let mut book = DeviceBook::default();
        let rich = FoundDevice {
            probed: true,
            ports: vec![OpenPort { port: 80, service: "Web page".into(), detail: Some("Router".into()) }],
            names: vec![("router".into(), "mDNS".into())],
            services: vec!["_http._tcp".into()],
            snmp_name: Some("gw".into()),
            ..found("192.0.2.1", A)
        };
        book.merge_report(&[rich], 1000);
        // A quick scan without ports, names or SNMP keeps what was found.
        book.merge_report(&[found("192.0.2.1", A)], 2000);
        let d = book.get(A).cloned().unwrap_or_default();
        assert_eq!(d.ports.len(), 1);
        assert_eq!(d.ports_at, 1000);
        assert_eq!(d.names.len(), 1);
        assert_eq!(d.services.len(), 1);
        assert_eq!(d.snmp_name.as_deref(), Some("gw"));
        // A scan that checked ports and found none clears them.
        book.merge_report(&[FoundDevice { probed: true, ..found("192.0.2.1", A) }], 3000);
        let d = book.get(A).cloned().unwrap_or_default();
        assert!(d.ports.is_empty());
        assert_eq!(d.ports_at, 3000);
    }

    #[test]
    fn notes_tags_kind_and_watch() {
        let mut book = DeviceBook::default();
        book.merge_report(&[found("192.0.2.1", A), found("192.0.2.2", "")], 1000);
        book.set_notes(A, "On the shelf\nbehind the TV   ");
        book.set_tags(A, " family , Upstairs,family,  ,UPSTAIRS, a  b ");
        book.set_kind(A, Some("tv"));
        book.set_watch("192.0.2.2", true);
        let a = book.get(A).cloned().unwrap_or_default();
        assert_eq!(a.notes, "On the shelf\nbehind the TV");
        assert_eq!(a.tags, vec!["family", "Upstairs", "a b"]);
        assert_eq!(a.user_kind.as_deref(), Some("tv"));
        assert!(book.get("192.0.2.2").is_some_and(|d| d.watch));
        // A later scan keeps all of it.
        book.merge_report(&[found("192.0.2.1", A)], 2000);
        let a = book.get(A).cloned().unwrap_or_default();
        assert_eq!(a.tags.len(), 3);
        assert_eq!(a.user_kind.as_deref(), Some("tv"));
        book.set_kind(A, None);
        assert_eq!(book.get(A).and_then(|d| d.user_kind.clone()), None);
        assert_eq!(book.all_tags(), vec!["a b", "family", "Upstairs"]);
        // Kurdish and Arabic notes and tags are kept as typed.
        book.set_tags(A, "ماڵەوە, مكتب");
        assert_eq!(book.get(A).map(|d| d.tags.clone()).unwrap_or_default(), vec!["ماڵەوە", "مكتب"]);
        // Limits.
        let many: Vec<String> = (0..20).map(|i| format!("t{i}")).collect();
        assert_eq!(parse_tags(&many.join(",")).len(), 12);
        assert_eq!(parse_tags(&"x".repeat(50))[0].chars().count(), 32);
        book.set_notes(A, &"n".repeat(5000));
        assert_eq!(book.get(A).map(|d| d.notes.chars().count()), Some(2000));
    }

    #[test]
    fn history_survives_save_and_load() {
        let dir = std::env::temp_dir().join(format!("wf-wifi-book-hist-{}", std::process::id()));
        let path = dir.join("devices.json");
        let mut book = DeviceBook::default();
        book.merge_report(&[found("192.0.2.1", A)], 1000);
        book.merge_report(&[found("192.0.2.1", A), found("192.0.2.2", B)], 2000);
        book.set_tags(B, "work");
        assert_eq!(book.save(&path), Ok(()));
        let loaded = DeviceBook::load(&path);
        assert_eq!(loaded, book);
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.scans.len(), 2);
        // A file from 1.1 (no history, no new fields) still loads.
        let _ = std::fs::write(&path, br#"{"version":1,"devices":[{"mac":"00:00:5E:00:53:0A","label":"Old","online":true}]}"#);
        let old = DeviceBook::load(&path);
        assert_eq!(old.devices.len(), 1);
        assert!(old.events.is_empty() && old.devices[0].tags.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
