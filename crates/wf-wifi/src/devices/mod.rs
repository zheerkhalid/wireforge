//! Devices on the local network.

pub mod backend;
mod book;
pub mod kind;
mod names;
mod net;
pub mod packets;
pub mod probes;
pub mod snmp;
pub mod targets;
pub mod wsd;
#[cfg(test)]
mod scan_tests;
#[cfg(test)]
mod fuzz_tests;

pub use backend::{NetBackend, RealNet, SnmpInfo};
pub use book::{key_of as book_key, network_of, parse_tags, DeviceBook, MergeReport, OFFLINE_AFTER};
pub use kind::DeviceType;
pub use names::Names;
pub use net::{attached_networks, AttachedNetwork};

use crate::oui;
use crate::types::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

/// The largest network that is scanned: a /22 (1,024 addresses).
pub const MIN_SCAN_PREFIX: u8 = 22;

impl Subnet {
    fn mask(&self) -> u32 {
        match self.prefix.min(32) {
            0 => 0,
            p => u32::MAX << (32 - u32::from(p)),
        }
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !self.mask())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.addr) & self.mask()
    }

    /// Usable host addresses (network and broadcast excluded).
    ///
    /// A /31 has two hosts and a /32 one. Networks larger than a /16 give an
    /// empty list instead of millions of addresses.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.min(32);
        if prefix < 16 {
            return Vec::new();
        }
        let first = u32::from(self.network());
        let last = u32::from(self.broadcast());
        match prefix {
            32 => vec![Ipv4Addr::from(first)],
            31 => vec![Ipv4Addr::from(first), Ipv4Addr::from(last)],
            _ => (first + 1..last).map(Ipv4Addr::from).collect(),
        }
    }

    /// `192.168.1.0/24`
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network(), self.prefix.min(32))
    }

    /// Why this network must not be scanned (not private address space, or
    /// more than 1,024 hosts), or `None` when scanning is fine.
    pub fn scan_refusal(&self) -> Option<String> {
        let private = [
            Subnet {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8,
            },
            Subnet {
                addr: Ipv4Addr::new(172, 16, 0, 0),
                prefix: 12,
            },
            Subnet {
                addr: Ipv4Addr::new(192, 168, 0, 0),
                prefix: 16,
            },
            Subnet {
                addr: Ipv4Addr::new(169, 254, 0, 0),
                prefix: 16,
            },
        ];
        let inside = private.iter().any(|p| {
            self.prefix >= p.prefix && p.contains(self.network()) && p.contains(self.broadcast())
        });
        if !inside {
            return Some(format!(
                "{} is not a private network, and only home and office networks (10.x.x.x, 172.16-31.x.x, 192.168.x.x and 169.254.x.x) are scanned.",
                self.cidr()
            ));
        }
        if self.prefix < MIN_SCAN_PREFIX {
            return Some(format!(
                "{} is too large to scan: only networks of up to 1,024 addresses (/22 or smaller) are scanned.",
                self.cidr()
            ));
        }
        None
    }
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub subnet: Subnet,
    /// This PC's address in the subnet.
    pub self_ip: Option<Ipv4Addr>,
    pub self_mac: String,
    pub gateway: Option<Ipv4Addr>,
    /// Ask mDNS / NetBIOS / LLMNR / SSDP / WS-Discovery / reverse DNS for names.
    pub resolve_names: bool,
    /// Addresses typed by the user. Empty: scan `subnet`.
    pub ranges: Vec<targets::Range>,
    /// Check the small list of common ports on each device found.
    pub probe_ports: bool,
    /// SNMP v2c community to read `sysName` / `sysDescr` with; `None` = off.
    pub snmp_community: Option<String>,
}

impl ScanOptions {
    /// Options for scanning a network this PC is attached to.
    pub fn for_network(network: &AttachedNetwork, resolve_names: bool) -> ScanOptions {
        ScanOptions {
            subnet: network.subnet,
            self_ip: Some(network.self_ip),
            self_mac: network.self_mac.clone(),
            gateway: network.gateway,
            resolve_names,
            ranges: Vec::new(),
            probe_ports: false,
            snmp_community: None,
        }
    }
}

/// The attached network a scan would most likely be wanted for: the first
/// one that may be scanned, networks with a default gateway first.
pub fn default_network() -> Option<AttachedNetwork> {
    attached_networks()
        .into_iter()
        .find(|n| n.subnet.scan_refusal().is_none())
}

/// The steps of a scan, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Asking every address who is there (ARP, ping).
    Sweep,
    /// Checking common ports on the devices found.
    Ports,
    /// Asking the devices found for their names.
    Names,
    /// Reading SNMP descriptions.
    Snmp,
}

/// What a cancelled scan returns.
pub const CANCELLED: &str = "The scan was cancelled.";

/// Time limits, in milliseconds.
const PING_MS: u32 = 400;
const ALIVE_MS: u32 = 250;
const PORT_MS: u32 = 400;
const HTTP_MS: u32 = 1500;
const BANNER_MS: u32 = 1000;
const SNMP_MS: u32 = 800;

/// ARP + ping sweep of a directly attached private subnet, then name
/// lookups. `progress(done, total)` is called as hosts are probed.
/// Refuses networks for which `scan_refusal` gives a reason, and networks
/// this PC has no address in. A cancelled scan returns an error (a partial
/// list would make absent devices look offline).
pub fn scan(
    options: &ScanOptions,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u32, u32) + Sync),
) -> Result<Vec<FoundDevice>, String> {
    scan_with(&RealNet, options, cancel, &|phase, done, total| {
        if phase == Phase::Sweep {
            progress(done, total)
        }
    })
}

/// Runs `job` for every item on up to `threads` threads (this one included).
fn parallel<T: Sync>(items: &[T], threads: usize, cancel: &AtomicBool, job: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let worker = || loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) else {
            break;
        };
        job(item);
    };
    std::thread::scope(|scope| {
        for _ in 1..threads.min(items.len()) {
            let spawned = std::thread::Builder::new()
                .name("wf-scan".into())
                .stack_size(256 * 1024)
                .spawn_scoped(scope, worker);
            if spawned.is_err() {
                break;
            }
        }
        // This thread works too, so the job runs even if no thread could start.
        worker();
    });
}

/// One address that answered the sweep.
#[derive(Clone, Copy)]
struct Live {
    ip: Ipv4Addr,
    mac: Option<[u8; 6]>,
    rtt: Option<u32>,
    /// Index into the attached networks of the network it is on.
    link: Option<usize>,
}

/// The scan against any backend: see [`scan`]. Custom `ranges` may include
/// private networks this PC is not attached to; those are found by ping and
/// a TCP connection to a few common ports instead of ARP.
pub fn scan_with(
    net: &dyn NetBackend,
    options: &ScanOptions,
    cancel: &AtomicBool,
    progress: &(dyn Fn(Phase, u32, u32) + Sync),
) -> Result<Vec<FoundDevice>, String> {
    let attached = net.attached();
    let custom = !options.ranges.is_empty();
    // The addresses to check, and the network the scan is "about".
    let (hosts, primary): (Vec<Ipv4Addr>, usize) = if custom {
        for r in &options.ranges {
            if !targets::is_private(r.first) || !targets::is_private(r.last) {
                return Err(format!(
                    "{} is not a private network, and only home and office networks are scanned.",
                    r.text()
                ));
            }
        }
        let all = targets::expand(&options.ranges);
        if all.len() > targets::MAX_ADDRESSES {
            return Err(format!(
                "At most {} addresses are scanned at once.",
                targets::MAX_ADDRESSES
            ));
        }
        let primary = attached
            .iter()
            .position(|n| n.subnet.scan_refusal().is_none())
            .or_else(|| (!attached.is_empty()).then_some(0))
            .ok_or_else(|| "This PC is not connected to a network.".to_string())?;
        (all, primary)
    } else {
        let subnet = options.subnet;
        if let Some(reason) = subnet.scan_refusal() {
            return Err(reason);
        }
        let inside = |n: &AttachedNetwork| {
            n.subnet.contains(subnet.network()) && n.subnet.contains(subnet.broadcast())
        };
        let primary = attached
            .iter()
            .position(|n| inside(n) && options.self_ip.is_none_or(|ip| ip == n.self_ip))
            .or_else(|| attached.iter().position(inside))
            .ok_or_else(|| {
                format!(
                    "{} is not a network this PC is directly connected to, so it is not scanned.",
                    subnet.cidr()
                )
            })?;
        (subnet.hosts(), primary)
    };
    let own: HashSet<Ipv4Addr> = attached.iter().map(|n| n.self_ip).collect();
    let probe: Vec<Ipv4Addr> = hosts.iter().copied().filter(|ip| !own.contains(ip)).collect();
    // The attached network each address is on (ARP works only there).
    let link_of = |ip: Ipv4Addr| {
        attached.iter().position(|n| {
            n.subnet.scan_refusal().is_none()
                && n.subnet.contains(ip)
                && ip != n.subnet.network()
                && ip != n.subnet.broadcast()
        })
    };

    // 1. Sweep.
    let total = probe.len() as u32;
    progress(Phase::Sweep, 0, total);
    let done = AtomicU32::new(0);
    let live: Mutex<Vec<Live>> = Mutex::new(Vec::new());
    parallel(&probe, 64, cancel, |&ip| {
        let link = link_of(ip);
        let mac = link
            .and_then(|i| attached.get(i))
            .and_then(|n| net.arp(ip, n.self_ip));
        // On the link, ARP decides; elsewhere ping, then a few common ports.
        let rtt = if mac.is_some() || link.is_none() {
            net.ping(ip, PING_MS)
        } else {
            None
        };
        let alive = mac.is_some()
            || rtt.is_some()
            || (link.is_none()
                && probes::ALIVE_PORTS
                    .iter()
                    .any(|p| !cancel.load(Ordering::Relaxed) && net.tcp_open(ip, *p, ALIVE_MS)));
        if alive {
            live.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Live { ip, mac, rtt, link });
        }
        progress(Phase::Sweep, done.fetch_add(1, Ordering::Relaxed) + 1, total);
    });
    if cancel.load(Ordering::Relaxed) {
        return Err(CANCELLED.into());
    }
    let mut found: BTreeMap<Ipv4Addr, Live> = live
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_iter()
        .map(|l| (l.ip, l))
        .collect();
    // Devices that answered Windows earlier but slept through the sweep.
    let wanted: HashSet<Ipv4Addr> = probe.iter().copied().collect();
    for (i, n) in attached.iter().enumerate() {
        if n.subnet.scan_refusal().is_some() || !probe.iter().any(|ip| n.subnet.contains(*ip)) {
            continue;
        }
        for (ip, mac) in net.neighbours(&n.subnet, n.if_index) {
            if wanted.contains(&ip) {
                found.entry(ip).or_insert(Live {
                    ip,
                    mac: Some(mac),
                    rtt: None,
                    link: Some(i),
                });
            }
        }
    }
    // This PC itself, in each scanned network it has an address in.
    let mut selves: Vec<usize> = Vec::new();
    for (i, n) in attached.iter().enumerate() {
        let scanned = if custom {
            hosts.contains(&n.self_ip)
        } else {
            i == primary
        };
        if scanned && !selves.iter().any(|j| attached.get(*j).map(|m| m.self_ip) == Some(n.self_ip)) {
            selves.push(i);
        }
    }
    let gateways: HashSet<Ipv4Addr> = attached
        .iter()
        .filter_map(|n| n.gateway)
        .chain(options.gateway)
        .collect();
    let others: Vec<Ipv4Addr> = found.keys().copied().collect();

    // 2. Ports.
    let mut ports: HashMap<Ipv4Addr, Vec<OpenPort>> = HashMap::new();
    if options.probe_ports && !others.is_empty() {
        let jobs: Vec<(Ipv4Addr, u16)> = others
            .iter()
            .flat_map(|ip| probes::COMMON_PORTS.iter().map(move |(p, _, _)| (*ip, *p)))
            .collect();
        let total = jobs.len() as u32;
        let done = AtomicU32::new(0);
        progress(Phase::Ports, 0, total);
        let open: Mutex<Vec<(Ipv4Addr, u16)>> = Mutex::new(Vec::new());
        parallel(&jobs, 64, cancel, |&(ip, port)| {
            if net.tcp_open(ip, port, PORT_MS) {
                open.lock().unwrap_or_else(|e| e.into_inner()).push((ip, port));
            }
            progress(Phase::Ports, done.fetch_add(1, Ordering::Relaxed) + 1, total);
        });
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let mut open = open.into_inner().unwrap_or_else(|e| e.into_inner());
        open.sort_unstable();
        // What answers on web, SSH and FTP ports.
        let talk: Vec<(Ipv4Addr, u16)> = open
            .iter()
            .copied()
            .filter(|(_, p)| probes::HTTP_PORTS.contains(p) || probes::BANNER_PORTS.contains(p))
            .collect();
        let details: Mutex<HashMap<(Ipv4Addr, u16), String>> = Mutex::new(HashMap::new());
        parallel(&talk, 32, cancel, |&(ip, port)| {
            let detail = if probes::HTTP_PORTS.contains(&port) {
                net.tcp_exchange(ip, port, &probes::http_request(&ip.to_string()), 32 * 1024, HTTP_MS)
                    .and_then(|r| probes::http_summary(&r))
            } else {
                net.tcp_exchange(ip, port, &[], 512, BANNER_MS)
                    .and_then(|r| probes::banner_summary(port, &r))
            };
            if let Some(d) = detail {
                details.lock().unwrap_or_else(|e| e.into_inner()).insert((ip, port), d);
            }
        });
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let details = details.into_inner().unwrap_or_else(|e| e.into_inner());
        for (ip, port) in open {
            ports.entry(ip).or_default().push(OpenPort {
                port,
                service: probes::service_name(port),
                detail: details.get(&(ip, port)).cloned(),
            });
        }
    }

    // 3. Names, asked from this PC's address in each device's network.
    let mut names = Names::default();
    if options.resolve_names && !others.is_empty() {
        progress(Phase::Names, 0, 1);
        let mut groups: BTreeMap<usize, Vec<Ipv4Addr>> = BTreeMap::new();
        for l in found.values() {
            groups.entry(l.link.unwrap_or(primary)).or_default().push(l.ip);
        }
        for (i, ips) in groups {
            let Some(n) = attached.get(i) else { continue };
            let got = net.names(n.self_ip, n.subnet, &ips, cancel);
            names.name.extend(got.name);
            names.hint.extend(got.hint);
            names.all.extend(got.all);
            names.services.extend(got.services);
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        progress(Phase::Names, 1, 1);
    }

    // 4. SNMP, only when the user gave a community string.
    let community = options
        .snmp_community
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty());
    let mut snmp_info: HashMap<Ipv4Addr, SnmpInfo> = HashMap::new();
    if let Some(community) = community {
        let total = others.len() as u32;
        let done = AtomicU32::new(0);
        progress(Phase::Snmp, 0, total);
        let got: Mutex<HashMap<Ipv4Addr, SnmpInfo>> = Mutex::new(HashMap::new());
        let list: Vec<Live> = found.values().copied().collect();
        parallel(&list, 32, cancel, |l| {
            let src = attached
                .get(l.link.unwrap_or(primary))
                .map(|n| n.self_ip)
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            if let Some(info) = net.snmp(src, l.ip, community, SNMP_MS) {
                got.lock().unwrap_or_else(|e| e.into_inner()).insert(l.ip, info);
            }
            progress(Phase::Snmp, done.fetch_add(1, Ordering::Relaxed) + 1, total);
        });
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        snmp_info = got.into_inner().unwrap_or_else(|e| e.into_inner());
    }

    // Put it together.
    let mut out: BTreeMap<Ipv4Addr, FoundDevice> = BTreeMap::new();
    let make = |ip: Ipv4Addr, mac: Option<[u8; 6]>, rtt: Option<u32>, on_link: bool, is_self: bool| {
        let mac = mac.map(|m| oui::format_mac(&m)).unwrap_or_default();
        FoundDevice {
            ip: ip.to_string(),
            vendor: oui::vendor(&mac).map(str::to_string),
            random_mac: oui::is_random(&mac),
            is_gateway: gateways.contains(&ip),
            is_self,
            rtt_ms: rtt,
            mac,
            on_link,
            probed: options.probe_ports && !is_self,
            ..FoundDevice::default()
        }
    };
    for l in found.values() {
        let mut d = make(l.ip, l.mac, l.rtt, l.mac.is_some() || l.link.is_some(), false);
        d.ports = ports.remove(&l.ip).unwrap_or_default();
        if let Some((name, source)) = names.name.get(&l.ip) {
            d.name = Some(name.clone());
            d.name_source = Some((*source).to_string());
        }
        d.kind_hint = names.hint.get(&l.ip).cloned();
        d.names = names
            .all
            .get(&l.ip)
            .map(|v| v.iter().map(|(n, s)| (n.clone(), (*s).to_string())).collect())
            .unwrap_or_default();
        d.services = names.services.get(&l.ip).cloned().unwrap_or_default();
        if let Some(info) = snmp_info.remove(&l.ip) {
            d.snmp_name = info.name;
            d.snmp_descr = info.descr;
        }
        out.insert(l.ip, d);
    }
    for i in selves {
        let Some(n) = attached.get(i) else { continue };
        let own_mac = oui::parse_mac(&n.self_mac).or_else(|| {
            (Some(n.self_ip) == options.self_ip)
                .then(|| oui::parse_mac(&options.self_mac))
                .flatten()
        });
        out.insert(n.self_ip, make(n.self_ip, own_mac, Some(0), true, true));
    }
    Ok(out.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Subnet {
        Subnet {
            addr: Ipv4Addr::new(a, b, c, d),
            prefix,
        }
    }

    #[test]
    fn network_and_broadcast() {
        let s = net(192, 168, 1, 77, 24);
        assert_eq!(s.network(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(s.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert_eq!(s.cidr(), "192.168.1.0/24");
        let s = net(10, 20, 30, 40, 22);
        assert_eq!(s.network(), Ipv4Addr::new(10, 20, 28, 0));
        assert_eq!(s.broadcast(), Ipv4Addr::new(10, 20, 31, 255));
        assert_eq!(s.cidr(), "10.20.28.0/22");
        let s = net(172, 16, 5, 130, 26);
        assert_eq!(s.network(), Ipv4Addr::new(172, 16, 5, 128));
        assert_eq!(s.broadcast(), Ipv4Addr::new(172, 16, 5, 191));
        let all = net(198, 51, 100, 7, 0);
        assert_eq!(all.network(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(all.broadcast(), Ipv4Addr::new(255, 255, 255, 255));
        let one = net(198, 51, 100, 7, 32);
        assert_eq!((one.network(), one.broadcast()), (one.addr, one.addr));
        // A prefix beyond 32 is treated as 32.
        let odd = net(198, 51, 100, 7, 99);
        assert_eq!(
            (odd.network(), odd.cidr()),
            (odd.addr, "198.51.100.7/32".to_string())
        );
    }

    #[test]
    fn contains() {
        let s = net(192, 168, 1, 77, 24);
        assert!(s.contains(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(s.contains(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!s.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(!s.contains(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(net(0, 0, 0, 0, 0).contains(Ipv4Addr::new(203, 0, 113, 9)));
        let one = net(198, 51, 100, 7, 32);
        assert!(one.contains(one.addr) && !one.contains(Ipv4Addr::new(198, 51, 100, 8)));
    }

    #[test]
    fn hosts() {
        let h = net(192, 168, 1, 77, 24).hosts();
        assert_eq!(h.len(), 254);
        assert_eq!(h.first(), Some(&Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(h.last(), Some(&Ipv4Addr::new(192, 168, 1, 254)));
        assert_eq!(net(10, 0, 0, 0, 22).hosts().len(), 1022);
        assert_eq!(
            net(10, 0, 0, 9, 30).hosts(),
            vec![Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(10, 0, 0, 10)]
        );
        assert_eq!(
            net(10, 0, 0, 9, 31).hosts(),
            vec![Ipv4Addr::new(10, 0, 0, 8), Ipv4Addr::new(10, 0, 0, 9)]
        );
        assert_eq!(
            net(10, 0, 0, 9, 32).hosts(),
            vec![Ipv4Addr::new(10, 0, 0, 9)]
        );
        assert_eq!(net(10, 0, 0, 0, 16).hosts().len(), 65534);
        assert!(net(10, 0, 0, 0, 8).hosts().is_empty());
        assert!(net(0, 0, 0, 0, 0).hosts().is_empty());
        assert_eq!(net(255, 255, 255, 255, 24).hosts().len(), 254);
    }

    #[test]
    fn private_networks_may_be_scanned() {
        for s in [
            net(192, 168, 1, 10, 24),
            net(192, 168, 0, 0, 22),
            net(10, 0, 0, 1, 24),
            net(10, 255, 255, 1, 22),
            net(172, 16, 0, 1, 24),
            net(172, 31, 255, 1, 24),
            net(169, 254, 12, 1, 24),
            net(192, 168, 1, 10, 30),
            net(192, 168, 1, 10, 32),
        ] {
            assert_eq!(s.scan_refusal(), None, "{}", s.cidr());
        }
    }

    #[test]
    fn public_networks_are_refused() {
        for s in [
            net(8, 8, 8, 8, 24),
            net(192, 0, 2, 1, 24),
            net(198, 51, 100, 1, 24),
            net(203, 0, 113, 1, 24),
            net(172, 15, 0, 1, 24),
            net(172, 32, 0, 1, 24),
            net(192, 167, 1, 1, 24),
            net(192, 169, 1, 1, 24),
            net(169, 253, 1, 1, 24),
            net(100, 64, 0, 1, 24),
            net(127, 0, 0, 1, 24),
            net(224, 0, 0, 1, 24),
            net(11, 0, 0, 1, 24),
            net(0, 0, 0, 0, 0),
        ] {
            let reason = s.scan_refusal().unwrap_or_default();
            assert!(
                reason.contains("not a private network"),
                "{}: {reason}",
                s.cidr()
            );
            assert!(reason.ends_with('.'));
        }
    }

    #[test]
    fn large_networks_are_refused() {
        for s in [
            net(10, 0, 0, 1, 8),
            net(10, 0, 0, 1, 16),
            net(10, 0, 0, 1, 21),
            net(192, 168, 0, 1, 16),
            net(172, 16, 0, 1, 12),
            net(169, 254, 0, 1, 16),
        ] {
            let reason = s.scan_refusal().unwrap_or_default();
            assert!(reason.contains("too large"), "{}: {reason}", s.cidr());
        }
        // Wider than the private block itself: not private at all.
        assert!(net(192, 168, 0, 1, 15)
            .scan_refusal()
            .unwrap_or_default()
            .contains("not a private"));
        assert!(net(10, 0, 0, 1, 7)
            .scan_refusal()
            .unwrap_or_default()
            .contains("not a private"));
    }

    #[test]
    fn scan_refuses_before_touching_the_network() {
        let cancel = AtomicBool::new(false);
        let calls = AtomicU32::new(0);
        let progress = |_: u32, _: u32| {
            calls.fetch_add(1, Ordering::Relaxed);
        };
        let options = |subnet| ScanOptions {
            subnet,
            self_ip: None,
            self_mac: String::new(),
            gateway: None,
            resolve_names: false,
            ranges: Vec::new(),
            probe_ports: false,
            snmp_community: None,
        };
        // Public (documentation) range.
        let err = scan(&options(net(198, 51, 100, 1, 24)), &cancel, &progress)
            .err()
            .unwrap_or_default();
        assert!(err.contains("not a private network"));
        // Too large.
        let err = scan(&options(net(10, 0, 0, 1, 16)), &cancel, &progress)
            .err()
            .unwrap_or_default();
        assert!(err.contains("too large"));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }
}
