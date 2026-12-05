//! The scan logic against an invented network: no packet leaves the PC.

use super::backend::{NetBackend, SnmpInfo};
use super::names::Names;
use super::*;
use std::collections::HashMap;
use std::sync::atomic::AtomicU32;

/// A pretend device.
#[derive(Clone, Default)]
struct FakeHost {
    mac: Option<[u8; 6]>,
    ping: Option<u32>,
    ports: Vec<u16>,
    /// What a port answers to the first request.
    replies: HashMap<u16, Vec<u8>>,
    name: Option<(&'static str, &'static str)>,
    services: Vec<String>,
    snmp: Option<(&'static str, &'static str, &'static str)>,
}

/// A pretend network that records what it was asked.
#[derive(Default)]
struct FakeNet {
    attached: Vec<AttachedNetwork>,
    hosts: HashMap<Ipv4Addr, FakeHost>,
    neighbours: Vec<(Ipv4Addr, [u8; 6])>,
    /// Cancel once this many ARP requests were made.
    cancel_after_arp: Option<(u32, &'static AtomicBool)>,
    arps: AtomicU32,
    pings: AtomicU32,
    connects: AtomicU32,
    exchanges: Mutex<Vec<(Ipv4Addr, u16, Vec<u8>)>>,
    snmp_asked: Mutex<Vec<(Ipv4Addr, Ipv4Addr, String)>>,
    names_asked: Mutex<Vec<(Ipv4Addr, Vec<Ipv4Addr>)>>,
}

impl NetBackend for FakeNet {
    fn attached(&self) -> Vec<AttachedNetwork> {
        self.attached.clone()
    }

    fn arp(&self, dest: Ipv4Addr, src: Ipv4Addr) -> Option<[u8; 6]> {
        let n = self.arps.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some((limit, cancel)) = self.cancel_after_arp {
            if n >= limit {
                cancel.store(true, Ordering::SeqCst);
            }
        }
        // ARP only works from this PC's own address on the same link.
        let ok = self
            .attached
            .iter()
            .any(|a| a.self_ip == src && a.subnet.contains(dest));
        if !ok {
            return None;
        }
        self.hosts.get(&dest).and_then(|h| h.mac)
    }

    fn ping(&self, dest: Ipv4Addr, _timeout_ms: u32) -> Option<u32> {
        self.pings.fetch_add(1, Ordering::SeqCst);
        self.hosts.get(&dest).and_then(|h| h.ping)
    }

    fn neighbours(&self, subnet: &Subnet, _if_index: u32) -> Vec<(Ipv4Addr, [u8; 6])> {
        self.neighbours
            .iter()
            .copied()
            .filter(|(ip, _)| subnet.contains(*ip))
            .collect()
    }

    fn tcp_open(&self, dest: Ipv4Addr, port: u16, _timeout_ms: u32) -> bool {
        self.connects.fetch_add(1, Ordering::SeqCst);
        self.hosts.get(&dest).is_some_and(|h| h.ports.contains(&port))
    }

    fn tcp_exchange(&self, dest: Ipv4Addr, port: u16, request: &[u8], max: usize, _timeout_ms: u32) -> Option<Vec<u8>> {
        self.exchanges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((dest, port, request.to_vec()));
        let h = self.hosts.get(&dest)?;
        if !h.ports.contains(&port) {
            return None;
        }
        h.replies.get(&port).map(|r| r.iter().copied().take(max).collect())
    }

    fn names(&self, self_ip: Ipv4Addr, _subnet: Subnet, hosts: &[Ipv4Addr], _cancel: &AtomicBool) -> Names {
        self.names_asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((self_ip, hosts.to_vec()));
        let mut out = Names::default();
        for ip in hosts {
            let Some(h) = self.hosts.get(ip) else { continue };
            if let Some((name, source)) = h.name {
                out.name.insert(*ip, (name.to_string(), source));
                out.all.insert(*ip, vec![(name.to_string(), source)]);
            }
            if !h.services.is_empty() {
                out.services.insert(*ip, h.services.clone());
            }
        }
        out
    }

    fn snmp(&self, src: Ipv4Addr, dest: Ipv4Addr, community: &str, _timeout_ms: u32) -> Option<SnmpInfo> {
        self.snmp_asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((src, dest, community.to_string()));
        let (c, name, descr) = self.hosts.get(&dest)?.snmp?;
        (c == community).then(|| SnmpInfo {
            name: Some(name.into()),
            descr: Some(descr.into()),
        })
    }
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn mac(last: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5E, 0x00, 0x53, last]
}

/// This PC at 192.168.77.10/24 with the router at .1.
fn home() -> AttachedNetwork {
    AttachedNetwork {
        subnet: Subnet { addr: ip("192.168.77.0"), prefix: 24 },
        self_ip: ip("192.168.77.10"),
        self_mac: "00:00:5E:00:53:10".into(),
        gateway: Some(ip("192.168.77.1")),
        adapter: "Ethernet".into(),
        wifi: false,
        if_index: 7,
    }
}

fn fake() -> FakeNet {
    let mut hosts = HashMap::new();
    hosts.insert(
        ip("192.168.77.1"),
        FakeHost {
            mac: Some(mac(1)),
            ping: Some(1),
            ports: vec![53, 80, 443],
            replies: [(80, b"HTTP/1.1 200 OK\r\n\r\n<title>Home Router</title>".to_vec())].into_iter().collect(),
            name: Some(("router", "mDNS")),
            services: vec!["InternetGatewayDevice".into()],
            ..Default::default()
        },
    );
    hosts.insert(
        ip("192.168.77.20"),
        FakeHost {
            mac: Some(mac(0x20)),
            ping: None, // ignores ping, but answers ARP
            ports: vec![631, 9100],
            name: Some(("hallway-printer", "mDNS")),
            services: vec!["_ipp._tcp".into()],
            snmp: Some(("letmein", "PRN-7", "Example LaserPrinter 400")),
            ..Default::default()
        },
    );
    hosts.insert(
        ip("192.168.77.30"),
        FakeHost {
            mac: Some(mac(0x30)),
            ping: Some(3),
            ports: vec![22, 445, 3389],
            replies: [(22, b"SSH-2.0-OpenSSH_9.6\r\n".to_vec())].into_iter().collect(),
            name: Some(("STUDY-PC", "NetBIOS")),
            ..Default::default()
        },
    );
    FakeNet {
        attached: vec![home()],
        hosts,
        // A phone asleep during the sweep, but Windows saw it recently.
        neighbours: vec![(ip("192.168.77.40"), [0xA6, 0, 0x5E, 0, 0x53, 0x40])],
        ..Default::default()
    }
}

fn options() -> ScanOptions {
    ScanOptions::for_network(&home(), false)
}

fn by_ip(list: &[FoundDevice], s: &str) -> FoundDevice {
    list.iter().find(|d| d.ip == s).cloned().unwrap_or_default()
}

fn never() -> &'static AtomicBool {
    Box::leak(Box::new(AtomicBool::new(false)))
}

#[test]
fn sweep_finds_arp_ping_neighbours_and_this_pc() {
    let net = fake();
    let list = scan_with(&net, &options(), never(), &|_, _, _| {}).unwrap_or_default();
    let ips: Vec<&str> = list.iter().map(|d| d.ip.as_str()).collect();
    assert_eq!(
        ips,
        vec!["192.168.77.1", "192.168.77.10", "192.168.77.20", "192.168.77.30", "192.168.77.40"]
    );
    let router = by_ip(&list, "192.168.77.1");
    assert!(router.is_gateway && !router.is_self && router.on_link);
    assert_eq!(router.mac, "00:00:5E:00:53:01");
    assert_eq!(router.rtt_ms, Some(1));
    let me = by_ip(&list, "192.168.77.10");
    assert!(me.is_self);
    assert_eq!(me.mac, "00:00:5E:00:53:10");
    let printer = by_ip(&list, "192.168.77.20");
    assert_eq!(printer.rtt_ms, None, "answered ARP only");
    let phone = by_ip(&list, "192.168.77.40");
    assert!(phone.random_mac);
    // Without the options nothing beyond the sweep happened.
    assert!(list.iter().all(|d| d.ports.is_empty() && !d.probed && d.name.is_none()));
    assert_eq!(net.connects.load(Ordering::SeqCst), 0);
    assert!(net.snmp_asked.lock().map(|v| v.is_empty()).unwrap_or(false));
    assert!(net.names_asked.lock().map(|v| v.is_empty()).unwrap_or(false));
    // 253 addresses ARPed (this PC skipped); pings only for those that answered ARP.
    assert_eq!(net.arps.load(Ordering::SeqCst), 253);
    assert_eq!(net.pings.load(Ordering::SeqCst), 3);
}

#[test]
fn ports_titles_banners_names_and_snmp() {
    let net = fake();
    let mut o = options();
    o.probe_ports = true;
    o.resolve_names = true;
    o.snmp_community = Some(" letmein ".into());
    let phases: Mutex<Vec<Phase>> = Mutex::new(Vec::new());
    let list = scan_with(&net, &o, never(), &|phase, _, _| {
        let mut p = phases.lock().unwrap_or_else(|e| e.into_inner());
        if p.last() != Some(&phase) {
            p.push(phase);
        }
    })
    .unwrap_or_default();
    assert_eq!(
        phases.into_inner().unwrap_or_default(),
        vec![Phase::Sweep, Phase::Ports, Phase::Names, Phase::Snmp]
    );
    let router = by_ip(&list, "192.168.77.1");
    assert!(router.probed);
    assert_eq!(router.ports.iter().map(|p| p.port).collect::<Vec<_>>(), vec![53, 80, 443]);
    assert_eq!(router.ports[1].service, "Web page");
    assert_eq!(router.ports[1].detail.as_deref(), Some("Home Router"));
    assert_eq!(router.ports[2].detail, None, "HTTPS titles are not read");
    assert_eq!(router.name.as_deref(), Some("router"));
    assert_eq!(router.services, vec!["InternetGatewayDevice".to_string()]);
    let pc = by_ip(&list, "192.168.77.30");
    assert_eq!(pc.ports.iter().find(|p| p.port == 22).and_then(|p| p.detail.clone()).as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
    assert_eq!(pc.name_source.as_deref(), Some("NetBIOS"));
    assert_eq!(pc.names, vec![("STUDY-PC".to_string(), "NetBIOS".to_string())]);
    let printer = by_ip(&list, "192.168.77.20");
    assert_eq!(printer.snmp_name.as_deref(), Some("PRN-7"));
    assert_eq!(printer.snmp_descr.as_deref(), Some("Example LaserPrinter 400"));
    assert_eq!(router.snmp_name, None);
    // This PC is never probed.
    let me = by_ip(&list, "192.168.77.10");
    assert!(!me.probed && me.ports.is_empty());
    // Every device but this PC got the full small port list, nothing more.
    assert_eq!(
        net.connects.load(Ordering::SeqCst) as usize,
        4 * probes::COMMON_PORTS.len()
    );
    // Only web, SSH and FTP ports were talked to; web ports got one plain GET.
    let ex = net.exchanges.lock().map(|v| v.clone()).unwrap_or_default();
    assert!(ex.iter().all(|(_, p, _)| [80, 22].contains(p)));
    assert!(ex.iter().any(|(_, p, r)| *p == 80 && r.starts_with(b"GET / HTTP/1.0")));
    assert!(ex.iter().any(|(_, p, r)| *p == 22 && r.is_empty()));
    // SNMP: once per device, trimmed community, from this PC's address.
    let asked = net.snmp_asked.lock().map(|v| v.clone()).unwrap_or_default();
    assert_eq!(asked.len(), 4);
    assert!(asked.iter().all(|(src, _, c)| *src == ip("192.168.77.10") && c == "letmein"));
    // Names asked once, from this PC's address, for the four others.
    let names = net.names_asked.lock().map(|v| v.clone()).unwrap_or_default();
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].0, ip("192.168.77.10"));
    assert_eq!(names[0].1.len(), 4);
}

#[test]
fn empty_community_means_no_snmp() {
    let net = fake();
    let mut o = options();
    o.snmp_community = Some("   ".into());
    let _ = scan_with(&net, &o, never(), &|_, _, _| {});
    assert!(net.snmp_asked.lock().map(|v| v.is_empty()).unwrap_or(false));
}

#[test]
fn custom_ranges_reach_routed_networks_without_arp() {
    let mut net = fake();
    // A device in another private network behind the router: no ARP, it
    // answers ping; another answers only on port 445.
    net.hosts.insert(ip("10.20.0.5"), FakeHost { ping: Some(9), ..Default::default() });
    net.hosts.insert(ip("10.20.0.6"), FakeHost { ports: vec![445], ..Default::default() });
    let mut o = options();
    o.ranges = targets::parse_ranges("10.20.0.1-10.20.0.8, 192.168.77.20").unwrap_or_default();
    let list = scan_with(&net, &o, never(), &|_, _, _| {}).unwrap_or_default();
    let ips: Vec<&str> = list.iter().map(|d| d.ip.as_str()).collect();
    assert_eq!(ips, vec!["10.20.0.5", "10.20.0.6", "192.168.77.20"]);
    let routed = by_ip(&list, "10.20.0.5");
    assert!(routed.mac.is_empty() && !routed.on_link);
    assert_eq!(routed.rtt_ms, Some(9));
    assert!(by_ip(&list, "192.168.77.20").on_link);
    // This PC is not in the ranges, so it is not listed.
    assert!(list.iter().all(|d| !d.is_self));
    // ARP was tried only for the one on-link address.
    assert_eq!(net.arps.load(Ordering::SeqCst), 1);
}

#[test]
fn refusals_come_before_any_packet() {
    let net = fake();
    let mut o = options();
    o.ranges = vec![targets::Range { first: ip("8.8.8.0"), last: ip("8.8.8.255") }];
    let e = scan_with(&net, &o, never(), &|_, _, _| {}).err().unwrap_or_default();
    assert!(e.contains("not a private network"));
    let mut o = options();
    o.ranges = vec![targets::Range { first: ip("10.0.0.0"), last: ip("10.0.255.255") }];
    let e = scan_with(&net, &o, never(), &|_, _, _| {}).err().unwrap_or_default();
    assert!(e.contains("At most"));
    // A network this PC is not attached to, without custom ranges.
    let mut o = options();
    o.subnet = Subnet { addr: ip("192.168.99.0"), prefix: 24 };
    let e = scan_with(&net, &o, never(), &|_, _, _| {}).err().unwrap_or_default();
    assert!(e.contains("not a network this PC is directly connected to"));
    // Not connected at all.
    let none = FakeNet::default();
    let mut o = options();
    o.ranges = targets::parse_ranges("10.0.0.1").unwrap_or_default();
    let e = scan_with(&none, &o, never(), &|_, _, _| {}).err().unwrap_or_default();
    assert!(e.contains("not connected"));
    assert_eq!(net.arps.load(Ordering::SeqCst) + none.arps.load(Ordering::SeqCst), 0);
    assert_eq!(net.pings.load(Ordering::SeqCst), 0);
}

#[test]
fn cancel_stops_the_sweep_and_returns_an_error() {
    let cancel: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let mut net = fake();
    net.cancel_after_arp = Some((20, cancel));
    let mut o = options();
    o.probe_ports = true;
    let result = scan_with(&net, &o, cancel, &|_, _, _| {});
    assert_eq!(result, Err(CANCELLED.to_string()));
    // Stopped well before the end (threads finish the address in hand).
    assert!(net.arps.load(Ordering::SeqCst) < 120);
    assert_eq!(net.connects.load(Ordering::SeqCst), 0);
}

#[test]
fn progress_counts_up_to_the_total() {
    let net = fake();
    let max = AtomicU32::new(0);
    let total = AtomicU32::new(0);
    let _ = scan_with(&net, &options(), never(), &|phase, d, t| {
        if phase == Phase::Sweep {
            max.fetch_max(d, Ordering::SeqCst);
            total.store(t, Ordering::SeqCst);
        }
    });
    assert_eq!(total.load(Ordering::SeqCst), 253);
    assert_eq!(max.load(Ordering::SeqCst), 253);
}

#[test]
fn merged_into_the_book_with_types() {
    let net = fake();
    let mut o = options();
    o.probe_ports = true;
    o.resolve_names = true;
    let list = scan_with(&net, &o, never(), &|_, _, _| {}).unwrap_or_default();
    let mut book = DeviceBook::default();
    book.merge_report(&list, 1000);
    let kind = |s: &str| {
        book.devices
            .iter()
            .find(|d| d.last_ip == s)
            .map(kind::device_type)
            .unwrap_or(DeviceType::Generic)
    };
    assert_eq!(kind("192.168.77.1"), DeviceType::Router);
    assert_eq!(kind("192.168.77.10"), DeviceType::ThisPc);
    assert_eq!(kind("192.168.77.20"), DeviceType::Printer);
    assert_eq!(kind("192.168.77.30"), DeviceType::Computer);
    assert_eq!(kind("192.168.77.40"), DeviceType::Phone);
    let router = book.devices.iter().find(|d| d.is_gateway).cloned().unwrap_or_default();
    assert_eq!(router.ports_at, 1000);
    assert_eq!(router.ports.len(), 3);
}
