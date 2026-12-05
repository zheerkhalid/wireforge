//! Everything a scan sends or reads goes through [`NetBackend`], so the scan
//! logic can be tested against an invented network ([`FakeNet`] in the tests)
//! and runs against the real one through [`RealNet`].

use super::names::{self, Names};
use super::net::{self, AttachedNetwork};
use super::snmp;
use crate::types::Subnet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

/// What SNMP told about a device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnmpInfo {
    pub name: Option<String>,
    pub descr: Option<String>,
}

/// The network operations a scan uses.
pub trait NetBackend: Sync {
    /// IPv4 networks this PC has an address in.
    fn attached(&self) -> Vec<AttachedNetwork>;
    /// ARP: who has `dest` on the link? (`src` is this PC's address there.)
    fn arp(&self, dest: Ipv4Addr, src: Ipv4Addr) -> Option<[u8; 6]>;
    /// ICMP echo; the round trip in milliseconds.
    fn ping(&self, dest: Ipv4Addr, timeout_ms: u32) -> Option<u32>;
    /// Devices Windows already knows on the link.
    fn neighbours(&self, subnet: &Subnet, if_index: u32) -> Vec<(Ipv4Addr, [u8; 6])>;
    /// Whether a TCP connection to the port is accepted (closed at once).
    fn tcp_open(&self, dest: Ipv4Addr, port: u16, timeout_ms: u32) -> bool;
    /// Connects, sends `request` (may be empty), and returns what the other
    /// side sent within the time limit (at most `max` bytes).
    fn tcp_exchange(&self, dest: Ipv4Addr, port: u16, request: &[u8], max: usize, timeout_ms: u32) -> Option<Vec<u8>>;
    /// Name and service lookups for devices found (mDNS, NetBIOS, LLMNR,
    /// SSDP, WS-Discovery, reverse DNS).
    fn names(&self, self_ip: Ipv4Addr, subnet: Subnet, hosts: &[Ipv4Addr], cancel: &AtomicBool) -> Names;
    /// One SNMP v2c GetRequest for `sysName.0` and `sysDescr.0`.
    fn snmp(&self, src: Ipv4Addr, dest: Ipv4Addr, community: &str, timeout_ms: u32) -> Option<SnmpInfo>;
}

/// The real network.
pub struct RealNet;

thread_local! {
    static PINGER: Option<net::Pinger> = net::Pinger::new();
}

impl NetBackend for RealNet {
    fn attached(&self) -> Vec<AttachedNetwork> {
        net::attached_networks()
    }

    fn arp(&self, dest: Ipv4Addr, src: Ipv4Addr) -> Option<[u8; 6]> {
        net::arp(dest, src)
    }

    fn ping(&self, dest: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
        PINGER.with(|p| p.as_ref().and_then(|p| p.ping(dest, timeout_ms)))
    }

    fn neighbours(&self, subnet: &Subnet, if_index: u32) -> Vec<(Ipv4Addr, [u8; 6])> {
        net::neighbours(subnet, if_index)
    }

    fn tcp_open(&self, dest: Ipv4Addr, port: u16, timeout_ms: u32) -> bool {
        let addr = SocketAddr::V4(SocketAddrV4::new(dest, port));
        match TcpStream::connect_timeout(&addr, Duration::from_millis(u64::from(timeout_ms.max(1)))) {
            Ok(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                true
            }
            Err(_) => false,
        }
    }

    fn tcp_exchange(&self, dest: Ipv4Addr, port: u16, request: &[u8], max: usize, timeout_ms: u32) -> Option<Vec<u8>> {
        let addr = SocketAddr::V4(SocketAddrV4::new(dest, port));
        let limit = Duration::from_millis(u64::from(timeout_ms.max(1)));
        let deadline = Instant::now() + limit;
        let mut stream = TcpStream::connect_timeout(&addr, limit).ok()?;
        let _ = stream.set_write_timeout(Some(limit));
        if !request.is_empty() {
            stream.write_all(request).ok()?;
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while out.len() < max {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let _ = stream.set_read_timeout(Some(left.max(Duration::from_millis(1))));
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                    // A greeting is one line: no need to wait for more.
                    if request.is_empty() && out.contains(&b'\n') {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
        out.truncate(max);
        (!out.is_empty()).then_some(out)
    }

    fn names(&self, self_ip: Ipv4Addr, subnet: Subnet, hosts: &[Ipv4Addr], cancel: &AtomicBool) -> Names {
        names::resolve(self_ip, subnet, hosts, cancel)
    }

    fn snmp(&self, src: Ipv4Addr, dest: Ipv4Addr, community: &str, timeout_ms: u32) -> Option<SnmpInfo> {
        let socket = UdpSocket::bind(SocketAddrV4::new(src, 0)).ok()?;
        let id = (u32::from(dest) as i32 & 0x3FFF_FFFF) | 0x100;
        socket.send_to(&snmp::build_get(community, id), SocketAddrV4::new(dest, 161)).ok()?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(1)));
        let mut buf = vec![0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            socket.set_read_timeout(Some(left)).ok()?;
            match socket.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(from))) if *from.ip() == dest => {
                    if let Some(reply) = buf.get(..n).and_then(snmp::parse_response) {
                        if reply.request_id == i64::from(id) {
                            return Some(SnmpInfo {
                                name: reply.name,
                                descr: reply.descr,
                            });
                        }
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return None,
                Err(_) => return None,
            }
        }
    }
}
