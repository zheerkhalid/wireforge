//! Fuzz-style tests for every parser that reads bytes from the network (or
//! text typed by the user): random bytes, random text and mutated valid
//! replies must never panic, and each call must finish quickly.

use super::{names, packets, probes, snmp, targets, wsd};
use std::time::{Duration, Instant};

/// A small deterministic generator (xorshift64*), so failures repeat.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Bytes drawn mostly from `alphabet`, so text parsers get past their
    /// first checks.
    fn text(&mut self, alphabet: &[&[u8]], max_pieces: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..self.below(max_pieces + 1) {
            if self.below(8) == 0 {
                out.push(self.next() as u8);
            } else if let Some(piece) = alphabet.get(self.below(alphabet.len())) {
                out.extend_from_slice(piece);
            }
        }
        out
    }

    /// `base` with a few bytes changed, inserted, removed or cut off.
    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..1 + self.below(6) {
            match self.below(5) {
                0 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] = self.next() as u8;
                }
                1 => {
                    let i = self.below(v.len() + 1);
                    v.insert(i, [0x00, 0xC0, 0xFF, 0x80, 0x3F, b'<', b'&'][self.below(7)]);
                }
                2 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v.remove(i);
                }
                3 => {
                    let cut = self.below(v.len() + 1);
                    v.truncate(cut);
                }
                _ if !v.is_empty() => {
                    // Point a name somewhere inside the packet.
                    let i = self.below(v.len());
                    v[i] = 0xC0;
                    if let Some(b) = v.get_mut(i + 1) {
                        *b = self.below(base.len().max(1)) as u8;
                    }
                }
                _ => {}
            }
        }
        v
    }
}

/// How many times longer to fuzz: `WF_FUZZ_SCALE=50 cargo test` for a long run.
fn scale(rounds: usize) -> usize {
    let k: usize = std::env::var("WF_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    rounds.saturating_mul(k.clamp(1, 10_000))
}

/// Runs `f` and fails when one call takes unreasonably long (a hang or
/// a blow-up shows here long before the test harness would time out).
fn quick<T>(what: &str, input: &[u8], f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let took = start.elapsed();
    assert!(
        took < Duration::from_millis(250),
        "{what} took {took:?} on {} bytes",
        input.len()
    );
    out
}

fn dns_sample() -> Vec<u8> {
    let mut p = vec![0, 0, 0x84, 0, 0, 1, 0, 3, 0, 0, 0, 1];
    p.extend(packets::encode_name("17.2.0.192.in-addr.arpa").unwrap_or_default());
    p.extend([0, 12, 0, 1]);
    // PTR answer, compressed owner name pointing at the question.
    p.extend([0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120]);
    let target = packets::encode_name("Maple-iMac.local").unwrap_or_default();
    p.extend((target.len() as u16).to_be_bytes());
    let host_at = p.len();
    p.extend(&target);
    // A record for the host, by pointer.
    p.extend([0xC0, host_at as u8, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 17]);
    // SRV pointing at the host.
    p.extend([0xC0, host_at as u8, 0, 33, 0, 1, 0, 0, 0, 120, 0, 8, 0, 0, 0, 0, 0x1F, 0x49]);
    p.extend([0xC0, host_at as u8]);
    // Additional TXT.
    p.extend([0xC0, host_at as u8, 0, 16, 0, 1, 0, 0, 0, 120, 0, 4, 3, b'a', b'=', b'b']);
    p
}

fn nbstat_sample() -> Vec<u8> {
    let mut p = vec![0x57, 0x46, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0x20, b'C', b'K'];
    p.extend([b'A'; 30]);
    p.extend([0, 0, 0x21, 0, 1, 0, 0, 0, 0]);
    let mut rdata = vec![2u8];
    for (name, suffix, flags) in [("MAPLE-PC", 0u8, 0x0400u16), ("WORKGROUP", 0, 0x8400)] {
        let mut e = format!("{name:<15}").into_bytes();
        e.push(suffix);
        e.extend(flags.to_be_bytes());
        rdata.extend(e);
    }
    rdata.extend([0u8; 46]);
    p.extend((rdata.len() as u16).to_be_bytes());
    p.extend(rdata);
    p
}

const SSDP: &[u8] = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.0.2.1:5000/rootDesc.xml\r\nSERVER: Linux/5.4 UPnP/1.0 MapleRouter/2.1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:0::upnp:rootdevice\r\n\r\n";

const WSD: &[u8] = br#"<?xml version="1.0"?><s:Envelope xmlns:s="x" xmlns:a="y" xmlns:d="z"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch><d:Types>wsdp:Device wprt:PrintDeviceType</d:Types><d:XAddrs>http://192.0.2.41:3911/</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"#;

const HTTP: &[u8] = b"HTTP/1.1 302 Found\r\nServer: lighttpd\r\nLocation: http://192.0.2.1/login\r\n\r\n<html><head><title>Maple &amp; Co &#x2013; &#99999999; Router</title></head>";

fn snmp_sample() -> Vec<u8> {
    // GetResponse with sysDescr and sysName, built from a request by
    // swapping the PDU tag and filling in the values.
    let mut r = snmp::build_get("public", 77);
    if let Some(i) = r.iter().position(|b| *b == 0xA0) {
        r[i] = 0xA2;
    }
    r
}

#[test]
fn random_bytes_never_panic_or_hang() {
    let mut rng = Rng(0x5EED_F00D_1234_5678);
    for round in 0..scale(6000) {
        let mut b = rng.bytes(if round % 10 == 0 { 9000 } else { 600 });
        // Half the time make it look like a DNS response so parsers go deeper.
        if round % 2 == 0 {
            if let Some(x) = b.get_mut(2) {
                *x |= 0x80;
            }
        }
        quick("dns", &b, || packets::parse_response(&b));
        quick("read_name", &b, || packets::read_name(&b, rng_pos(&b, round)));
        quick("nbstat", &b, || packets::parse_nbstat_response(&b));
        quick("ssdp", &b, || packets::parse_ssdp(&b));
        quick("wsd", &b, || wsd::parse_probe_matches(&b));
        quick("snmp", &b, || snmp::parse_response(&b));
        quick("http", &b, || probes::http_summary(&b));
        quick("banner21", &b, || probes::banner_summary(21, &b));
        quick("banner22", &b, || probes::banner_summary(22, &b));
        let text = String::from_utf8_lossy(&b);
        quick("title", &b, || probes::html_title(&text));
        quick("clean", &b, || packets::clean_name(&text));
        quick("mdns host", &b, || packets::host_from_mdns(&text));
        quick("service", &b, || packets::service_type(&text));
        quick("reverse", &b, || packets::ip_from_reverse_name(&text));
        quick("ssdp name", &b, || packets::ssdp_name(&text));
        quick("ssdp kind", &b, || packets::ssdp_kind(&[text.to_string()]));
        quick("ssdp short", &b, || names::ssdp_short_type(&text));
        let _ = quick("ranges", &b, || targets::parse_ranges(&text));
    }
}

fn rng_pos(b: &[u8], round: usize) -> usize {
    if b.is_empty() {
        0
    } else {
        (round * 7919) % (b.len() + 2)
    }
}

#[test]
fn text_shaped_noise_never_panics_or_hangs() {
    let mut rng = Rng(0xA11C_E5ED_0000_0001);
    let http_bits: &[&[u8]] = &[
        b"HTTP/1.1 ", b"200", b"301", b"401", b" OK", b"\r\n", b"\n", b"\r\n\r\n", b"Location:",
        b"Server:", b" https://", b"<title", b"<TITLE>", b"</title>", b">", b"<", b"&", b";",
        b"&amp;", b"&#x", b"&#", b"FFFFFFFF", b"1114112", b"\xD9\x84", b"\xE2\x80\x8F", b"  ",
        b"SSH-", b"220", b"-",
    ];
    let xml_bits: &[&[u8]] = &[
        b"<", b">", b"</", b"/>", b"<?xml?>", b"<!DOCTYPE x [<!ENTITY a \"&a;&a;\">]>", b"&a;",
        b"a:Action", b"Action", b"/ProbeMatches", b"d:Types", b"Types", b" ", b"wsdp:Device",
        b"pub:Computer", b":", b"<![CDATA[", b"]]>",
    ];
    let ssdp_bits: &[&[u8]] = &[
        b"HTTP/1.1 200 OK", b"NOTIFY * HTTP/1.1", b"\r\n", b"\n", b"SERVER:", b"ST:", b"NT:",
        b"USN:", b" ", b"/", b"1.0", b"UPnP", b"urn:schemas-upnp-org:device:", b"device", b":",
        b"\x07", b"\xFF",
    ];
    let range_bits: &[&[u8]] = &[
        b"10.", b"192.168.", b"172.16.", b"169.254.", b"0", b"1", b"255", b"256", b".", b"/",
        b"-", b" - ", b",", b";", b"\n", b"24", b"32", b"8", b"::1", b"fe80::", b"99999999999",
    ];
    for _ in 0..scale(4000) {
        let h = rng.text(http_bits, 60);
        quick("http", &h, || probes::http_summary(&h));
        quick("banner", &h, || probes::banner_summary(22, &h));
        quick("banner", &h, || probes::banner_summary(21, &h));
        let x = rng.text(xml_bits, 80);
        quick("wsd", &x, || wsd::parse_probe_matches(&x));
        let s = rng.text(ssdp_bits, 60);
        if let Some(info) = quick("ssdp", &s, || packets::parse_ssdp(&s)) {
            let server = info.server.unwrap_or_default();
            quick("ssdp name", &s, || packets::ssdp_name(&server));
            let target = info.target.unwrap_or_default();
            quick("ssdp kind", &s, || packets::ssdp_kind(std::slice::from_ref(&target)));
            quick("ssdp short", &s, || names::ssdp_short_type(&target));
        }
        let r = rng.text(range_bits, 12);
        let text = String::from_utf8_lossy(&r);
        if let Ok(ranges) = quick("ranges", &r, || targets::parse_ranges(&text)) {
            // Whatever the text, what is accepted is private and small.
            assert!(targets::total_addresses(&ranges) <= targets::MAX_ADDRESSES, "{text}");
            for range in &ranges {
                assert!(targets::is_private(range.first) && targets::is_private(range.last), "{text}");
            }
        }
    }
}

#[test]
fn mutated_valid_replies_never_panic_or_hang() {
    let mut rng = Rng(0xD00D_FEED_0BAD_CAFE);
    let dns = dns_sample();
    let nb = nbstat_sample();
    let snmp = snmp_sample();
    // The samples themselves parse.
    assert_eq!(packets::parse_response(&dns).map(|r| r.len()), Some(4));
    assert_eq!(
        packets::parse_nbstat_response(&nb).as_deref().and_then(packets::nbstat_best_name),
        Some("MAPLE-PC".to_string())
    );
    assert!(packets::parse_ssdp(SSDP).is_some());
    assert!(wsd::parse_probe_matches(WSD).is_some());
    assert!(probes::http_summary(HTTP).is_some());
    for _ in 0..scale(5000) {
        let m = rng.mutate(&dns);
        if let Some(records) = quick("dns", &m, || packets::parse_response(&m)) {
            assert!(records.len() <= 512);
            for r in records {
                assert!(r.name.len() <= 255 * 4, "names stay bounded");
            }
        }
        let m = rng.mutate(&nb);
        if let Some(names) = quick("nbstat", &m, || packets::parse_nbstat_response(&m)) {
            assert!(names.len() <= 255);
        }
        let m = rng.mutate(SSDP);
        quick("ssdp", &m, || packets::parse_ssdp(&m));
        let m = rng.mutate(WSD);
        if let Some(w) = quick("wsd", &m, || wsd::parse_probe_matches(&m)) {
            assert!(w.types.len() <= 16);
        }
        let m = rng.mutate(HTTP);
        if let Some(t) = quick("http", &m, || probes::http_summary(&m)) {
            assert!(t.chars().count() <= 81, "{t:?} from {:?}", String::from_utf8_lossy(&m));
        }
        let m = rng.mutate(&snmp);
        quick("snmp", &m, || snmp::parse_response(&m));
    }
}

#[test]
fn worst_case_replies_stay_fast() {
    // A DNS response full of maximal pointer chains: every record name
    // jumps 32 times through long labels.
    let mut p = vec![0, 0, 0x84, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0];
    let chain_start = p.len();
    for i in 0..33u16 {
        p.push(63);
        p.extend([b'x'; 63]);
        let next = chain_start + usize::from(i + 1) * 66;
        p.extend([0xC0 | (next >> 8) as u8, next as u8]);
    }
    p.push(0);
    for _ in 0..2000 {
        let at = chain_start as u16;
        p.extend([0xC0 | (at >> 8) as u8, at as u8, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
    }
    let records = quick("dns chains", &p, || packets::parse_response(&p));
    assert!(records.map_or(0, |r| r.len()) <= 512);

    // An HTTP reply with thousands of half-entities and an unclosed title.
    let mut h = b"HTTP/1.1 200 OK\r\n\r\n<title>".to_vec();
    h.extend(b"&#1;&".repeat(13_000));
    quick("entities", &h, || probes::http_summary(&h));

    // Deeply nested and unclosed XML.
    let x = "<a:Action>".repeat(1600) + "/ProbeMatches" + &"<d:Types>t ".repeat(1600);
    quick("wsd nested", x.as_bytes(), || wsd::parse_probe_matches(x.as_bytes()));

    // An SNMP reply that promises a 16 MB value.
    let s = [0x30, 0x83, 0xFF, 0xFF, 0xFF, 0x02, 0x01, 0x01];
    assert_eq!(snmp::parse_response(&s), None);
}
