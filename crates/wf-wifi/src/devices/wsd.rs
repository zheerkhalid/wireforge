//! WS-Discovery: the "who is there?" message Windows uses to find network
//! printers, scanners and computers, and that many cameras answer too
//! (pure, unit-tested).
//!
//! One Probe is sent to the link-local group 239.255.255.250:3702; devices
//! answer with a ProbeMatch that lists their types. The addresses in the
//! answer (`XAddrs`) are never fetched.

/// The multicast group and port.
pub const GROUP: ([u8; 4], u16) = ([239, 255, 255, 250], 3702);

/// A Probe with no type filter: every device answers.
pub fn build_probe(message_id: &str) -> Vec<u8> {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">"#,
            r#"<soap:Header>"#,
            r#"<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"#,
            r#"<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"#,
            r#"<wsa:MessageID>urn:uuid:{}</wsa:MessageID>"#,
            r#"</soap:Header>"#,
            r#"<soap:Body><wsd:Probe/></soap:Body>"#,
            r#"</soap:Envelope>"#
        ),
        message_id
    )
    .into_bytes()
}

/// A random-looking UUID (version 4 layout) for the MessageID.
pub fn message_id(seed: u64) -> String {
    // SplitMix64: good enough to make each probe's ID different.
    let mut x = seed;
    let mut next = || {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let (a, b) = (next(), next());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a >> 32,
        (a >> 16) & 0xFFFF,
        a & 0x0FFF,
        0x8000 | (b >> 48) & 0x3FFF,
        b & 0xFFFF_FFFF_FFFF
    )
}

/// The text of every element called `local` (any namespace prefix).
fn elements<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = xml;
    let mut guard = 0;
    while let Some(lt) = rest.find('<') {
        guard += 1;
        if guard > 2000 {
            break;
        }
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else { break };
        let tag = &rest[..gt];
        if tag.starts_with('/') || tag.starts_with('?') || tag.starts_with('!') || tag.ends_with('/') {
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let bare = name.rsplit(':').next().unwrap_or(name);
        if bare != local {
            continue;
        }
        let body = &rest[gt + 1..];
        let close = format!("</{name}>");
        if let Some(end) = body.find(&close) {
            out.push(body[..end].trim());
        }
    }
    out
}

/// What a ProbeMatch says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WsdMatch {
    /// The device types without their namespace prefix ("PrintDeviceType").
    pub types: Vec<String>,
}

/// Reads a ProbeMatches answer. `None` for anything else (including other
/// computers' Probes, which arrive on the same group).
pub fn parse_probe_matches(packet: &[u8]) -> Option<WsdMatch> {
    let text = String::from_utf8_lossy(packet.get(..packet.len().min(16 * 1024))?);
    let action = elements(&text, "Action");
    if !action.iter().any(|a| a.ends_with("/ProbeMatches")) {
        return None;
    }
    let mut types = Vec::new();
    for list in elements(&text, "Types") {
        for t in list.split_whitespace() {
            let bare = t.rsplit(':').next().unwrap_or(t);
            let bare: String = bare.chars().filter(|c| c.is_ascii_alphanumeric()).take(48).collect();
            if !bare.is_empty() && !types.contains(&bare) && types.len() < 16 {
                types.push(bare);
            }
        }
    }
    Some(WsdMatch { types })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRINTER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print" xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
<SOAP-ENV:Header>
<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
<wsa:MessageID>urn:uuid:00000000-0000-4000-8000-000000000001</wsa:MessageID>
</SOAP-ENV:Header>
<SOAP-ENV:Body><wsd:ProbeMatches><wsd:ProbeMatch>
<wsa:EndpointReference><wsa:Address>urn:uuid:00000000-0000-4000-8000-000000000002</wsa:Address></wsa:EndpointReference>
<wsd:Types>wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType</wsd:Types>
<wsd:XAddrs>http://192.0.2.41:3911/</wsd:XAddrs>
<wsd:MetadataVersion>1</wsd:MetadataVersion>
</wsd:ProbeMatch></wsd:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>"#;

    #[test]
    fn probe_layout() {
        let id = message_id(42);
        let p = String::from_utf8(build_probe(&id)).unwrap_or_default();
        assert!(p.contains(&format!("<wsa:MessageID>urn:uuid:{id}</wsa:MessageID>")));
        assert!(p.contains("/discovery/Probe</wsa:Action>"));
        assert!(p.contains("<wsd:Probe/>"));
        // A probe is not a match (our own probe may come back to us).
        assert_eq!(parse_probe_matches(p.as_bytes()), None);
    }

    #[test]
    fn ids_look_like_uuids_and_differ() {
        let a = message_id(1);
        let b = message_id(2);
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        let parts: Vec<&str> = a.split('-').collect();
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), vec![8, 4, 4, 4, 12]);
        assert!(parts[2].starts_with('4'));
        assert!(matches!(parts[3].chars().next(), Some('8' | '9' | 'a' | 'b')));
    }

    #[test]
    fn printer_match() {
        let m = parse_probe_matches(PRINTER.as_bytes()).unwrap_or_default();
        assert_eq!(m.types, vec!["Device", "PrintDeviceType", "ScanDeviceType"]);
    }

    #[test]
    fn camera_and_computer_matches() {
        let camera = PRINTER.replace(
            "wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType",
            "dn:NetworkVideoTransmitter tds:Device",
        );
        let m = parse_probe_matches(camera.as_bytes()).unwrap_or_default();
        assert_eq!(m.types, vec!["NetworkVideoTransmitter", "Device"]);
        let pc = PRINTER.replace(
            "wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType",
            "wsdp:Device pub:Computer",
        );
        let m = parse_probe_matches(pc.as_bytes()).unwrap_or_default();
        assert_eq!(m.types, vec!["Device", "Computer"]);
        // No Types element: still a match, with nothing to say.
        let bare = PRINTER.replace("<wsd:Types>wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType</wsd:Types>", "");
        assert_eq!(parse_probe_matches(bare.as_bytes()), Some(WsdMatch::default()));
    }

    #[test]
    fn garbage_never_panics() {
        assert_eq!(parse_probe_matches(b""), None);
        assert_eq!(parse_probe_matches(b"<<<>>>"), None);
        assert_eq!(parse_probe_matches(&[0xFF; 300]), None);
        for n in 0..PRINTER.len() {
            let _ = parse_probe_matches(&PRINTER.as_bytes()[..n]);
        }
        let deep = "<a>".repeat(5000);
        assert_eq!(parse_probe_matches(deep.as_bytes()), None);
    }
}
