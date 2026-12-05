//! SNMP v2c, read-only: one GetRequest for `sysDescr.0` and `sysName.0`
//! (pure, unit-tested).
//!
//! Only a GetRequest is ever built: there is no code here that could change
//! anything on a device. The community string works like a password; it is
//! sent only when the user turned SNMP on and typed one.

/// `1.3.6.1.2.1.1.1.0` system description.
pub const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
/// `1.3.6.1.2.1.1.5.0` system name.
pub const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const GET_REQUEST: u8 = 0xA0;
const GET_RESPONSE: u8 = 0xA2;
/// SNMP version field: 1 means v2c.
const V2C: i64 = 1;

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.extend([0x81, len as u8]);
    } else {
        out.extend([0x82, (len >> 8) as u8, len as u8]);
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    push_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    // Shortest two's-complement form.
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    tlv(INTEGER, &bytes[start..])
}

fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if let [a, b, rest @ ..] = arcs {
        body.push((a * 40 + b) as u8);
        for &arc in rest {
            let mut stack = Vec::new();
            let mut v = arc;
            stack.push((v & 0x7F) as u8);
            v >>= 7;
            while v > 0 {
                stack.push(0x80 | (v & 0x7F) as u8);
                v >>= 7;
            }
            body.extend(stack.iter().rev());
        }
    }
    tlv(OID, &body)
}

/// A v2c GetRequest for `sysDescr.0` and `sysName.0`.
pub fn build_get(community: &str, request_id: i32) -> Vec<u8> {
    let varbind = |arcs: &[u32]| {
        let mut b = oid(arcs);
        b.extend(tlv(NULL, &[]));
        tlv(SEQUENCE, &b)
    };
    let mut binds = varbind(SYS_DESCR);
    binds.extend(varbind(SYS_NAME));
    let mut pdu = int(i64::from(request_id));
    pdu.extend(int(0)); // error-status
    pdu.extend(int(0)); // error-index
    pdu.extend(tlv(SEQUENCE, &binds));
    let mut msg = int(V2C);
    msg.extend(tlv(OCTET_STRING, community.as_bytes()));
    msg.extend(tlv(GET_REQUEST, &pdu));
    tlv(SEQUENCE, &msg)
}

/// Reads one TLV at `at`: `(tag, body range end-exclusive, next position)`.
fn read_tlv(p: &[u8], at: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *p.get(at)?;
    let first = *p.get(at + 1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*p.get(at + 2 + i)?);
        }
        (len, 2 + n)
    };
    let start = at.checked_add(header)?;
    let end = start.checked_add(len)?;
    if end > p.len() {
        return None;
    }
    Some((tag, start, end, end))
}

fn read_int(p: &[u8], start: usize, end: usize) -> Option<i64> {
    let body = p.get(start..end)?;
    if body.is_empty() || body.len() > 8 {
        return None;
    }
    let mut v: i64 = if body[0] & 0x80 != 0 { -1 } else { 0 };
    for b in body {
        v = (v << 8) | i64::from(*b);
    }
    Some(v)
}

fn read_oid(body: &[u8]) -> Option<Vec<u32>> {
    let (&first, rest) = body.split_first()?;
    let mut arcs = vec![u32::from(first / 40).min(2), u32::from(first) - 40 * u32::from(first / 40).min(2)];
    let mut v: u32 = 0;
    for &b in rest {
        v = v.checked_mul(128)?.checked_add(u32::from(b & 0x7F))?;
        if b & 0x80 == 0 {
            arcs.push(v);
            v = 0;
        }
    }
    Some(arcs)
}

/// What a device answered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnmpReply {
    pub request_id: i64,
    pub descr: Option<String>,
    pub name: Option<String>,
}

fn clean(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()) {
        if word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() > 200 {
            out = out.chars().take(200).collect();
            out.push('…');
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Reads a v2c GetResponse. `None` for anything else (wrong version, a
/// request, an error status, damaged bytes).
pub fn parse_response(p: &[u8]) -> Option<SnmpReply> {
    let (tag, s, e, _) = read_tlv(p, 0)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, vs, ve, next) = read_tlv(p, s)?;
    if tag != INTEGER || read_int(p, vs, ve)? != V2C {
        return None;
    }
    let (tag, _, _, next) = read_tlv(p, next)?; // community
    if tag != OCTET_STRING {
        return None;
    }
    let (tag, ps, pe, _) = read_tlv(p, next)?;
    if tag != GET_RESPONSE || pe > e {
        return None;
    }
    let (tag, is, ie, next) = read_tlv(p, ps)?;
    if tag != INTEGER {
        return None;
    }
    let request_id = read_int(p, is, ie)?;
    let (tag, es, ee, next) = read_tlv(p, next)?;
    if tag != INTEGER || read_int(p, es, ee)? != 0 {
        return None;
    }
    let (_, _, _, next) = read_tlv(p, next)?; // error-index
    let (tag, ls, le, _) = read_tlv(p, next)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut reply = SnmpReply {
        request_id,
        ..SnmpReply::default()
    };
    let mut at = ls;
    let mut guard = 0;
    while at < le && guard < 16 {
        guard += 1;
        let Some((tag, bs, be, next)) = read_tlv(p, at) else {
            break;
        };
        at = next;
        if tag != SEQUENCE {
            continue;
        }
        let Some((otag, os, oe, vnext)) = read_tlv(p, bs) else {
            continue;
        };
        let Some((vtag, vs, ve, _)) = read_tlv(p, vnext).filter(|t| t.2 <= be) else {
            continue;
        };
        if otag != OID || vtag != OCTET_STRING {
            continue;
        }
        let Some(arcs) = p.get(os..oe).and_then(read_oid) else {
            continue;
        };
        let value = p.get(vs..ve).and_then(clean);
        if arcs == SYS_DESCR {
            reply.descr = value;
        } else if arcs == SYS_NAME {
            reply.name = value;
        }
    }
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GetResponse as a device would send it, built by hand.
    fn response(community: &str, id: i32, error: i64, descr: &[u8], name: &[u8]) -> Vec<u8> {
        let varbind = |arcs: &[u32], v: &[u8]| {
            let mut b = oid(arcs);
            b.extend(tlv(OCTET_STRING, v));
            tlv(SEQUENCE, &b)
        };
        let mut binds = varbind(SYS_DESCR, descr);
        binds.extend(varbind(SYS_NAME, name));
        let mut pdu = int(i64::from(id));
        pdu.extend(int(error));
        pdu.extend(int(0));
        pdu.extend(tlv(SEQUENCE, &binds));
        let mut msg = int(V2C);
        msg.extend(tlv(OCTET_STRING, community.as_bytes()));
        msg.extend(tlv(GET_RESPONSE, &pdu));
        tlv(SEQUENCE, &msg)
    }

    #[test]
    fn request_bytes() {
        let r = build_get("public", 0x1234);
        // SEQUENCE, version 1, "public", GetRequest.
        assert_eq!(&r[..2], &[0x30, (r.len() - 2) as u8]);
        assert_eq!(&r[2..5], &[0x02, 0x01, 0x01]);
        assert_eq!(&r[5..13], b"\x04\x06public");
        assert_eq!(r[13], GET_REQUEST);
        // The two OIDs in their standard encoding.
        let hex: Vec<u8> = vec![0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 1, 0];
        assert!(r.windows(hex.len()).any(|w| w == hex.as_slice()));
        let hex: Vec<u8> = vec![0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 5, 0];
        assert!(r.windows(hex.len()).any(|w| w == hex.as_slice()));
        // A request is not a response.
        assert_eq!(parse_response(&r), None);
    }

    #[test]
    fn integers_and_oids_encode() {
        assert_eq!(int(0), vec![2, 1, 0]);
        assert_eq!(int(127), vec![2, 1, 127]);
        assert_eq!(int(128), vec![2, 2, 0, 128]);
        assert_eq!(int(-1), vec![2, 1, 0xFF]);
        assert_eq!(int(0x1234), vec![2, 2, 0x12, 0x34]);
        for v in [0i64, 1, 127, 128, 255, 256, -1, -128, -129, 0x7FFF_FFFF, -0x8000_0000] {
            let t = int(v);
            assert_eq!(read_int(&t, 2, t.len()), Some(v), "{v}");
        }
        let o = oid(&[1, 3, 6, 1, 4, 1, 311, 200_000]);
        assert_eq!(read_oid(&o[2..]), Some(vec![1, 3, 6, 1, 4, 1, 311, 200_000]));
        // Long lengths.
        let long = tlv(OCTET_STRING, &[b'a'; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(read_tlv(&long, 0).map(|t| t.2 - t.1), Some(300));
        let mid = tlv(OCTET_STRING, &[b'a'; 200]);
        assert_eq!(&mid[..3], &[0x04, 0x81, 200]);
    }

    #[test]
    fn responses() {
        let r = response(
            "public",
            77,
            0,
            b"Linux DiskStation 4.4.302+ #69057 SMP x86_64",
            b"attic-storage",
        );
        let got = parse_response(&r).unwrap_or_default();
        assert_eq!(got.request_id, 77);
        assert_eq!(got.descr.as_deref(), Some("Linux DiskStation 4.4.302+ #69057 SMP x86_64"));
        assert_eq!(got.name.as_deref(), Some("attic-storage"));
        // Line breaks inside a description become spaces; empty values are none.
        let r = response("x", 1, 0, b"Hardware: Intel64\r\nSoftware: Windows", b"");
        let got = parse_response(&r).unwrap_or_default();
        assert_eq!(got.descr.as_deref(), Some("Hardware: Intel64 Software: Windows"));
        assert_eq!(got.name, None);
        // An error status (noSuchName and friends) gives nothing.
        assert_eq!(parse_response(&response("public", 1, 2, b"a", b"b")), None);
        // A very long description is cut.
        let r = response("public", 1, 0, &[b'z'; 900], b"n");
        let d = parse_response(&r).unwrap_or_default().descr.unwrap_or_default();
        assert_eq!(d.chars().count(), 201);
    }

    #[test]
    fn damaged_packets_never_panic() {
        let good = response("public", 5, 0, b"descr", b"name");
        for n in 0..good.len() {
            let _ = parse_response(&good[..n]);
        }
        let mut flipped = good.clone();
        for i in 0..flipped.len() {
            let keep = flipped[i];
            for v in [0x00, 0x7F, 0x80, 0x84, 0xFF] {
                flipped[i] = v;
                let _ = parse_response(&flipped);
            }
            flipped[i] = keep;
        }
        assert_eq!(parse_response(&[]), None);
        assert_eq!(parse_response(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), None);
        assert_eq!(read_oid(&[]), None);
        assert_eq!(read_oid(&[0x2B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), None);
    }
}
