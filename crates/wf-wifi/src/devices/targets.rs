//! Custom address ranges typed by the user: `192.168.1.0/24`,
//! `10.0.0.20-10.0.0.60`, `10.0.0.20-60` or one address, separated by commas,
//! spaces or new lines (pure, unit-tested).
//!
//! Only private addresses are accepted, and never more than
//! [`MAX_ADDRESSES`] in one scan.

use crate::types::Subnet;
use std::net::Ipv4Addr;

/// The most addresses one scan may check (four /24 networks).
pub const MAX_ADDRESSES: usize = 1024;

/// An inclusive range of IPv4 addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

impl Range {
    pub fn len(&self) -> usize {
        (u32::from(self.last) - u32::from(self.first)) as usize + 1
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        (u32::from(self.first)..=u32::from(self.last)).map(Ipv4Addr::from)
    }

    /// `192.168.1.0/24` when the range is exactly a network, else `a - b`.
    pub fn text(&self) -> String {
        if self.first == self.last {
            return self.first.to_string();
        }
        let size = self.len() as u32;
        if size.is_power_of_two() && u32::from(self.first) % size == 0 {
            let prefix = 32 - size.trailing_zeros();
            return format!("{}/{prefix}", self.first);
        }
        format!("{} - {}", self.first, self.last)
    }
}

/// Private (home and office) address space: 10/8, 172.16/12, 192.168/16, 169.254/16.
pub fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254)
}

fn parse_one(item: &str) -> Result<Range, String> {
    let bad = || format!("\"{item}\" is not an address, a range (a-b) or a network (a/24).");
    if let Some((addr, prefix)) = item.split_once('/') {
        let addr: Ipv4Addr = addr.trim().parse().map_err(|_| bad())?;
        let prefix: u8 = prefix.trim().parse().map_err(|_| bad())?;
        if prefix > 32 {
            return Err(bad());
        }
        let subnet = Subnet { addr, prefix };
        let hosts = subnet.hosts();
        return match (hosts.first(), hosts.last()) {
            (Some(&first), Some(&last)) => Ok(Range { first, last }),
            _ => Err(format!(
                "{} is too large: at most {MAX_ADDRESSES} addresses are scanned.",
                subnet.cidr()
            )),
        };
    }
    if let Some((a, b)) = item.split_once('-') {
        let first: Ipv4Addr = a.trim().parse().map_err(|_| bad())?;
        let b = b.trim();
        let last: Ipv4Addr = match b.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            // "10.0.0.20-60": the last number replaces the first's.
            Err(_) => {
                let n: u8 = b.parse().map_err(|_| bad())?;
                let o = first.octets();
                Ipv4Addr::new(o[0], o[1], o[2], n)
            }
        };
        if u32::from(last) < u32::from(first) {
            return Err(format!("In \"{item}\" the second address comes before the first."));
        }
        return Ok(Range { first, last });
    }
    let ip: Ipv4Addr = item.parse().map_err(|_| bad())?;
    Ok(Range { first: ip, last: ip })
}

/// Reads the user's ranges. An empty text gives an empty list (meaning:
/// scan the attached network).
pub fn parse_ranges(text: &str) -> Result<Vec<Range>, String> {
    let mut out: Vec<Range> = Vec::new();
    for item in text
        .split(|c: char| c == ',' || c == ';' || c == '\n' || c == '\r')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // "a - b" with spaces is one item; "a b" is two.
        let item = item.replace(" -", "-").replace("- ", "-");
        for piece in item.split_whitespace() {
            let range = parse_one(piece)?;
            if !is_private(range.first) || !is_private(range.last) || !same_block(range) {
                return Err(format!(
                    "{} is not a private network. Only home and office addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x and 169.254.x.x) are scanned.",
                    range.text()
                ));
            }
            if range.len() > MAX_ADDRESSES {
                return Err(format!(
                    "{} has {} addresses: at most {MAX_ADDRESSES} are scanned at once.",
                    range.text(),
                    range.len()
                ));
            }
            out.push(range);
        }
    }
    let total = total_addresses(&out);
    if total > MAX_ADDRESSES {
        return Err(format!(
            "These ranges hold {total} addresses together: at most {MAX_ADDRESSES} are scanned at once."
        ));
    }
    Ok(out)
}

/// Both ends in the same private block (so nothing public lies between them).
fn same_block(r: Range) -> bool {
    let block = |ip: Ipv4Addr| {
        let o = ip.octets();
        match o[0] {
            10 => 1,
            172 => 2,
            192 => 3,
            169 => 4,
            _ => 0,
        }
    };
    block(r.first) == block(r.last)
}

/// Distinct addresses in the ranges (overlaps counted once).
pub fn total_addresses(ranges: &[Range]) -> usize {
    expand(ranges).len()
}

/// Every address of the ranges, sorted, without duplicates.
pub fn expand(ranges: &[Range]) -> Vec<Ipv4Addr> {
    let mut all: Vec<u32> = ranges
        .iter()
        .flat_map(|r| u32::from(r.first)..=u32::from(r.last))
        .take(MAX_ADDRESSES * 8)
        .collect();
    all.sort_unstable();
    all.dedup();
    all.into_iter().map(Ipv4Addr::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    #[test]
    fn empty_means_attached_network() {
        assert_eq!(parse_ranges(""), Ok(vec![]));
        assert_eq!(parse_ranges("  ,\n ; "), Ok(vec![]));
    }

    #[test]
    fn forms() {
        let r = parse_ranges("192.168.1.0/24").unwrap_or_default();
        assert_eq!(r, vec![Range { first: ip("192.168.1.1"), last: ip("192.168.1.254") }]);
        let r = parse_ranges("10.0.0.20-10.0.0.60, 10.0.0.70 - 80;172.16.4.9").unwrap_or_default();
        assert_eq!(
            r,
            vec![
                Range { first: ip("10.0.0.20"), last: ip("10.0.0.60") },
                Range { first: ip("10.0.0.70"), last: ip("10.0.0.80") },
                Range { first: ip("172.16.4.9"), last: ip("172.16.4.9") },
            ]
        );
        assert_eq!(r.iter().map(Range::len).sum::<usize>(), 41 + 11 + 1);
        let r = parse_ranges("192.168.7.1 192.168.7.2\n192.168.8.0/30").unwrap_or_default();
        assert_eq!(r.len(), 3);
        assert_eq!(r[2].len(), 2);
    }

    #[test]
    fn text_round_trip() {
        assert_eq!(Range { first: ip("10.0.0.0"), last: ip("10.0.0.255") }.text(), "10.0.0.0/24");
        assert_eq!(Range { first: ip("10.0.0.1"), last: ip("10.0.0.254") }.text(), "10.0.0.1 - 10.0.0.254");
        assert_eq!(Range { first: ip("10.0.0.7"), last: ip("10.0.0.7") }.text(), "10.0.0.7");
    }

    #[test]
    fn refusals() {
        for (input, says) in [
            ("8.8.8.0/24", "not a private"),
            ("192.168.1.250-192.169.0.4", "not a private"),
            ("10.255.255.250-11.0.0.3", "not a private"),
            ("172.32.0.1", "not a private"),
            ("10.0.0.0/16", "at most 1024"),
            ("10.0.0.0/8", "too large"),
            ("10.0.0.1-10.0.8.1", "at most 1024"),
            ("10.0.0.0/23, 10.0.4.0/23, 10.0.8.0/24", "together"),
            ("10.0.0.60-10.0.0.20", "comes before"),
            ("10.0.0.20-300", "not an address"),
            ("printer", "not an address"),
            ("10.0.0.1/33", "not an address"),
            ("10.0.0/24", "not an address"),
        ] {
            let e = parse_ranges(input).err().unwrap_or_default();
            assert!(e.contains(says), "{input}: {e}");
            assert!(e.ends_with('.'), "{input}: {e}");
        }
    }

    #[test]
    fn overlaps_count_once() {
        let r = parse_ranges("192.168.1.0/24, 192.168.1.10-20, 192.168.1.5").unwrap_or_default();
        assert_eq!(total_addresses(&r), 254);
        let all = expand(&r);
        assert_eq!(all.first(), Some(&ip("192.168.1.1")));
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        // Four full /24s fit exactly.
        assert!(parse_ranges("10.1.0.0/24,10.1.1.0/24,10.1.2.0/24,10.1.3.0/24").is_ok());
    }

    #[test]
    fn private_space() {
        for s in ["10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.0.1", "169.254.9.9"] {
            assert!(is_private(ip(s)), "{s}");
        }
        for s in ["11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1", "8.8.8.8", "127.0.0.1", "224.0.0.251"] {
            assert!(!is_private(ip(s)), "{s}");
        }
    }
}
