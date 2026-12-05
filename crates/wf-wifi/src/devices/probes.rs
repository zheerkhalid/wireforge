//! The small list of common TCP ports a scan checks, and readers for what
//! answers on them: web page titles and server greetings (pure, unit-tested).
//!
//! A port check is an ordinary TCP connection that is closed again at once.
//! Only on web ports is one plain `GET /` sent, and only on SSH and FTP
//! ports is the greeting the server sends by itself read. Nothing is ever
//! logged in to or written.

/// `(port, short service name, what it means in plain words)`
pub const COMMON_PORTS: &[(u16, &str, &str)] = &[
    (21, "FTP", "File transfer (FTP)"),
    (22, "SSH", "Remote command line (SSH)"),
    (23, "Telnet", "Old unencrypted remote command line (Telnet)"),
    (53, "DNS", "Answers name lookups (DNS), as routers do"),
    (80, "Web page", "A web page, often a settings page"),
    (139, "NetBIOS", "Windows file and printer sharing (older)"),
    (443, "Secure web page", "A web page over HTTPS"),
    (445, "File sharing", "Windows file and printer sharing (SMB)"),
    (515, "Printer (LPD)", "Accepts print jobs (LPD)"),
    (554, "Video stream", "Live video stream (RTSP), as cameras offer"),
    (631, "Printer (IPP)", "Accepts print jobs (IPP)"),
    (1883, "MQTT", "Smart home messages (MQTT)"),
    (3389, "Remote Desktop", "Windows Remote Desktop"),
    (5000, "Web app", "A web page on port 5000, often a storage box or app"),
    (5001, "Secure web app", "A secure web page on port 5001"),
    (5900, "Screen sharing", "Screen sharing (VNC)"),
    (8008, "Cast", "Casting to a TV or speaker"),
    (8009, "Cast", "Casting to a TV or speaker"),
    (8080, "Web page", "A web page on port 8080"),
    (8443, "Secure web page", "A secure web page on port 8443"),
    (9100, "Printer (raw)", "Accepts print jobs (raw printing)"),
    (62078, "Apple sync", "Apple phone or tablet sync"),
];

/// Ports tried to find devices that do not answer ping, outside the local link.
pub const ALIVE_PORTS: &[u16] = &[80, 443, 445, 22];

/// Web ports whose page title is read (plain HTTP only).
pub const HTTP_PORTS: &[u16] = &[80, 5000, 8080, 8008];
/// Web ports that use HTTPS: listed, but their title is not read.
pub const HTTPS_PORTS: &[u16] = &[443, 5001, 8443];
/// Ports whose server speaks first with a one-line greeting.
pub const BANNER_PORTS: &[u16] = &[21, 22];

/// The short name for a port of the list, "Port 1234" for any other.
pub fn service_name(port: u16) -> String {
    COMMON_PORTS
        .iter()
        .find(|(p, _, _)| *p == port)
        .map(|(_, s, _)| s.to_string())
        .unwrap_or_else(|| format!("Port {port}"))
}

/// The plain explanation of a port of the list.
pub fn port_meaning(port: u16) -> &'static str {
    COMMON_PORTS
        .iter()
        .find(|(p, _, _)| *p == port)
        .map(|(_, _, m)| *m)
        .unwrap_or("")
}

/// The one request sent to a web port.
pub fn http_request(host: &str) -> Vec<u8> {
    format!(
        "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: WireForge device scan\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn tidy(raw: &str, max_chars: usize) -> Option<String> {
    let decoded = decode_entities(raw);
    let mut out = String::new();
    let mut count = 0usize;
    let mut space = false;
    for c in decoded.chars() {
        if c.is_whitespace() || c.is_control() {
            space = count > 0;
            continue;
        }
        // The space before a word counts too: at most `max_chars`, then "…".
        let needed = if space { 2 } else { 1 };
        if count + needed > max_chars {
            out.push('…');
            break;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
        count += needed;
    }
    (!out.is_empty()).then_some(out)
}

/// The few HTML entities page titles use.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.find(';').filter(|e| *e <= 10);
        let Some(end) = end else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" | "#39" => Some('\''),
            "nbsp" => Some(' '),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// What a web port answered, in a few words: the page title, or where it
/// sends the browser, or the server name. `None` when the answer is not HTTP.
pub fn http_summary(response: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(response.get(..response.len().min(64 * 1024))?);
    let status_line = text.lines().next()?;
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let (head, body) = match text.find("\r\n\r\n") {
        Some(i) => (&text[..i], &text[i + 4..]),
        None => (text.as_ref(), ""),
    };
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    if let Some(title) = html_title(body) {
        return Some(title);
    }
    if (300..400).contains(&status) {
        if let Some(location) = header("location") {
            let secure = location.to_ascii_lowercase().starts_with("https:");
            return Some(if secure {
                "Sends you to its secure (HTTPS) page".into()
            } else {
                tidy(&format!("Sends you to {location}"), 80)?
            });
        }
    }
    if status == 401 {
        return Some("Asks for a user name and password".into());
    }
    header("server").and_then(|s| tidy(&s, 60))
}

/// The text of the first `<title>` element.
pub fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower.get(open..)?.find('>')? + 1;
    let end = start + lower.get(start..)?.find("</title")?;
    tidy(body.get(start..end)?, 80)
}

/// The first line a server sent by itself ("SSH-2.0-OpenSSH_9.6"), tidied.
pub fn banner_summary(port: u16, bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes.get(..bytes.len().min(512))?);
    let line = text.lines().next()?.trim();
    match port {
        22 if line.starts_with("SSH-") => tidy(line, 60),
        21 if line.starts_with("220") => tidy(line.trim_start_matches("220").trim_start_matches(['-', ' ']), 60),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_small_sorted_and_named() {
        assert!(COMMON_PORTS.len() <= 24, "light probing only");
        assert!(COMMON_PORTS.windows(2).all(|w| w[0].0 < w[1].0));
        for p in HTTP_PORTS.iter().chain(HTTPS_PORTS).chain(BANNER_PORTS).chain(ALIVE_PORTS) {
            assert!(COMMON_PORTS.iter().any(|c| c.0 == *p), "{p}");
        }
        assert_eq!(service_name(3389), "Remote Desktop");
        assert_eq!(service_name(4242), "Port 4242");
        assert!(port_meaning(445).contains("SMB"));
        assert_eq!(port_meaning(1), "");
    }

    #[test]
    fn request_is_one_plain_get() {
        let r = String::from_utf8(http_request("192.0.2.5")).unwrap_or_default();
        assert!(r.starts_with("GET / HTTP/1.0\r\nHost: 192.0.2.5\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
        assert_eq!(r.matches("\r\n\r\n").count(), 1);
    }

    #[test]
    fn titles() {
        let page = b"HTTP/1.1 200 OK\r\nServer: lighttpd\r\nContent-Type: text/html\r\n\r\n<html><head><TITLE>\r\n  Maple &amp; Co &#8211; Router   Login </TITLE></head>";
        assert_eq!(
            http_summary(page).as_deref(),
            Some("Maple & Co \u{2013} Router Login")
        );
        assert_eq!(html_title("<title></title>"), None);
        assert_eq!(html_title("<title lang=\"en\">Printer</title>").as_deref(), Some("Printer"));
        assert_eq!(html_title("no title here"), None);
        assert_eq!(html_title("<title>never closed"), None);
        let long = format!("<title>{}</title>", "x".repeat(300));
        let t = html_title(&long).unwrap_or_default();
        assert_eq!(t.chars().count(), 81);
        assert!(t.ends_with('…'));
        // Spaces count towards the limit, and a text that fits is not cut.
        let spaced = format!("<title>{}</title>", "a ".repeat(200));
        let t = html_title(&spaced).unwrap_or_default();
        assert!(t.chars().count() <= 81 && t.ends_with('…'), "{t}");
        let exact = format!("<title>{}</title>", "y".repeat(80));
        assert_eq!(html_title(&exact), Some("y".repeat(80)));
        // Unknown and broken entities are kept as written.
        assert_eq!(html_title("<title>A &bogus; B &#xZZ; &</title>").as_deref(), Some("A &bogus; B &#xZZ; &"));
        // Kurdish and Arabic titles survive.
        assert_eq!(
            html_title("<title>ڕاوتەری ماڵەوە</title>").as_deref(),
            Some("ڕاوتەری ماڵەوە")
        );
    }

    #[test]
    fn redirects_auth_and_servers() {
        let r = b"HTTP/1.1 302 Found\r\nLocation: https://192.0.2.1/login\r\n\r\n";
        assert_eq!(http_summary(r).as_deref(), Some("Sends you to its secure (HTTPS) page"));
        let r = b"HTTP/1.0 301 Moved\r\nlocation: /cgi-bin/luci\r\n\r\n";
        assert_eq!(http_summary(r).as_deref(), Some("Sends you to /cgi-bin/luci"));
        let r = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n";
        assert_eq!(http_summary(r).as_deref(), Some("Asks for a user name and password"));
        let r = b"HTTP/1.1 404 Not Found\r\nServer: GoAhead-Webs\r\n\r\n";
        assert_eq!(http_summary(r).as_deref(), Some("GoAhead-Webs"));
        let r = b"HTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(http_summary(r), None);
    }

    #[test]
    fn non_http_and_garbage_never_panic() {
        assert_eq!(http_summary(b""), None);
        assert_eq!(http_summary(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(http_summary(b"HTTP/1.1"), None);
        assert_eq!(http_summary(b"HTTP/1.1 abc OK\r\n\r\n"), None);
        assert_eq!(http_summary(&[0xff; 100]), None);
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        big.extend(std::iter::repeat_n(b'a', 200_000));
        assert_eq!(http_summary(&big), None);
        for n in 0..40 {
            let page = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n<title>T</title>";
            let _ = http_summary(&page[..n.min(page.len())]);
        }
    }

    #[test]
    fn banners() {
        assert_eq!(
            banner_summary(22, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n").as_deref(),
            Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")
        );
        assert_eq!(
            banner_summary(21, b"220-Welcome to the attic FTP\r\n220 ready\r\n").as_deref(),
            Some("Welcome to the attic FTP")
        );
        assert_eq!(banner_summary(22, b"HTTP/1.1 400 Bad\r\n"), None);
        assert_eq!(banner_summary(21, b""), None);
        assert_eq!(banner_summary(80, b"SSH-2.0-x"), None);
        assert_eq!(banner_summary(22, &[0u8; 600]), None);
    }
}
