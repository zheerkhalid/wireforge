//! What kind of device something is, guessed from what a scan learned
//! (pure, unit-tested).
//!
//! The guess uses, strongest first: the device's role (this PC, the
//! gateway), the services it announced (mDNS, SSDP, WS-Discovery), its SNMP
//! description, its open ports, its names and its maker. Every guess comes
//! with a short plain-language reason so the user can judge it.

use crate::types::KnownDevice;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceType {
    Router,
    ThisPc,
    Computer,
    Phone,
    Printer,
    Tv,
    Camera,
    Nas,
    Iot,
    Generic,
}

impl DeviceType {
    /// Every type, in the order the network map shows its groups.
    pub const ALL: [DeviceType; 10] = [
        DeviceType::Router,
        DeviceType::ThisPc,
        DeviceType::Computer,
        DeviceType::Phone,
        DeviceType::Tv,
        DeviceType::Printer,
        DeviceType::Nas,
        DeviceType::Camera,
        DeviceType::Iot,
        DeviceType::Generic,
    ];

    /// The types a user may pick for a device (not "This PC").
    pub const PICKABLE: [DeviceType; 9] = [
        DeviceType::Router,
        DeviceType::Computer,
        DeviceType::Phone,
        DeviceType::Tv,
        DeviceType::Printer,
        DeviceType::Nas,
        DeviceType::Camera,
        DeviceType::Iot,
        DeviceType::Generic,
    ];

    /// The stable code stored in the device list.
    pub fn code(self) -> &'static str {
        match self {
            DeviceType::Router => "router",
            DeviceType::ThisPc => "this-pc",
            DeviceType::Computer => "computer",
            DeviceType::Phone => "phone",
            DeviceType::Printer => "printer",
            DeviceType::Tv => "tv",
            DeviceType::Camera => "camera",
            DeviceType::Nas => "nas",
            DeviceType::Iot => "iot",
            DeviceType::Generic => "device",
        }
    }

    pub fn from_code(code: &str) -> Option<DeviceType> {
        DeviceType::ALL
            .into_iter()
            .find(|t| t.code().eq_ignore_ascii_case(code.trim()))
    }

    /// The name shown to the user.
    pub fn word(self) -> &'static str {
        match self {
            DeviceType::Router => "Router",
            DeviceType::ThisPc => "This PC",
            DeviceType::Computer => "Computer",
            DeviceType::Phone => "Phone or tablet",
            DeviceType::Printer => "Printer",
            DeviceType::Tv => "TV or media player",
            DeviceType::Camera => "Camera",
            DeviceType::Nas => "Network storage",
            DeviceType::Iot => "Smart home device",
            DeviceType::Generic => "Device",
        }
    }

    /// The group heading on the network map.
    pub fn plural(self) -> &'static str {
        match self {
            DeviceType::Router => "Routers and access points",
            DeviceType::ThisPc => "This PC",
            DeviceType::Computer => "Computers",
            DeviceType::Phone => "Phones and tablets",
            DeviceType::Printer => "Printers",
            DeviceType::Tv => "TVs and media players",
            DeviceType::Camera => "Cameras",
            DeviceType::Nas => "Network storage",
            DeviceType::Iot => "Smart home",
            DeviceType::Generic => "Other devices",
        }
    }
}

/// Lower-case text that holds everything known about a device.
fn haystack(d: &KnownDevice) -> String {
    let mut text = String::new();
    let mut add = |s: &str| {
        text.push(' ');
        text.push_str(&s.to_lowercase());
    };
    add(d.kind_hint.as_deref().unwrap_or(""));
    for s in &d.services {
        add(s);
    }
    add(d.snmp_descr.as_deref().unwrap_or(""));
    add(d.snmp_name.as_deref().unwrap_or(""));
    add(&d.label);
    add(d.name.as_deref().unwrap_or(""));
    for (n, _) in &d.names {
        add(n);
    }
    add(d.vendor.as_deref().unwrap_or(""));
    for p in &d.ports {
        if let Some(detail) = &p.detail {
            add(detail);
        }
    }
    text.push(' ');
    text
}

fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect()
}

/// The user's choice if there is one, else the guess.
pub fn device_type(d: &KnownDevice) -> DeviceType {
    if d.is_self {
        return DeviceType::ThisPc;
    }
    d.user_kind
        .as_deref()
        .and_then(DeviceType::from_code)
        .filter(|t| *t != DeviceType::ThisPc)
        .unwrap_or_else(|| guess(d).0)
}

/// A guess at what a device is, with the reason in a few plain words.
pub fn guess(d: &KnownDevice) -> (DeviceType, String) {
    if d.is_self {
        return (DeviceType::ThisPc, "This is the PC WireForge runs on".into());
    }
    if d.is_gateway {
        return (
            DeviceType::Router,
            "It is the gateway: your PC sends internet traffic through it".into(),
        );
    }
    let text = haystack(d);
    let w = words(&text);
    let has = |list: &[&'static str]| list.iter().find(|k| text.contains(**k)).copied();
    let word = |list: &[&'static str]| list.iter().find(|k| w.contains(*k)).copied();
    let port = |list: &[u16]| list.iter().find(|p| d.ports.iter().any(|o| o.port == **p)).copied();

    // 1. Clear announcements and descriptions.
    if let Some(k) = has(&[
        "printer",
        "_ipp",
        "_pdl-datastream",
        "_printer",
        "laserjet",
        "officejet",
        "deskjet",
        "inkjet",
        "printdevicetype",
        "scandevicetype",
    ])
    .or_else(|| word(&["mfp", "print"]))
    {
        return (DeviceType::Printer, format!("It describes itself as a printer (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "networkvideotransmitter",
        "ipcam",
        "ip camera",
        "webcam",
        "doorbell",
        "hikvision",
        "dahua",
        "reolink",
        "axis communications",
        "amcrest",
        "foscam",
    ])
    .or_else(|| word(&["camera", "nvr", "dvr", "cam"]))
    {
        return (DeviceType::Camera, format!("Its name or maker points to a camera (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "synology",
        "qnap",
        "diskstation",
        "readynas",
        "truenas",
        "freenas",
        "unraid",
        "_afpovertcp",
        "mycloud",
        "terramaster",
        "asustor",
    ])
    .or_else(|| word(&["nas", "storage"]))
    {
        return (
            DeviceType::Nas,
            format!("Its name or maker points to network storage (\"{k}\")"),
        );
    }
    // Every recent Mac also offers AirPlay, which alone would make it a TV.
    if let Some(k) = has(&["macbook", "imac", "mac mini", "mac-mini", "mac studio", "mac-studio"]) {
        return (DeviceType::Computer, format!("Its name points to a computer (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "mediarenderer",
        "_googlecast",
        "chromecast",
        "airplay",
        "_raop",
        "_dial",
        "dial-multiscreen",
        "roku",
        "bravia",
        "smarttv",
        "smart tv",
        "television",
        "webos",
        "tizen",
        "firetv",
        "fire tv",
        "apple tv",
        "appletv",
        "_spotify-connect",
        "sonos",
        "speaker",
        "soundbar",
    ])
    .or_else(|| word(&["tv", "cast"]))
    {
        return (
            DeviceType::Tv,
            format!("It offers TV, casting or speaker services (\"{k}\")"),
        );
    }
    if let Some(k) = has(&[
        "internetgatewaydevice",
        "wanipconnection",
        "accesspoint",
        "access point",
        "router",
        "gateway",
        "mikrotik",
        "routeros",
        "openwrt",
        "dd-wrt",
        "ubiquiti",
        "unifi",
        "tp-link deco",
        "eero",
        "fritz!box",
        "fritzbox",
    ])
    .or_else(|| word(&["ap", "mesh", "repeater", "extender"]))
    {
        return (DeviceType::Router, format!("It describes itself as network equipment (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "iphone",
        "ipad",
        "android",
        "galaxy",
        "pixel",
        "tablet",
        "phone",
        "mobile",
        "_apple-mobdev",
        "_companion-link",
    ]) {
        return (DeviceType::Phone, format!("Its name points to a phone or tablet (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "espressif",
        "tuya",
        "shelly",
        "sonoff",
        "itead",
        "philips lighting",
        "signify",
        "hue bridge",
        "_hue",
        "_hap",
        "homekit",
        "nest labs",
        "ecobee",
        "wemo",
        "lifx",
        "_matter",
        "_mqtt",
        "tasmota",
        "home assistant",
        "_home-assistant",
        "thermostat",
        "smart plug",
        "smartplug",
        "bulb",
        "vacuum",
        "roborock",
    ])
    .or_else(|| word(&["plug", "light", "lamp", "sensor", "iot", "hub"]))
    {
        return (DeviceType::Iot, format!("Its name or maker points to a smart home device (\"{k}\")"));
    }
    if let Some(k) = has(&[
        "laptop",
        "desktop",
        "notebook",
        "workstation",
        "macbook",
        "imac",
        "mac mini",
        "thinkpad",
        "windows",
        "pub:computer",
        "wsd:computer",
        "_workstation",
        "_smb",
        "_rdp",
        "_ssh",
    ])
    .or_else(|| word(&["pc"]))
    {
        return (DeviceType::Computer, format!("Its name or services point to a computer (\"{k}\")"));
    }

    // 2. Open ports.
    if let Some(p) = port(&[9100, 631, 515]) {
        return (DeviceType::Printer, format!("Port {p} (printing) is open"));
    }
    if let Some(p) = port(&[554]) {
        return (DeviceType::Camera, format!("Port {p} (video stream) is open"));
    }
    if let Some(p) = port(&[8009, 8008]) {
        return (DeviceType::Tv, format!("Port {p} (casting) is open"));
    }
    if let Some(p) = port(&[62078]) {
        return (DeviceType::Phone, format!("Port {p} (Apple device sync) is open"));
    }
    if let Some(p) = port(&[1883]) {
        return (DeviceType::Iot, format!("Port {p} (smart home messaging) is open"));
    }
    if let Some(p) = port(&[3389]) {
        return (DeviceType::Computer, format!("Port {p} (Remote Desktop) is open"));
    }
    if port(&[5000]).is_some() && port(&[445, 139]).is_some() {
        return (
            DeviceType::Nas,
            "It shares files and has a management page on port 5000".into(),
        );
    }
    if let Some(p) = port(&[445, 139]) {
        return (DeviceType::Computer, format!("Port {p} (file sharing) is open"));
    }
    if d.name_source.as_deref() == Some("NetBIOS") || d.names.iter().any(|(_, s)| s == "NetBIOS") {
        return (
            DeviceType::Computer,
            "It answered a Windows name query (NetBIOS)".into(),
        );
    }
    if port(&[53]).is_some() && port(&[80, 443]).is_some() {
        return (
            DeviceType::Router,
            "It answers name lookups and has a web page, like a router".into(),
        );
    }

    // 3. Weak signals.
    if d.random_mac {
        return (
            DeviceType::Phone,
            "It uses a private (randomised) address, as phones and tablets do".into(),
        );
    }
    (DeviceType::Generic, "Not enough information to tell".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::OpenPort;

    fn dev() -> KnownDevice {
        KnownDevice {
            mac: "00:00:5E:00:53:01".into(),
            last_ip: "192.0.2.10".into(),
            online: true,
            ..Default::default()
        }
    }

    fn with(f: impl Fn(&mut KnownDevice)) -> DeviceType {
        let mut d = dev();
        f(&mut d);
        guess(&d).0
    }

    fn ports(list: &[u16]) -> Vec<OpenPort> {
        list.iter()
            .map(|p| OpenPort {
                port: *p,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn roles_win() {
        assert_eq!(with(|d| d.is_self = true), DeviceType::ThisPc);
        assert_eq!(with(|d| d.is_gateway = true), DeviceType::Router);
        assert_eq!(
            with(|d| {
                d.is_self = true;
                d.is_gateway = true;
            }),
            DeviceType::ThisPc
        );
        assert_eq!(guess(&dev()).0, DeviceType::Generic);
        assert!(guess(&dev()).1.contains("Not enough"));
    }

    #[test]
    fn a_mac_is_a_computer_although_it_offers_airplay() {
        let mac = |name: &str| {
            with(|d| {
                d.name = Some(name.into());
                d.services = vec!["_airplay".into(), "_raop".into()];
                d.kind_hint = Some("AirPlay device".into());
            })
        };
        assert_eq!(mac("Maple-MacBook-Pro"), DeviceType::Computer);
        assert_eq!(mac("Maple-iMac"), DeviceType::Computer);
        assert_eq!(mac("Living-Room"), DeviceType::Tv);
    }

    #[test]
    fn announcements() {
        assert_eq!(with(|d| d.services = vec!["_ipp._tcp".into()]), DeviceType::Printer);
        assert_eq!(
            with(|d| d.services = vec!["wsd:PrintDeviceType".into()]),
            DeviceType::Printer
        );
        assert_eq!(
            with(|d| d.services = vec!["wsd:NetworkVideoTransmitter".into()]),
            DeviceType::Camera
        );
        assert_eq!(
            with(|d| d.kind_hint = Some("MediaRenderer".into())),
            DeviceType::Tv
        );
        assert_eq!(
            with(|d| d.services = vec!["_googlecast._tcp".into()]),
            DeviceType::Tv
        );
        assert_eq!(
            with(|d| d.kind_hint = Some("InternetGatewayDevice".into())),
            DeviceType::Router
        );
        assert_eq!(
            with(|d| d.snmp_descr = Some("Linux DiskStation 4.4.302+".into())),
            DeviceType::Nas
        );
        assert_eq!(
            with(|d| d.snmp_descr = Some("RouterOS RB750Gr3".into())),
            DeviceType::Router
        );
        assert_eq!(
            with(|d| d.services = vec!["pub:Computer".into()]),
            DeviceType::Computer
        );
    }

    #[test]
    fn names_and_makers() {
        assert_eq!(with(|d| d.name = Some("sams-iPhone".into())), DeviceType::Phone);
        assert_eq!(with(|d| d.label = "Living-room TV".into()), DeviceType::Tv);
        assert_eq!(with(|d| d.name = Some("ALEX-LAPTOP".into())), DeviceType::Computer);
        assert_eq!(
            with(|d| d.vendor = Some("Espressif".into())),
            DeviceType::Iot
        );
        assert_eq!(
            with(|d| d.vendor = Some("Hikvision Digital".into())),
            DeviceType::Camera
        );
        assert_eq!(with(|d| d.vendor = Some("Synology".into())), DeviceType::Nas);
        assert_eq!(with(|d| d.name = Some("porch-cam".into())), DeviceType::Camera);
        // Whole words only: "tv" inside another word is no TV, "cam" inside "camel" no camera.
        assert_eq!(with(|d| d.name = Some("outvoice".into())), DeviceType::Generic);
        assert_eq!(with(|d| d.name = Some("camelot".into())), DeviceType::Generic);
        // The page title of a web interface counts.
        assert_eq!(
            with(|d| d.ports = vec![OpenPort {
                port: 80,
                service: "Web page".into(),
                detail: Some("Synology DiskStation".into()),
            }]),
            DeviceType::Nas
        );
    }

    #[test]
    fn ports_decide_when_nothing_else_does() {
        assert_eq!(with(|d| d.ports = ports(&[80, 9100])), DeviceType::Printer);
        assert_eq!(with(|d| d.ports = ports(&[554])), DeviceType::Camera);
        assert_eq!(with(|d| d.ports = ports(&[8008, 8009])), DeviceType::Tv);
        assert_eq!(with(|d| d.ports = ports(&[62078])), DeviceType::Phone);
        assert_eq!(with(|d| d.ports = ports(&[1883])), DeviceType::Iot);
        assert_eq!(with(|d| d.ports = ports(&[135, 445, 3389])), DeviceType::Computer);
        assert_eq!(with(|d| d.ports = ports(&[139, 445, 5000])), DeviceType::Nas);
        assert_eq!(with(|d| d.ports = ports(&[53, 80])), DeviceType::Router);
        let mut d = dev();
        d.ports = ports(&[9100]);
        assert_eq!(guess(&d).1, "Port 9100 (printing) is open");
        assert_eq!(with(|d| d.name_source = Some("NetBIOS".into())), DeviceType::Computer);
        assert_eq!(
            with(|d| d.names = vec![("BOX".into(), "NetBIOS".into())]),
            DeviceType::Computer
        );
        assert_eq!(with(|d| d.random_mac = true), DeviceType::Phone);
    }

    #[test]
    fn user_choice_overrides() {
        let mut d = dev();
        d.ports = ports(&[9100]);
        assert_eq!(device_type(&d), DeviceType::Printer);
        d.user_kind = Some("camera".into());
        assert_eq!(device_type(&d), DeviceType::Camera);
        d.user_kind = Some("nonsense".into());
        assert_eq!(device_type(&d), DeviceType::Printer);
        // "This PC" cannot be picked for another device, and this PC stays this PC.
        d.user_kind = Some("this-pc".into());
        assert_eq!(device_type(&d), DeviceType::Printer);
        d.is_self = true;
        d.user_kind = Some("tv".into());
        assert_eq!(device_type(&d), DeviceType::ThisPc);
    }

    #[test]
    fn codes_round_trip() {
        for t in DeviceType::ALL {
            assert_eq!(DeviceType::from_code(t.code()), Some(t));
            assert!(!t.word().is_empty() && !t.plural().is_empty());
        }
        assert_eq!(DeviceType::from_code(" TV "), Some(DeviceType::Tv));
        assert_eq!(DeviceType::from_code(""), None);
        assert!(!DeviceType::PICKABLE.contains(&DeviceType::ThisPc));
    }
}
