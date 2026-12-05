//! Runs one device scan of the directly attached private subnet and prints
//! counts only: `cargo run -p wf-wifi --example devscan`.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use wf_wifi::devices;

fn main() {
    let Some(network) = devices::default_network() else {
        println!("no attached private network of at most 1,024 addresses: nothing to scan");
        return;
    };
    let mut options = devices::ScanOptions::for_network(&network, true);
    // Light probes: the short common-port list only. SNMP stays off.
    options.probe_ports = true;
    println!(
        "scanning a /{} network ({} addresses){}",
        options.subnet.prefix,
        options.subnet.hosts().len(),
        if network.wifi { " on Wi-Fi" } else { "" }
    );
    let cancel = AtomicBool::new(false);
    let calls = AtomicU32::new(0);
    let started = std::time::Instant::now();
    let phases = std::sync::Mutex::new(Vec::new());
    let result = devices::scan_with(&devices::RealNet, &options, &cancel, &|phase, _, _| {
        calls.fetch_add(1, Ordering::Relaxed);
        let mut seen = phases.lock().unwrap_or_else(|e| e.into_inner());
        if seen.last() != Some(&phase) {
            seen.push(phase);
        }
    });
    let seconds = started.elapsed().as_secs_f32();
    match result {
        Ok(found) => {
            let n = |test: &dyn Fn(&wf_wifi::FoundDevice) -> bool| {
                found.iter().filter(|d| test(d)).count()
            };
            let by = |source: &str| n(&|d| d.name_source.as_deref() == Some(source));
            println!(
                "{} devices in {seconds:.1} s ({} progress calls): {} with a MAC, {} with a vendor, {} with a random MAC, {} answering ping",
                found.len(),
                calls.load(Ordering::Relaxed),
                n(&|d| !d.mac.is_empty()),
                n(&|d| d.vendor.is_some()),
                n(&|d| d.random_mac),
                n(&|d| d.rtt_ms.is_some() && !d.is_self),
            );
            println!(
                "{} named: {} mDNS, {} NetBIOS, {} SSDP, {} DNS; {} with a kind hint; gateway found: {}; this PC listed: {}",
                n(&|d| d.name.is_some()),
                by("mDNS"),
                by("NetBIOS"),
                by("SSDP"),
                by("DNS"),
                n(&|d| d.kind_hint.is_some()),
                n(&|d| d.is_gateway),
                n(&|d| d.is_self),
            );
            println!(
                "network identified by its router's MAC (devices remembered per network): {}",
                !devices::network_of(&found).is_empty()
            );
            let ports: usize = found.iter().map(|d| d.ports.len()).sum();
            let kinds = |t: devices::DeviceType| {
                found
                    .iter()
                    .filter(|d| devices::kind::guess(&known(d)).0 == t)
                    .count()
            };
            println!(
                "phases {:?}; {} devices probed, {} with open ports ({ports} ports), {} with a page title or banner, {} with LLMNR names, {} with WS-Discovery or SSDP services",
                phases.lock().map(|p| p.clone()).unwrap_or_default(),
                n(&|d| d.probed),
                n(&|d| !d.ports.is_empty()),
                n(&|d| d.ports.iter().any(|p| p.detail.is_some())),
                n(&|d| d.names.iter().any(|(_, s)| s == "LLMNR")),
                n(&|d| !d.services.is_empty()),
            );
            println!(
                "type guesses: {} routers, {} computers, {} phones, {} printers, {} TVs, {} cameras, {} storage, {} smart home, {} other",
                kinds(devices::DeviceType::Router),
                kinds(devices::DeviceType::Computer),
                kinds(devices::DeviceType::Phone),
                kinds(devices::DeviceType::Printer),
                kinds(devices::DeviceType::Tv),
                kinds(devices::DeviceType::Camera),
                kinds(devices::DeviceType::Nas),
                kinds(devices::DeviceType::Iot),
                kinds(devices::DeviceType::Generic),
            );
        }
        Err(reason) => println!("scan refused or failed after {seconds:.1} s: {reason}"),
    }
}

fn known(d: &wf_wifi::FoundDevice) -> wf_wifi::KnownDevice {
    let mut book = devices::DeviceBook::default();
    book.merge(std::slice::from_ref(d), 0);
    book.devices.pop().unwrap_or_default()
}
