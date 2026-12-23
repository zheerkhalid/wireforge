# Changelog

## 1.2.4

### Fixed
- `WireForge.exe --version` prints the version. An unknown or incomplete option prints the help and exits with an error; before, it was ignored and the program opened.
- `--screenshot` works only together with `--demo`. Alone it read this PC and could save usage next to a copy that was running.
- **Channel suggestion:** on the band you are connected to, your own router no longer counts as interference, so you are not told to leave a channel that only you use.
- When a USB Wi-Fi adapter was unplugged, its last connection stayed on the Overview and Wi-Fi pages.
- "Public IP address" can be tried again after an error. Before, it needed a restart.
- The export of the live app list leaves speeds and totals empty when they are not counted (without administrator rights). It used to say 0 B.
- Macs were listed as TVs because they offer AirPlay.
- "This PC" said "1 modules" for one memory module and showed empty brackets for an update without a date.

## 1.2.3

### Fixed
- **Alerts and regular scans work while WireForge sits in the notification area.** With the window hidden (closed to the notification area, or started with Windows) nothing but the traffic counting ran: no new-app questions, no data allowance notices, no regular device scans and no alerts for watched devices until the window was opened again.
- Starting WireForge a second time (for example while it was hidden) ran two copies that overwrote each other's usage history, settings and device names. The second start now shows the window that is already there.
- A damaged settings, device, usage, speed-test or known-programs file was silently replaced by an empty one at the next save. It is kept as `.damaged` now, and WireForge says so.
- A new-app question that was not answered before WireForge closed was never asked again.
- A name, note or tag typed for a device was lost when another device or page was clicked, or the program was closed, before leaving the field.
- "Keep usage history for" applied the old choice until the next start, so days could be deleted after choosing "Forever".
- The icon in the notification area comes back after Windows Explorer restarts, and when it could not be added right at sign-in.
- When several notifications arrived at once, only the last one was shown.
- Revealed Wi-Fi passwords are hidden again when the window is closed to the notification area.
- "Renew lease" asked for no new address when giving up the old one reported an error, for example because one adapter had no cable. That could leave the PC without a connection.
- "End process" checks that the process ID still belongs to the program you were shown.
- WireForge says so when a firewall change made as administrator could not be written to the journal (which Undo needs).

## 1.2.2

### Changed
- Updated dependencies: security fixes (serde_json, url) and replacements for yanked crates (serde, serde_derive, serde_core, pin-project-lite, owned_ttf_parser). No change in how the app works.

## 1.2.1

### Fixed
- **Devices are remembered per network.** Regular scans on another network (a café, the office) no longer mark every device at home as offline, send "device offline" alerts for watched home devices, or report every device of the new network as new. The first scan of any network reports nobody as new, a device that travels with you is no longer logged as an address change, and the history chart counts the scanned network only. Device lists from 1.2.0 are attached to their network the first time its router is seen.
- A scan that finds nobody but this PC (for example just after waking from sleep, before Wi-Fi is back) no longer counts as a missed scan for every device.
- A phone that switches to a new private (random) MAC address, and announces the same name, keeps its entry, your name, notes and watch mark instead of showing up as a new device.
- Web page titles and server greetings are cut at the stated length (the space between words was not counted).

### Tests
- Fuzz-style tests for every reply parser (DNS/mDNS, LLMNR, NetBIOS, SSDP, WS-Discovery, SNMP, HTTP titles and banners) and for typed address ranges: random bytes, shaped noise and mutated real replies never panic or stall.

## 1.2.0

### Added
- **Devices: a full inventory of your network.** A scan now also checks a short list of 22 common ports on each device it finds, reads the title of a device's web page or the greeting of an SSH or FTP server, and asks for names in more ways (LLMNR and WS-Discovery, next to mDNS, NetBIOS, SSDP/UPnP and DNS).
- **Custom ranges:** scan other private networks you type, such as `192.168.1.0/24` or `10.0.0.20-60` (up to 1,024 addresses). Public addresses are refused.
- **Device types:** each device is shown as a router, computer, phone or tablet, printer, TV or media player, camera, network storage, smart-home device or other, with an icon and the reason for the guess. You can pick the right type yourself.
- **Device details panel:** every name the device gave and where it came from, its open ports in plain words, SNMP data, your own name, notes and tags, and buttons to open its web page, Remote Desktop or shared folders, ping it, trace the route, wake it up (Wake-on-LAN), copy its details or forget it.
- **Network map:** the internet, your router and every device grouped by type. Click a device to open its details.
- **History:** who joined, went offline, came back or changed address, and a chart of how many devices were online per scan.
- **Watched devices:** get a Windows notification when a device you watch stops answering, and when it comes back.
- **Regular scans** every 5, 10, 15, 30 or 60 minutes.
- **Filters** by type and tag, a Watched filter, and search that also looks in notes, tags and services.
- **SNMP (optional, off by default):** read a device's name and description with a community string you enter. It is stored encrypted for your Windows account and only ever reads.
- **This PC:** a read-only inventory of this computer: maker, model, serial number, firmware, Windows edition and build, processor, memory modules, graphics, disks and free space, network adapters, installed updates and every installed program with its version, searchable.
- **Export** of the device list, the history and the This PC inventory to CSV, HTML or JSON.
- Kurdish and Arabic device names, notes and tags are shown with properly joined letters.

### Changed
- The Settings page has an alert switch for watched devices, and the privacy notes describe the new probes.
