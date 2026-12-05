# Changelog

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
