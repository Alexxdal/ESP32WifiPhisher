# WifiPhisher for ESP32

[![GitHub](https://img.shields.io/badge/GitHub-Repository-blue)](https://github.com/Alexxdal/WifiPhisher)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Framework](https://img.shields.io/badge/framework-ESP--IDF-red)](https://docs.espressif.com/projects/esp-idf/)
[![Build](https://img.shields.io/badge/build-PlatformIO-orange)](https://platformio.org/)

**ESP32WifiPhisher** turns an ESP32 into a headless WiFi, BLE, and network penetration-testing platform, driven entirely from a browser-based web UI. Beyond classic phishing (Evil Twin and Karma attacks with multiple captive-portal scenarios), it provides live packet sniffing, airodump-style reconnaissance, a 15-mode deauthentication/DoS arsenal (from legacy deauth to WPA3 SAE flooding, PMF/802.11w downgrade, and CSA spoofing), WPA handshake and PMKID capture with PCAP export, BLE scanning and advertisement spam, subnet host discovery, and a built-in port scanner — letting security researchers assess the resilience of Wi-Fi networks and connected devices in authorized engagements.

It runs across the ESP32 family (ESP32/S2/S3/C3/C5/C6 and the M5 Cardputer), supports 2.4 GHz and 5 GHz operation, an optional USB Wi-Fi dongle, and a multilingual interface. The project is built with **PlatformIO** on top of the **ESP-IDF framework**, and can be installed in seconds from the browser-based web flasher.

> **Legal notice:** this tool is intended strictly for educational purposes and authorized security testing. See the [Disclaimer](#disclaimer) section before use.

## Table of Contents

- [Features](#features)
- [Supported Hardware](#supported-hardware)
- [Requirements](#requirements)
- [Getting Started](#getting-started)
  - [Option A: Flash the Prebuilt Firmware](#option-a-flash-the-prebuilt-firmware-recommended)
  - [Option B: Build from Source](#option-b-build-from-source)
  - [Monitor Logs](#monitor-logs)
- [Usage](#usage)
- [Screenshots](#screenshots)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Further Reading](#further-reading)
- [License](#license)
- [Disclaimer](#disclaimer)

## Features

### Reconnaissance

- **Wi-Fi Packet Sniffer & Live Analyzer** — Promiscuous-mode capture with automatic channel hopping and a real-time packet analyzer streamed to the web UI, tracking nearby access points and clients (RSSI, packet/byte counters).
- **Host Discovery (Subnet Scan)** — ARP sweep of the subnet the device is connected to, listing every live host's IP address, MAC address, and hostname (when a local DNS server is reachable).
- **Port Scanner** — Probe a target host's ports using TCP Connect or TCP SYN (stealth) scanning, with presets for the top 20/50 ports, common IoT ports, or a custom port list.

### Attacks

- **Evil Twin Attack** — Create a rogue access point (AP) that mimics the target network to trick clients into connecting to it.
- **Karma Attack** — Automatically detect devices probing for known networks and send spoofed responses to lure them onto the rogue AP.
- **Deauther & Advanced Attacks** — 15 disconnection techniques ranging from classic deauth/disassociation frames to authentication/association floods, CSA channel-switch spoofing, EAPOL-Logoff and EAPOL-Start manipulation, EAP-Failure injection, WPA3 SAE-flood, PMF downgrade pressure, and beacon spam.
- **Aircrack** — Capture a client's WPA/WPA2/WPA3 4-way handshake or PMKID and verify a candidate password against it, entirely on-device.

### Phishing & Data Capture

- **Multiple Phishing Scenarios** — Serve an OS-native captive-portal login prompt, a fake router firmware-update page, a fake plugin/software-update page, a fake OAuth/social login page, or an ISP-branded login page auto-matched from the target SSID.
- **Captured Credentials Log** — Every submitted phishing form is saved on-device and can be reviewed or exported from the admin dashboard.
- **Handshake / PMKID Export** — Download any captured handshake (or PMKID-only capture) as a ready-to-use `.pcap` file, compatible with aircrack-ng and hashcat, directly from the web UI.

### Bluetooth (BLE)

- **BLE Sniffer & Device Identification** — Passive BLE advertisement scanner with vendor/OUI resolution, device classification (AirTag, Flipper, trackers, wearables), packet counters, and RSSI/MAC/name display filters.
- **BLE Spam Attack** — Broadcast forged pairing advertisements targeting Apple, Samsung, Google Fast Pair, Microsoft Swift Pair, or randomized multi-vendor ecosystems.

### USB / HID (ESP32-S2, ESP32-S3 & Cardputer)

- **BadUSB Payloads (DuckyScript)** — Execute DuckyScript keystroke injection payloads over native USB-OTG (TinyUSB) with selectable IT/US keyboard layouts, 12 built-in prank and utility presets, `.txt`/`.ducky` file upload from the browser, and persistent script storage on SPIFFS (`/spiffs/badusb/`).
- **Live HID Control** — Real-time remote keyboard and mouse over WebSocket: smartphone-style virtual keyboard (with modifier bar and fullscreen mode), physical PC keyboard forwarding, and a virtual touchpad supporting drag-to-move, double-tap left click, two-finger scroll, and mouse wheel.

### Quality of Life

- **Target Whitelist (Fixed & Temp)** — Protect up to 10 persistent (NVS) and 10 temporary (RAM) MAC/BSSID, SSID, or Hostname entries from attacks.
- **Hidden Management AP & Auto USB Role** — Option to hide the management AP SSID; on USB-OTG chips, the firmware probes for an RTL8188EU Wi-Fi dongle on boot and cleanly tears down the USB Host stack to enable USB HID if none is attached.
- **Persistent Configuration** — AP SSID/password/channel/TX rate and the last-used Wi-Fi credentials are stored in flash and restored after reboot.
- **Multi-language Web UI** — Admin dashboard and captive portal available in Italian, English, French, German, Spanish, Russian, and Chinese.

## Supported Hardware

The firmware is built per-target with PlatformIO. Pick the environment that matches your board:

| PlatformIO environment | Board / chip                 | USB-OTG (Wi-Fi Dongle / HID) |
|------------------------|------------------------------|------------------------------|
| `esp32`                | ESP32 (esp32dev)             | No                           |
| `esp32s2`              | ESP32-S2                     | Yes                          |
| `esp32s3`              | ESP32-S3                     | Yes                          |
| `esp32c3`              | ESP32-C3                     | No                           |
| `esp32c5`              | ESP32-C5                     | No                           |
| `esp32c6`              | ESP32-C6                     | No                           |
| `cardputer`            | M5Stack Cardputer (ESP32-S3) | Yes                          |


## Requirements

### Software

- **PlatformIO** — integrated into your IDE (e.g. Visual Studio Code). [Install PlatformIO](https://platformio.org/install).
- **ESP-IDF Framework** — required to build and flash the firmware; PlatformIO configures this automatically as part of the project environment.

### Hardware

- One of the [supported ESP32 boards](#supported-hardware) above.
- A USB cable for flashing and serial monitoring.

## Getting Started

### Option A: Flash the Prebuilt Firmware (Recommended)

The fastest way to get started: use the [Online Flasher](https://espwifiphisher.alexxdal.com/) to flash your device directly from the browser — no build tools required.

### Option B: Build from Source

1. **Clone the repository**

   ```bash
   git clone https://github.com/Alexxdal/ESP32WifiPhisher.git
   cd WifiPhisher
   ```

2. **Build and upload**

   Open the project in Visual Studio Code and make sure PlatformIO is correctly set up.

   1. Select your target environment (e.g. `esp32s3`) from the PlatformIO toolbar.
   2. Connect your ESP32 board to your computer via USB.
   3. Click **General->Upload**.
   4. Click **Platform->Upload Filesystem Image**

### Monitor Logs

To debug or monitor the ESP32's serial output:

```bash
pio device monitor
```

Press `Ctrl+C` to stop the monitor.

## Usage

1. **Access the web interface**
   1. Connect to the ESP32's rogue AP (default SSID: `MagicWifi`, password: `MagicWifi1234`).
   2. Open a browser and go to `http://192.168.4.1/admin.html`.

2. **Configure the attack**
   1. Select the target Wi-Fi network to impersonate.
   2. Choose a phishing scenario: OS-native captive portal, fake firmware update, fake plugin update, fake OAuth login, or the auto-matched ISP-branded login page.

3. **Run the attack**

   Once configured, the ESP32 executes the Evil Twin attack and serves the phishing page.

## Screenshots

| | |
|---|---|
| **Status Overview**<br>![Status Overview](./screenshots/dashboard_page.png) | **Packet Analyzer**<br>![Packet Analyzer](./screenshots/sniffer_page.png) |
| **Scan**<br>![Scan](./screenshots/scan_page.png) | **Evil Twin Attack**<br>![Evil Twin Attack](./screenshots/elivtwin_page_new.png) |
| **Karma Attack**<br>![Karma Attack](./screenshots/karmaattack_page.png) | **Deauther**<br>![Deauther](./screenshots/deauther_page.png) |
| **Example Phishing Page**<br>![Phishing Page Example](./screenshots/phishing_page_example.png) | |

## Roadmap

Ideas being considered for future releases:

- **Complete the Port Scanner** — implement the FIN, NULL, XMAS, ACK, and UDP scan methods already selectable in the UI (currently only TCP Connect and TCP SYN are functional).
- **Session Reports** — export a single JSON/PDF summary of a test session (discovered hosts, open ports, captured handshakes, harvested credentials) instead of pulling each result separately.
- **Customizable Phishing Templates** — allow uploading a custom logo/template from the web UI instead of relying only on the built-in ISP-branded pages.

## Contributing

Contributions are welcome! Feel free to open an issue or a pull request to improve phishing scenarios, optimize performance, add support for new hardware, or add new features.

## Further Reading

Background research that informed this project:

- Schepers, D., Ranganathan, A., & Vanhoef, M. (2022). [*On the Robustness of Wi-Fi Deauthentication Countermeasures*](./doc/wisec2022.pdf). WiSec '22.
- Cayre, R., Cauquil, D., & Francillon, A. (2023). [*ESPwn32: Hacking with ESP32 System-on-Chips*](./doc/woot23-paper22.pdf). WOOT '23.

## License

This project is licensed under the [MIT License](./LICENSE).

## Disclaimer

This tool is intended strictly for educational purposes and ethical hacking in controlled environments. Unauthorized use of WifiPhisher for malicious purposes is illegal and punishable by law. Always ensure you have explicit permission before conducting any testing.
