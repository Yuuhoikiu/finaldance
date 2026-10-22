<div align="center">

# FinalDance

![ESP32-C5 Wifi](https://img.shields.io/badge/ESP32--C5-WiFi-blue.svg) ![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) ![Platform](https://img.shields.io/badge/Platform-ESP--IDF-red.svg) ![GitHub issues](https://img.shields.io/github/issues/Yuuhoikiu/finaldance) ![GitHub stars](https://img.shields.io/github/stars/Yuuhoikiu/finaldance?style=social) ![GitHub forks](https://img.shields.io/github/forks/Yuuhoikiu/finaldance?style=social)

</div>

<p align="center">
  <i>An advanced WiFi scanning and packet sniffing toolkit for the ESP32-C5, featuring a cyberpunk-inspired web interface.</i>
</p>

## 📡 Overview

FinalDance transforms your ESP32-C5 device into a powerful WiFi analysis toolkit. With an intuitive web interface designed with a cyberpunk aesthetic, it provides real-time network scanning and packet sniffing capabilities in a portable form factor.

Designed for network administrators, security researchers, and IoT developers, this toolkit offers valuable insights into your wireless environment.

## ✨ Features

- **Radar Scan**: Scan and analyze WiFi networks in your vicinity
  - Detect hidden networks
  - View detailed information (SSID, MAC address, signal strength, channel, security)
  - Identify WiFi spectrum usage

- **Packet Sniffer**: Capture and analyze WiFi packets
  - Monitor traffic across all channels or focus on specific ones
  - Filter packets by type (management frames, data frames, control frames)
  - Real-time packet capture and display in table format

- **Command Deck**: System dashboard with device information
  - Display runtime statistics
  - System status monitoring

- **Responsive Web Interface**:
  - Access all features through any device with a web browser
  - Cyberpunk-themed UI with visual effects
  - Mobile-friendly layout

## 🛠️ Hardware Requirements

- ESP32-C5 based development board (all variants supported)
- USB-C cable for power and programming
- Power supply (battery or USB power)

### 🔄 Supported Boards

This project is designed to work with any ESP32-C5 based board:

- **ESP32-C5-DevKitC-1** (official Espressif development board)
- **ESP32-C5-MINI-1** modules and development boards
- **Generic ESP32-C5** boards from various manufacturers

A board configuration system is included to support the different GPIO mappings across various ESP32-C5 boards.

## 📦 Installation

### Prerequisites

- [ESP-IDF](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c5/get-started/index.html) (Espressif IoT Development Framework)
- Git

### Build and Flash

1. Clone the repository:
   ```bash
   git clone https://github.com/Yuuhoikiu/finaldance
   cd finaldance/FinalDance
   ```

2. Configure, build and flash:
   ```bash
   idf.py --preview set-target esp32c5
   idf.py menuconfig  # Optional: Configure WiFi credentials and other parameters
   idf.py build
   idf.py -p [PORT] flash
   ```

3. Monitor the device output:
   ```bash
   idf.py -p [PORT] monitor
   ```

### 🔧 Adapting for Your ESP32-C5 Board

If you're using a different ESP32-C5 board than the default ESP32-C5-DevKitC:

1. Edit the `main/board_config.h` file to match your board's specifications:
   - Set the appropriate board define (`BOARD_ESP32_C5_DEVKITC` or `BOARD_ESP32_C5_GENERIC`)
   - Adjust GPIO pin assignments if they differ from the defaults
   - Configure WiFi parameters as needed

2. Common adjustments needed:
   - External/internal antenna selection
   - Regional WiFi settings

## 🚀 Usage

1. Power on your ESP32-C5 device
2. Connect to the "FinalDance" WiFi network (default password: "finaldance")
3. Navigate to `http://192.168.4.1` in your web browser
4. Access the different tools through the side navigation menu:
   - **Command Deck**: View system information
   - **Radar Scan**: Scan for WiFi networks
   - **Packet Sniffer**: Capture and analyze WiFi packets
   - **System Config**: Configure device settings

### WiFi Scanning

- Click the "Scan For Networks" button to initiate a scan
- View detected networks in the table, including hidden networks
- Results show SSID, BSSID, band, channel, signal strength, and security details

### Packet Sniffing

1. Select the desired channel (1-13 or all channels)
2. Choose a filter type (all packets, management frames, data frames, etc.)
3. Click "Start Sniffing" to begin capturing packets
4. View captured packets in the table display
5. Use "Clear Log" to reset the packet display
6. Click "Stop Sniffing" when finished

## 📊 Project Structure

```
FinalDance/
├── main/
│   ├── CMakeLists.txt     # Project configuration
│   ├── main.c             # Application entry point
│   ├── menu.c             # Console menu system
│   ├── web_server.c       # Web interface and API endpoints
│   ├── wifi_init.c        # WiFi initialization and configuration
│   ├── wifi_sniffer.c     # Packet sniffing implementation
│   ├── board_config.h     # Hardware-specific board configuration
│   └── headers (.h files) # Component headers
├── CMakeLists.txt         # Project configuration
└── README.md              # Project documentation
```

## 🔒 Security Notice

This tool is intended for:
- Network debugging
- Educational purposes
- Security research on your own networks

Always respect privacy and adhere to local regulations when using WiFi monitoring tools. Unauthorized network access may be illegal in your jurisdiction.

## 🤝 Contributions

Contributions are welcome! Please feel free to submit a Pull Request.

## 📜 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🔧 Created By

Developed by [Yuuhoikiu](https://github.com/Yuuhoikiu)

---

<p align="center">
  <i>FinalDance - Explore. Analyze. Understand.</i>
</p>
