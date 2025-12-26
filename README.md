# SDN Intrusion Detection & Prevention System (IDS/IPS)

🛡️ **Real-time Network Security using Software-Defined Networking**

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Ryu](https://img.shields.io/badge/Ryu-SDN_Framework-green.svg)](https://ryu-sdn.org/)
[![Mininet](https://img.shields.io/badge/Mininet-Network_Emulator-orange.svg)](http://mininet.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Attack Detection Capabilities](#attack-detection-capabilities)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Configuration](#configuration)
- [How It Works](#how-it-works)
- [Demo Output](#demo-output)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)
- [Acknowledgments](#acknowledgments)

---

## 🎯 Overview

This project implements a **Software-Defined Networking (SDN) based Intrusion Detection and Prevention System (IDS/IPS)** using the Ryu controller framework and Mininet network emulator. It demonstrates real-time detection and mitigation of common network attacks through intelligent traffic analysis and automated response mechanisms.

The system monitors network traffic patterns, identifies malicious behavior, and automatically blocks attackers while maintaining legitimate network communications.

---

## ✨ Features

### 🔍 **Multi-Attack Detection**
- **ICMP Flood Detection** - Identifies excessive ping requests
- **UDP Flood Detection** - Detects UDP-based denial of service attacks
- **TCP SYN Flood Detection** - Recognizes SYN flooding attempts
- **Port Scan Detection** - Identifies reconnaissance activities

### 🛡️ **Automated Response**
- Real-time IP blocking with configurable timeout
- Automatic flow rule installation for threat mitigation
- Temporary blocking (default: 5 minutes) with auto-unblock
- Legitimate traffic preservation

### 📊 **Dual Detection Mechanisms**
- **Primary**: PacketIn counter analysis for immediate detection
- **Backup**: Flow statistics monitoring for comprehensive coverage

### 🎨 **Rich User Interface**
- Color-coded terminal output for easy monitoring
- Real-time attack alerts and statistics
- Separate controller monitoring window
- Comprehensive traffic analysis reports

### 🚀 **Fully Automated Demo**
- One-command execution of complete attack simulation
- Automatic topology creation and configuration
- Sequential attack demonstrations
- Post-attack verification testing

---

## 🏗️ Architecture
```
┌─────────────────────────────────────────────────────────────┐
│                    SDN Controller (Ryu)                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │   Traffic    │  │   Attack     │  │  Response    │     │
│  │  Monitoring  │─▶│  Detection   │─▶│  Module      │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└────────────────────────┬────────────────────────────────────┘
                         │ OpenFlow Protocol
                         │
        ┌────────────────┴────────────────┐
        │                                  │
    ┌───▼───┐        ┌────────┐      ┌───▼───┐
    │  S1   │────────│   S2   │──────│  S3   │
    └───┬───┘        └───┬────┘      └───┬───┘
        │                │               │
    ┌───┴───┐        ┌───┴───┐      ┌───┴───┐
    │Attacker│       │Attacker│     │Victim │
    │ Hosts  │       │ Hosts  │     │ Hosts │
    └────────┘       └────────┘     └───────┘
```

### Network Topology
```
                s1 ──────── s2 ──────── s3
    attacker1 ──┤            │            ├── victim1
    attacker2 ──┤            │            └── victim2
    attacker3 ───────────────┤
    attacker4 ───────────────┤
```

---

## 🎯 Attack Detection Capabilities

### Detection Thresholds

| Attack Type | Threshold | Detection Method |
|-------------|-----------|------------------|
| **TCP SYN Flood** | 30 packets/sec | SYN flag analysis |
| **UDP Flood** | 50 packets/sec | UDP packet counting |
| **ICMP Flood** | 50 packets/sec | ICMP Echo Request tracking |
| **Port Scan** | 10 unique ports/sec | Port diversity analysis |
| **High Traffic** | 100 packets/sec | Total packet rate |

### Detection Features
- ✅ Protocol-specific traffic analysis
- ✅ Rate-based anomaly detection
- ✅ Port scanning pattern recognition
- ✅ Legitimate traffic differentiation (ICMP replies excluded)
- ✅ Multi-source attack correlation

---

## 📦 Prerequisites

### System Requirements
- **OS**: Linux (Ubuntu 18.04+ recommended)
- **RAM**: Minimum 2GB
- **Python**: 3.8 or higher
- **Root Access**: Required for Mininet and raw socket operations

### Required Software
```bash
# Core dependencies
- Python 3.8+
- Ryu SDN Framework
- Mininet Network Emulator
- Open vSwitch
- xterm (for separate controller window)
```

---

## 🔧 Installation

### 1. Update System Packages
```bash
sudo apt update && sudo apt upgrade -y
```

### 2. Install Mininet
```bash
sudo apt install mininet openvswitch-switch openvswitch-testcontroller -y
```

### 3. Install Python Dependencies
```bash
sudo apt install python3-pip python3-dev -y
```

### 4. Install Ryu SDN Framework
```bash
sudo pip3 install ryu
```

### 5. Install Additional Tools
```bash
sudo apt install xterm -y
```

### 6. Clone the Repository
```bash
git clone https://github.com/TarekElbaik/SDN_Intrusion_Detection
cd SDN_Intrusion_Detection
```

### 7. Verify Installation
```bash
# Test Mininet
sudo mn --test pingall

# Test Ryu
ryu-manager --version

# Test Python
python3 --version
```

---

## 🚀 Quick Start

### Automated Demo (Recommended)

Run the complete demonstration with a single command:
```bash
sudo python3 run_automated_demo.py
```

**What happens:**
1. Controller opens in a separate xterm window
2. Network topology is created automatically
3. Four different attacks are executed sequentially
4. Detection and blocking are demonstrated in real-time
5. Post-attack verification confirms blocking effectiveness

### Watch the Controller Window!
The xterm window displays real-time attack detection, statistics, and blocking actions.

---

## 📖 Usage

### Manual Setup (Advanced Users)

#### Step 1: Start the Controller

In **Terminal 1**:
```bash
ryu-manager controllers/sdn_controller_final.py
```

#### Step 2: Start the Network

In **Terminal 2**:
```bash
sudo python3 topologies/topo_simple.py
```

#### Step 3: Run Attacks Manually

In the Mininet CLI:
```bash
# ICMP Flood Attack
mininet> attacker1 python3 attacks/attack_tools.py icmp 10.0.0.10

# UDP Flood Attack
mininet> attacker2 python3 attacks/attack_tools.py udp 10.0.0.10

# TCP SYN Flood Attack
mininet> attacker3 python3 attacks/attack_tools.py syn 10.0.0.20

# Port Scan Attack
mininet> attacker4 python3 attacks/attack_tools.py scan 10.0.0.20
```

#### Step 4: Verify Blocking
```bash
# Test if attacker is blocked
mininet> attacker1 ping -c 3 10.0.0.10

# Test legitimate traffic
mininet> victim1 ping -c 3 victim2
```

---

## 📂 Project Structure
```
sdn-ids-ips/
│
├── controllers/
│   └── sdn_controller_final.py    # Main SDN controller with IDS/IPS logic
│
├── attacks/
│   └── attack_tools.py             # Attack generation utilities
│
├── topologies/
│   └── topo_simple.py              # Mininet topology definition
│
├── run_automated_demo.py           # Fully automated demo script
│
├── README.md                       # This file
├── LICENSE                         # License information
└── requirements.txt                # Python dependencies
```

### File Descriptions

#### `sdn_controller_final.py`
The core SDN controller implementing:
- OpenFlow switch management
- Packet inspection and analysis
- Attack detection algorithms
- Automated blocking mechanisms
- Statistics collection and reporting

#### `attack_tools.py`
Lightweight attack generation tool supporting:
- ICMP flood generation
- UDP flood attacks
- TCP SYN flood simulation
- Port scanning operations
- No external dependencies (pure Python + sockets)

#### `topo_simple.py`
Defines the network topology:
- 3 OpenFlow switches (s1, s2, s3)
- 4 attacker hosts
- 2 victim hosts
- Linear topology (no loops for easier debugging)

#### `run_automated_demo.py`
Orchestrates the complete demonstration:
- Dependency checking
- Controller launch in separate window
- Network creation and initialization
- Automated attack sequence execution
- Verification and cleanup

---

## ⚙️ Configuration

### Adjusting Detection Thresholds

Edit `controllers/sdn_controller_final.py`:
```python
self.THRESHOLDS = {
    'tcp_syn_pps': 30,        # SYN packets per second
    'udp_pps': 50,            # UDP packets per second
    'icmp_pps': 50,           # ICMP packets per second
    'port_scan_ports': 10,    # Different ports accessed per second
    'total_pps': 100,         # Total packets per second
}

self.CHECK_INTERVAL = 2  # Detection check interval in seconds
```

### Modifying Block Duration
```python
def block_ip(self, ip, attack_types, duration=300):  # 300 seconds = 5 minutes
```

### Attack Parameters

Edit `attacks/attack_tools.py` or pass parameters:
```python
# In attack_tools.py main():
attacker.icmp_flood(duration=15, pps=200)  # 15 seconds, 200 packets/sec
attacker.udp_flood(duration=15, pps=200, packet_size=1024)
attacker.syn_flood(duration=15, pps=100)
attacker.port_scan(port_range=(1, 100), delay=0.01)
```

---

## 🔍 How It Works

### 1. Traffic Monitoring

The controller maintains counters for each source IP:
```python
self.packet_counters[src_ip] = {
    'tcp_syn': 0,
    'udp': 0,
    'icmp': 0,
    'total': 0,
    'unique_dst_ports': set(),
    'last_reset': time.time()
}
```

### 2. Packet Analysis

Every packet sent to the controller is analyzed:
- Protocol identification (TCP/UDP/ICMP)
- TCP flag inspection (SYN/ACK)
- Port tracking for scan detection
- ICMP type filtering (only Echo Requests counted)

### 3. Rate Calculation

Every 2 seconds, rates are calculated:
```python
syn_pps = counters['tcp_syn'] / time_elapsed
udp_pps = counters['udp'] / time_elapsed
icmp_pps = counters['icmp'] / time_elapsed
```

### 4. Attack Detection

Rates are compared against thresholds:
```python
if syn_pps > self.THRESHOLDS['tcp_syn_pps']:
    # SYN flood detected
if len(unique_dst_ports) / time > THRESHOLD:
    # Port scan detected
```

### 5. Automated Response

When an attack is detected:
1. Alert is displayed with attack details
2. High-priority OpenFlow rule is installed
3. All traffic from attacker IP is dropped
4. Legitimate traffic continues unaffected
5. Automatic unblock after timeout

### 6. Flow Rule Installation
```python
# Block ALL traffic FROM the attacker
match = parser.OFPMatch(
    eth_type=ether_types.ETH_TYPE_IP,
    ipv4_src=attacker_ip
)
# Empty actions = drop packet
self.add_flow(datapath, priority=1000, match=match, actions=[])
```

---

## 📸 Demo Output

### Controller Startup
```
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     🛡️  SDN INTRUSION DETECTION & PREVENTION SYSTEM  🛡️      ║
║                         FULLY FIXED VERSION                      ║
║                                                                  ║
║  ✓ Multi-Attack Detection:  SYN | UDP | ICMP | Port Scan      ║
║  ✓ Dual Detection Mode:     PacketIn + Flow Statistics        ║
║  ✓ Automatic Response:      Real-time IP Blocking              ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
```

### Attack Detection Alert
```
🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 
⚠️  ATTACK DETECTED!

Source IP:        10.0.0.1
Attack Types:     ICMP_FLOOD
Timestamp:        2025-01-15 14:23:45
Action:           BLOCKING IP

🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 🚨 
```

### Traffic Analysis
```
======================================================================
📊 TRAFFIC ANALYSIS - 14:23:47
======================================================================
[PacketIn] 10.0.0.1     : Total= 215.3/s | SYN=  0.0/s | UDP=  0.0/s | ICMP= 215.3/s | Ports=  1
[PacketIn] 10.0.0.2     : Total= 187.5/s | SYN=  0.0/s | UDP= 187.5/s | ICMP=  0.0/s | Ports=  1
======================================================================
```

---

## 🐛 Troubleshooting

### Issue: Controller doesn't start
```bash
# Check if port 6633 is available
sudo netstat -tulpn | grep 6633

# Kill any existing Ryu processes
sudo pkill -f ryu-manager
```

### Issue: Mininet fails to start
```bash
# Clean Mininet completely
sudo mn -c

# Check Open vSwitch
sudo service openvswitch-switch status
sudo service openvswitch-switch restart
```

### Issue: Attacks not detected

1. **Check thresholds** - They might be too high
2. **Verify traffic** - Run `sudo tcpdump -i any` to see packets
3. **Controller logs** - Watch the xterm window for debug info
4. **Flow rules** - Check with `sudo ovs-ofctl -O OpenFlow13 dump-flows s1`

### Issue: Permission denied errors
```bash
# Make scripts executable
chmod +x run_automated_demo.py
chmod +x attacks/attack_tools.py

# Run with sudo
sudo python3 run_automated_demo.py
```

### Issue: xterm not opening
```bash
# Install xterm
sudo apt install xterm

# Or modify script to use gnome-terminal
# Change 'xterm' to 'gnome-terminal' in run_automated_demo.py
```

---

## 🤝 Contributing

Contributions are welcome! Here's how you can help:

1. **Fork the repository**
2. **Create a feature branch** (`git checkout -b feature/AmazingFeature`)
3. **Commit your changes** (`git commit -m 'Add AmazingFeature'`)
4. **Push to the branch** (`git push origin feature/AmazingFeature`)
5. **Open a Pull Request**

### Areas for Improvement
- Additional attack detection (DNS amplification, slow attacks)
- Machine learning integration for anomaly detection
- Web-based monitoring dashboard
- Distributed controller support
- Performance optimization for large-scale networks
- Integration with real network hardware

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- **Ryu SDN Framework** - [ryu-sdn.org](https://ryu-sdn.org/)
- **Mininet Network Emulator** - [mininet.org](http://mininet.org/)
- **Open vSwitch** - [openvswitch.org](https://www.openvswitch.org/)
- **OpenFlow Protocol** - [opennetworking.org](https://opennetworking.org/)

---

## 📞 Contact

**Project Link**: [https://github.com/yourusername/sdn-ids-ips](https://github.com/yourusername/sdn-ids-ips)

---

## 📚 Additional Resources

- [SDN Tutorial](https://github.com/mininet/mininet/wiki/Introduction-to-Mininet)
- [Ryu Documentation](https://ryu.readthedocs.io/)
- [OpenFlow Specification](https://opennetworking.org/software-defined-standards/specifications/)
- [Network Security Best Practices](https://www.cisco.com/c/en/us/products/security/what-is-network-security.html)

---

**⭐ Star this repository if you found it helpful!**

Made with ❤️ for network security research and education
