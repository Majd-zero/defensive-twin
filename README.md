# 🛡️ Defensive Twin - Home Network Defensive Monitoring System

A **comprehensive defensive monitoring system** for owner-operated home networks. Provides continuous security monitoring across four key domains: device discovery, router hardening audit, port/service monitoring, and passive WiFi threat detection.

> **⚠️ CRITICAL SECURITY DISCLAIMER**: This system is **EXCLUSIVELY** for monitoring **YOUR OWN** home network where you have full ownership and authorization. All monitoring is **PASSIVE ONLY**. **Zero exploitation, injection, or attacks of any kind.**

---

## 📋 Table of Contents

1. [Quick Start](#quick-start)
2. [System Requirements](#system-requirements)
3. [Installation](#installation)
4. [Configuration](#configuration)
5. [Modules Overview](#modules-overview)
6. [Ethical & Legal Constraints](#ethical--legal-constraints)
7. [Security Considerations](#security-considerations)
8. [Troubleshooting](#troubleshooting)
9. [Contributing](#contributing)

---

## 🚀 Quick Start

```bash
# 1. Clone or navigate to project
cd defensive-twin

# 2. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# or: venv\Scripts\activate  # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Install system tools (Ubuntu/Debian)
sudo apt-get update
sudo apt-get install -y arp-scan nmap tshark

# 5. Copy and configure secrets
cp config/secrets.env.example config/secrets.env
# Edit config/secrets.env with your Telegram credentials

# 6. Edit configuration
nano config/config.yaml
# Set your router's BSSID, IP, and other settings

# 7. Initialize database
python3 -c "from config import init_config; from db import init_database; init_config(); init_database()"

# 8. Start monitoring
python3 scheduler.py
```

---

## 💻 System Requirements

### Operating System
- **Ubuntu 24.04 LTS** (tested)
- **Debian-based** distributions should work
- **macOS** with Homebrew (install tools via brew)
- **Windows** with WSL2 (Windows Subsystem for Linux)

### Python
- **Python 3.12+**
- pip package manager

### System Tools (Required)
```bash
# Device Discovery
sudo apt-get install arp-scan

# Port Scanning
sudo apt-get install nmap

# WiFi Monitoring (Monitor Mode)
sudo apt-get install tshark
```

### Hardware
- **WiFi Interface** supporting Monitor mode
  - Supported: Most Atheros, Broadcom, Intel, Ralink chipsets
  - Test: `sudo iw list | grep "Supported interface modes"`
- **Router** with admin access credentials
- **Network connection** to home network

### Permissions
Some operations require elevated privileges:
- `arp-scan`: Requires `CAP_NET_RAW` (packet creation)
- `tshark`: Requires `CAP_NET_RAW` and `CAP_NET_ADMIN` (monitor mode)

**Setup capabilities (cleaner than sudo):**
```bash
# Allow arp-scan without sudo
sudo setcap cap_net_raw=ep /usr/bin/arp-scan

# Allow tshark without sudo
sudo usermod -a -G wireshark $USER
sudo chmod +s /usr/bin/dumpcap
```

---

## 🔧 Installation

### 1. Prerequisites Check

```bash
# Check Python version
python3 --version  # Should be 3.12+

# Check system tools
which arp-scan nmap tshark

# Test monitor mode capability
iwconfig  # Look for Mode:Monitor support
```

### 2. Repository Setup

```bash
git clone https://github.com/yourusername/defensive-twin.git
cd defensive-twin

# Create isolated Python environment
python3 -m venv venv
source venv/bin/activate
```

### 3. Dependency Installation

```bash
# Upgrade pip
pip install --upgrade pip setuptools wheel

# Install Python dependencies
pip install -r requirements.txt

# Verify installations
python3 -c "import yaml, sqlalchemy, requests, telegram; print('✓ All imports OK')"
```

### 4. System Tools Installation

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y \
    arp-scan \
    nmap \
    tshark \
    iw \
    wireless-tools

# macOS (with Homebrew)
brew install arp-scan nmap wireshark iw

# Verify installations
arp-scan --version
nmap --version
tshark --version
```

### 5. Database Setup

```bash
# Initialize database schema
python3 -c "
from config import init_config
from db import init_database

init_config()
db = init_database()
print('✓ Database initialized at db/defensive_twin.db')
"
```

---

## ⚙️ Configuration

### Step 1: Gather Router Information

```bash
# Get your router's BSSID
sudo iw dev wlan0 link
# Look for "Associated with" line

# Or use nmcli
nmcli -c off device wifi list
```

### Step 2: Create secrets.env

```bash
# Copy template
cp config/secrets.env.example config/secrets.env

# Edit with your credentials
nano config/secrets.env
```

**Fill in:**
```env
# Telegram Bot Setup (get from @BotFather)
TELEGRAM_BOT_TOKEN=your_bot_token_from_botfather
TELEGRAM_CHAT_ID=your_numeric_chat_id

# Router Admin Password
ROUTER_PASSWORD=your_router_admin_password
```

### Step 3: Edit config.yaml

```bash
nano config/config.yaml
```

**Critical settings:**
```yaml
wifi:
  router_bssid: "AA:BB:CC:DD:EE:FF"  # Your router's MAC address
  interface: "wlan0"                  # Your WiFi interface
  network_range: "192.168.1.0/24"     # Your home network

router:
  ip: "192.168.1.1"                   # Router IP
  username: "admin"                   # Router admin username
```

### Step 4: Create `.env` Symlink (Optional)

For development convenience:
```bash
ln -s config/secrets.env .env
```

---

## 📡 Modules Overview

### 1. Device Discovery
**Frequency**: Every 5 minutes (configurable)

Continuously discovers devices on the network using ARP scanning.

- **Technology**: ARP table parsing + `arp-scan`
- **Detection**: New/unknown devices
- **Action**: Alert user, require manual approval
- **Database**: `known_devices` table

```bash
# Test manually
python3 -c "
from config import init_config
from db import init_database
from core.device_discovery import DeviceDiscovery

init_config()
init_database()
discovery = DeviceDiscovery()
discovery.run()
"
```

### 2. Router Hardening Audit
**Frequency**: Every 24 hours

Monitors router security configuration for policy violations.

- **Technology**: HTTP scraping of router admin panel
- **Checks**: WPS, encryption type, UPnP, remote management, firmware
- **Detection**: Changes from baseline, security downgrades
- **Action**: Alert if security weakened

```bash
# Requires router credentials in secrets.env
python3 -c "
from config import init_config
from db import init_database
from core.router_audit import GenericRouterAudit

init_config()
init_database()
audit = GenericRouterAudit()
audit.run()
"
```

**Supported Routers**:
- Generic (HTML scraping) - Works with most routers
- Can be extended for specific models (TP-Link, ASUS, Netgear, etc.)

### 3. Port/Service Monitoring
**Frequency**: Every 1 hour

Scans open ports on approved devices.

- **Technology**: `nmap` with low-speed timing (T2 = sneaky)
- **Detection**: New open ports, closed ports, version changes
- **Action**: Alert on unexpected port changes
- **Database**: `port_scan_history` table

```bash
# Test port monitor (scans approved devices only)
python3 -c "
from config import init_config
from db import init_database
from core.port_monitor import PortMonitor

init_config()
init_database()
monitor = PortMonitor()
monitor.run()
"
```

**Safety Notes:**
- Only scans devices marked as `approved` in database
- Uses `T2` (sneaky) timing to avoid overwhelming network
- Does NOT perform aggressive scanning or exploitation

### 4. Passive WiFi Threat Detection
**Frequency**: Every 30 seconds

Listens for WiFi-level attacks on your network.

- **Technology**: Monitor mode + `tshark` packet capture
- **Detections**:
  - Deauthentication floods (potential DoS)
  - Rogue/Evil-Twin access points (same SSID, different BSSID)
- **Action**: Real-time critical alerts
- **Database**: `wifi_threat_events` table

```bash
# Test WiFi detector (requires sudo, monitor mode)
python3 -c "
from config import init_config
from db import init_database
from core.wifi_threat_detector import WiFiThreatDetector

init_config()
init_database()
detector = WiFiThreatDetector()
detector.run()
"
```

**Important**:
- ✅ **Passive listening only** - captures frames from air
- ❌ **NO packet injection** - cannot send, craft, or modify frames
- ✅ **BSSID filtered** - only monitors YOUR router's network
- ✅ **Monitor mode restored** - returns interface to managed mode after scan

---

## 🛡️ Ethical & Legal Constraints

### Hard Constraints (Non-Negotiable)

**This system WILL NOT:**

1. ❌ **Perform any packet injection**
   - No deauthentication injection
   - No malicious frame creation
   - No WPS PIN brute-force attacks

2. ❌ **Conduct active reconnaissance outside your network**
   - Scans ONLY RFC1918 private ranges (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
   - Rejects scanning on foreign networks
   - Never probes external/public IPs

3. ❌ **Exploit vulnerabilities**
   - No handshake capture for offline cracking
   - No ARP spoofing
   - No MITM attacks

4. ❌ **Circumvent authorization**
   - Requires explicit device approval before scanning
   - All router access uses credentials from `secrets.env`
   - No default credential exploitation

### What IS Allowed

✅ **Passive listening** to wireless traffic on YOUR network
✅ **Port scanning** YOUR OWN approved devices with low-speed timing
✅ **Configuration auditing** of YOUR router using admin credentials
✅ **Device inventory** of YOUR network
✅ **Threat detection** within YOUR network boundaries

### Legal Responsibility

- **YOU** are responsible for compliance with local laws
- Use ONLY on networks you own or have written authorization to monitor
- Keep credentials secure - never share `secrets.env`
- Maintain audit logs for security incidents
- Respect privacy of device owners if on shared network

---

## 🔒 Security Considerations

### 1. Credential Management

**Never:**
```bash
# ❌ Don't hardcode credentials
router_password = "admin123"

# ❌ Don't commit secrets.env
git add secrets.env

# ❌ Don't pass credentials via command line
python3 script.py --password=admin123
```

**Do:**
```bash
# ✅ Use environment variables only
ROUTER_PASSWORD=xxxx ./script.sh

# ✅ Keep secrets.env in .gitignore
echo "secrets.env" >> .gitignore

# ✅ Use strong, unique passwords
# Generate: openssl rand -base64 24
```

### 2. Database Security

```bash
# ✅ Set restrictive file permissions
chmod 600 db/defensive_twin.db
chmod 600 config/secrets.env

# ✅ Regular backups
cp db/defensive_twin.db db/backups/defensive_twin_$(date +%Y%m%d).db.bak
```

### 3. Telegram Bot Security

```
1. Create bot via @BotFather
2. Set restricted: /restrict_allowed_chat_ids
3. Only use direct messages to private chat
4. Rotate token if compromised
```

### 4. System Permissions

```bash
# ✅ Use capabilities instead of sudo where possible
sudo setcap cap_net_raw=ep /usr/bin/arp-scan

# ✅ Add user to wireshark group (Linux)
sudo usermod -a -G wireshark $USER
newgrp wireshark

# ✅ Allow wireless tools for specific user
# Edit: /etc/sudoers (via visudo)
# Add: username ALL=(ALL) NOPASSWD: /usr/bin/iw
```

### 5. Network Isolation

```bash
# Monitor mode creates "virtual" interface - check:
iwconfig wlan0
# Should show: Mode:Monitor

# Return to managed mode automatically after scans:
sudo iw dev wlan0 set manage
```

---

## 📊 Database Schema

### Tables

```
known_devices
├── mac (PRIMARY KEY)
├── ip
├── vendor
├── hostname
├── status (pending_review, approved, blocked)
├── first_seen
└── last_seen

router_audit_log
├── id (PRIMARY KEY)
├── timestamp
├── wps_enabled
├── encryption_type
├── firmware_version
├── upnp_enabled
├── remote_mgmt_enabled
└── raw_snapshot

port_scan_history
├── id (PRIMARY KEY)
├── device_mac (FOREIGN KEY)
├── timestamp
├── open_ports (JSON)
├── services (JSON)
└── scan_status

wifi_threat_events
├── id (PRIMARY KEY)
├── timestamp
├── event_type (deauth_flood, rogue_ap, etc.)
├── severity (critical, high, medium, low)
├── source_bssid
├── target_bssid
├── frame_count
└── details (JSON)

alerts_sent
├── id (PRIMARY KEY)
├── timestamp
├── alert_type
├── severity
├── message
├── platform (telegram)
└── delivery_status

system_events
├── id (PRIMARY KEY)
├── timestamp
├── category
├── level
├── source
└── message
```

---

## 🔧 Troubleshooting

### "arp-scan not found"

```bash
# Install arp-scan
sudo apt-get install arp-scan

# Test:
arp-scan --localnet
```

### "tshark not found" or "dumpcap not found"

```bash
# Install Wireshark
sudo apt-get install wireshark

# Add user to wireshark group
sudo usermod -a -G wireshark $USER
newgrp wireshark

# Verify:
tshark --version
```

### Monitor mode fails: "Operation not supported"

```bash
# Check interface capabilities
iw phy

# Try alternative method:
sudo iw dev wlan0 set monitor

# If fails, check driver:
iwconfig wlan0 | grep Mode
```

### Telegram alerts not sending

```bash
# Test Telegram connectivity:
python3 -c "
from config import init_config
from notifications.telegram_alert import TelegramAlert

init_config()
alert = TelegramAlert()
alert.send_test_alert()
"

# Check:
- Token is correct in secrets.env
- Chat ID is numeric (not username)
- Bot has permission to send messages
```

### Router audit fails

```bash
# Test router connection:
curl -u admin:password http://192.168.1.1/

# Check:
- Router IP is correct
- Username/password in secrets.env are correct
- Router allows HTTP access (not just HTTPS)
```

### Database locked error

```bash
# May happen if multiple processes access DB
# Solution: Let timeout expire (5 minutes)
# Or restart: rm db/defensive_twin.db
# Re-initialize: python3 scheduler.py (will create new)
```

---

## 🚀 Running as a Service

### Option 1: systemd Service (Recommended)

Create `/etc/systemd/system/defensive-twin.service`:

```ini
[Unit]
Description=Defensive Twin - Home Network Monitor
After=network.target

[Service]
Type=simple
User=defend-twin
WorkingDirectory=/opt/defensive-twin
ExecStart=/opt/defensive-twin/venv/bin/python3 /opt/defensive-twin/scheduler.py
Restart=always
RestartSec=10

# Environment
EnvironmentFile=/opt/defensive-twin/.env
Environment="PATH=/opt/defensive-twin/venv/bin"

# Logging
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable defensive-twin
sudo systemctl start defensive-twin
sudo systemctl status defensive-twin
```

### Option 2: Docker Container

Create `Dockerfile`:
```dockerfile
FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    arp-scan nmap tshark iw wireless-tools

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

CMD ["python3", "scheduler.py"]
```

Build and run:
```bash
docker build -t defensive-twin .
docker run -d --name defensive-twin \
  --net host \
  --privileged \
  -v $(pwd)/config:/app/config \
  -v $(pwd)/db:/app/db \
  defensive-twin
```

---

## 📝 Logging

Logs are written to `logs/defensive_twin.log` with rotation:
- Max file size: 10 MB
- Backup count: 5 files
- Format: `TIMESTAMP - MODULE - LEVEL - MESSAGE`

View logs:
```bash
tail -f logs/defensive_twin.log

# Filter by level
grep "ERROR" logs/defensive_twin.log
grep "CRITICAL" logs/defensive_twin.log

# Real-time with follow:
tail -f logs/defensive_twin.log | grep "WiFi"
```

---

## 📈 Performance

### Typical Resource Usage

- **CPU**: < 5% during scans (mostly I/O bound)
- **Memory**: 50-100 MB base, +50 MB per large scan
- **Disk**: SQLite grows ~1 MB per week depending on event volume
- **Network**: Minimal; low-speed scans, passive listening

### Optimization

```yaml
# config.yaml - Adjust intervals for your needs
monitoring:
  device_discovery_interval: 300      # 5 minutes
  router_audit_interval: 86400        # 24 hours
  port_scan_interval: 3600            # 1 hour
  wifi_threat_interval: 30            # 30 seconds
```

---

## 📚 References

### Documentation
- [python-telegram-bot](https://docs.python-telegram-bot.org/)
- [APScheduler](https://apscheduler.readthedocs.io/)
- [Scapy](https://scapy.readthedocs.io/)
- [nmap Documentation](https://nmap.org/book/man.html)

### Security Resources
- [OWASP Home Network Security](https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html)
- [Wi-Fi Protected Access (WPA)](https://en.wikipedia.org/wiki/Wi-Fi_Protected_Access)

---

## 📄 License

MIT License - See LICENSE file for details

---

## ⚠️ Disclaimer

**Use at your own risk.** This software is provided "as-is" without warranty. Users are responsible for:
- Ensuring compliance with all applicable laws
- Having authorization to monitor networks
- Maintaining security of stored credentials
- Regular backups of data

---

## 🤝 Contributing

Contributions welcome! Please:

1. Fork repository
2. Create feature branch: `git checkout -b feature/amazing-thing`
3. Commit changes: `git commit -am 'Add amazing thing'`
4. Push to branch: `git push origin feature/amazing-thing`
5. Submit Pull Request

---

## 📧 Support

For issues, questions, or suggestions:
- Open GitHub Issue
- Check existing documentation
- Review logs: `tail -f logs/defensive_twin.log`

---

**Made with 🛡️ for home network security**

Last Updated: 2024
