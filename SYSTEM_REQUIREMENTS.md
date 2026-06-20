# Defensive Twin - Installation & System Requirements

## Supported Platforms

### Primary
- **Ubuntu 24.04 LTS** - Tested and recommended
- **Debian 12** - Should work with minor adjustments
- **Ubuntu 22.04 LTS** - Compatible

### With Adjustments
- **macOS** - Install tools via Homebrew (brew install arp-scan nmap wireshark iw)
- **Fedora/RHEL** - Use yum instead of apt-get
- **WSL2 (Windows)** - Full compatibility with Ubuntu 24.04 base image

### Not Recommended
- **Kali Linux** - Tools already installed but may have conflicts
- **Alpine Linux** - Minimal base, missing critical tools
- **ARM systems** - Raspberry Pi May be too slow for WiFi monitoring

## Minimum Hardware Requirements

- **CPU**: 1+ cores (Dual core recommended)
- **RAM**: 512 MB (2 GB recommended)
- **Storage**: 10 GB (20 GB recommended)
- **WiFi Card**: 802.11n minimum (WiFi 5/6 recommended for Monitor mode)

## Network Requirements

- **Wireless Interface** capable of Monitor Mode
  - Most modern cards support this
  - Check: `sudo iw phy | grep "Supported interface modes"`
  
- **Home Network**
  - Must have admin access to router
  - Admin username and password required
  - Support for at least WPA2 encryption

## Python Requirements

- **Minimum**: Python 3.9
- **Recommended**: Python 3.12+

Verify: `python3 --version`

## System Dependencies

### Ubuntu/Debian

```bash
# Quick install all:
sudo apt-get update
sudo apt-get install -y \
    arp-scan \
    nmap \
    tshark \
    iw \
    wireless-tools \
    python3-dev \
    libssl-dev \
    git \
    curl

# Or use automated script:
bash setup.sh
```

### macOS (Homebrew)

```bash
brew install arp-scan nmap wireshark iw
# Note: Some tools may require Rosetta 2 on Apple Silicon
```

### Fedora/CentOS/RHEL

```bash
sudo yum install -y \
    arp-scan \
    nmap \
    wireshark \
    iw \
    wireless-tools \
    python3-devel \
    openssl-devel
```

## Python Packages (from requirements.txt)

Core:
- apscheduler >= 3.10
- sqlalchemy >= 2.0
- requests >= 2.31
- pyyaml >= 6.0
- python-dotenv >= 1.0
- Jinja2 >= 3.1

Networking:
- scapy >= 2.5
- python-oui >= 0.1

Notifications:
- python-telegram-bot >= 20.5

Optional (development):
- mypy (type checking)
- pytest (testing)

## Permission Setup

### Method 1: Using Capabilities (Recommended - No sudo needed)

```bash
# Allow arp-scan
sudo setcap cap_net_raw=ep /usr/bin/arp-scan

# Allow tshark
sudo setcap cap_net_raw,cap_net_admin=ep /usr/bin/dumpcap

# Add user to wireshark group
sudo usermod -a -G wireshark $USER

# Apply group change
newgrp wireshark
```

### Method 2: sudo Privilege

If capabilities don't work, add to sudoers:

```bash
sudo visudo
# Add:
# %defensive-twin ALL=(ALL) NOPASSWD: /usr/bin/arp-scan
# %defensive-twin ALL=(ALL) NOPASSWD: /usr/bin/nmap
# %defensive-twin ALL=(ALL) NOPASSWD: /usr/bin/tshark
# %defensive-twin ALL=(ALL) NOPASSWD: /usr/bin/iw
```

## Verification

Run these to verify everything is installed:

```bash
# Python
python3 --version

# Tools
arp-scan --version
nmap --version
tshark --version
iw --version

# Monitor mode capability
sudo iw list | grep -i monitor

# Python imports
python3 -c "import yaml, sqlalchemy, requests, telegram; print('OK')"
```

## Storage Requirements

### Database Size

- Base: 1-2 MB
- Per device scans: +100 KB per scan
- Typical (10 devices, 7 days): 15-20 MB

### Logs

- Per day: 1-5 MB (depends on activity)
- Rotation: Keeps last 5 files
- Max: ~50 MB

### Reports

- Per report: 50-100 KB
- Generated: Daily + Weekly
- Max: ~2 MB per month

**Total estimate**: 100 MB for 3 months of data

## Network Bandwidth

- Device discovery: < 1 MB/scan
- Port scanning: < 5 MB/scan
- WiFi monitoring: < 100 KB/hour
- Total typical: < 50 MB/day

## CPU/Memory During Operation

- Idle: < 1% CPU, 30 MB RAM
- Device scan: 5-10% CPU peak, 50 MB RAM
- Port scan: 10-15% CPU peak, 100 MB RAM
- WiFi monitor: 3-5% CPU, 40 MB RAM

## Automated Setup

```bash
# Run setup script
bash setup.sh

# Follow prompts to:
# 1. Install system dependencies
# 2. Create Python virtual environment
# 3. Install Python packages
# 4. Initialize database
# 5. Download OUI database
# 6. Setup capabilities/permissions
```

## Troubleshooting Installation

### "command not found: arp-scan"

```bash
sudo apt-get install arp-scan
# or
brew install arp-scan
```

### "Python 3.9+ required"

```bash
# Ubuntu 22.04+
python3 --version

# If too old:
sudo apt-get install python3.12
python3.12 -m venv venv
```

### "Cannot load wireshark library"

```bash
# Full wireshark install
sudo apt-get install wireshark

# Add user to group
sudo usermod -a -G wireshark $USER
```

### "Permission denied" on port scanning

```bash
# Either use sudo:
sudo python3 scheduler.py

# Or set capabilities:
sudo setcap cap_net_raw=ep /usr/bin/nmap
```

## Next Steps

1. Run: `bash setup.sh`
2. Edit: `config/config.yaml`
3. Configure: `config/secrets.env`
4. Start: `python3 scheduler.py`

See README.md for detailed documentation.
