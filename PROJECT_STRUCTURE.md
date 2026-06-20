"""
Defensive Twin Project Structure Summary
Complete Defensive Monitoring System for Home Networks
"""

PROJECT_STRUCTURE = """
defensive-twin/
│
├── 📄 README.md                          ← START HERE
├── 📄 ETHICAL_GUIDELINES.md              ← CRITICAL: Read before use
├── 📄 SYSTEM_REQUIREMENTS.md             ← Installation guide
├── 📄 requirements.txt                   ← Python dependencies
├── 📄 setup.sh                           ← Automated setup script
├── 🔐 .gitignore                         ← Excludes secrets
│
├── config/
│   ├── 📄 config.yaml                    ← Main configuration (EDIT THIS)
│   ├── 📄 secrets.env.example            ← Template for secrets (COPY & EDIT)
│   ├── 📄 config_manager.py              ← Config loader
│   ├── 📄 logger.py                      ← Logging system
│   └── 📄 __init__.py
│
├── core/                                 ← Core monitoring modules
│   ├── 📄 device_discovery.py            ← Detects unknown devices
│   ├── 📄 port_monitor.py                ← Scans open ports (low-speed)
│   ├── 📄 router_audit.py                ← Audits router security settings
│   ├── 📄 wifi_threat_detector.py        ← Detects deauth floods & rogue APs
│   └── 📄 __init__.py
│
├── db/
│   ├── 📄 models.py                      ← SQLAlchemy ORM models
│   ├── 📄 defensive_twin.db              ← SQLite database (created at runtime)
│   └── 📄 __init__.py
│
├── notifications/
│   ├── 📄 telegram_alert.py              ← Telegram bot integration
│   └── 📄 __init__.py
│
├── reports/
│   ├── templates/
│   │   ├── 📄 daily_report.html          ← Jinja2 HTML template (daily)
│   │   ├── 📄 daily_report.md            ← Markdown template (daily)
│   │   ├── 📄 weekly_report.html         ← Jinja2 HTML template (weekly)
│   │   └── 📄 weekly_report.md           ← Markdown template (weekly)
│   ├── output/                           ← Generated reports directory
│   ├── 📄 generator.py                   ← Report generation engine
│   └── 📄 __init__.py
│
├── logs/
│   └── 📄 defensive_twin.log             ← System logs (rotated daily)
│
├── data/
│   └── 📄 oui.txt                        ← MAC vendor lookup (downloaded)
│
├── 📄 scheduler.py                       ← Main entry point & APScheduler
└── 📄 __init__.py


KEY FILES TO UNDERSTAND
═══════════════════════

1. scheduler.py
   - Main entry point for the system
   - Orchestrates all monitoring tasks via APScheduler
   - Runs: python3 scheduler.py

2. config/config.yaml
   - All configurable settings
   - Router BSSID, IP, timing intervals
   - MUST be edited before first run

3. config/secrets.env
   - Sensitive credentials (DO NOT COMMIT)
   - Telegram bot token and chat ID
   - Router admin password
   - Copy from secrets.env.example and fill in

4. db/models.py
   - SQLAlchemy database schema
   - 7 tables: devices, audits, scans, threats, alerts, events

5. core/device_discovery.py
   - Entry point: DeviceDiscovery().run()
   - Detects new devices on network

6. core/wifi_threat_detector.py
   - Entry point: WiFiThreatDetector().run()
   - PASSIVE WiFi monitoring (no injection)
   - Requires Monitor Mode + tshark

7. notifications/telegram_alert.py
   - Sends alerts to Telegram
   - Test: TelegramAlert().send_test_alert()

8. reports/generator.py
   - Generates HTML & Markdown reports
   - Daily digest (8 AM) + Weekly summary (Mon 9 AM)


QUICK START
═══════════

# 1. Clone/enter project
cd defensive-twin

# 2. Run automated setup
bash setup.sh

# 3. Edit configuration
nano config/config.yaml
# Set router_bssid, wifi interface, etc.

# 4. Edit secrets
nano config/secrets.env
# Add Telegram token, chat ID, router password

# 5. Test Telegram
python3 -c "from config import init_config; from notifications.telegram_alert import TelegramAlert; init_config(); TelegramAlert().send_test_alert()"

# 6. Start system
python3 scheduler.py


MODULE ARCHITECTURE
═══════════════════

┌─────────────────────────────────────────────────────┐
│                  scheduler.py (Main)                │
│             Orchestrates all tasks via APScheduler   │
└─────────────────────────────────────────────────────┘
                           │
         ┌─────────────────┼─────────────────┬──────────────┐
         │                 │                 │              │
         ▼                 ▼                 ▼              ▼
    Device Discovery  Router Audit    Port Monitor  WiFi Threats
         │                 │                 │              │
         └─────────────────┼─────────────────┴──────────────┘
                           │
                    ┌──────┴──────┐
                    │             │
                    ▼             ▼
           Database (SQLite)  Telegram Alerts
                    │
                    ▼
            Report Generator
         (HTML/Markdown daily/weekly)


SECURITY ARCHITECTURE
══════════════════════

All modules follow strict security constraints:

1. PASSIVE ONLY
   - No packet injection
   - No frame creation
   - Listen-only mode

2. SCOPE LIMITED
   - BSSID filtering (your router only)
   - RFC1918 private networks only
   - Device approval required for scanning

3. CREDENTIAL SAFE
   - Credentials in secrets.env (not committed)
   - Encrypted in environment
   - Never logged or displayed

4. AUDIT TRAIL
   - All events logged to database
   - Timestamp every action
   - System event logging


DATABASE TABLES
════════════════

known_devices
├─ MAC (PK)
├─ IP, Vendor, Hostname
├─ Status (pending_review, approved, blocked)
└─ First/Last Seen timestamps

router_audit_log
├─ ID (PK)
├─ Timestamp
├─ WPS, Encryption, UPnP, Remote Mgmt settings
└─ Configuration snapshot

port_scan_history
├─ ID (PK)
├─ Device MAC (FK)
├─ Open ports (JSON)
└─ Services (JSON)

wifi_threat_events
├─ ID (PK)
├─ Timestamp
├─ Event type (deauth_flood, rogue_ap)
├─ Severity & frame count
└─ Details (JSON)

alerts_sent
├─ ID (PK)
├─ Timestamp
├─ Alert type & severity
├─ Message & platform
└─ Delivery status

system_events
├─ ID (PK)
├─ Timestamp
├─ Category, level, source
└─ Message & context

For detailed queries: sqlite3 db/defensive_twin.db


TESTING INDIVIDUAL MODULES
══════════════════════════════

# Device Discovery
python3 -c "
from config import init_config
from db import init_database
from core.device_discovery import DeviceDiscovery

init_config()
init_database()
DeviceDiscovery().run()
"

# Port Monitor
python3 -c "
from config import init_config
from db import init_database
from core.port_monitor import PortMonitor

init_config()
init_database()
PortMonitor().run()
"

# Router Audit
python3 -c "
from config import init_config
from db import init_database
from core.router_audit import GenericRouterAudit

init_config()
init_database()
GenericRouterAudit().run()
"

# WiFi Threat Detector (requires sudo, monitor mode)
python3 -c "
from config import init_config
from db import init_database
from core.wifi_threat_detector import WiFiThreatDetector

init_config()
init_database()
WiFiThreatDetector().run()
"

# Telegram Alert Test
python3 -c "
from config import init_config
from notifications.telegram_alert import TelegramAlert

init_config()
TelegramAlert().send_test_alert()
"


SYSTEM REQUIREMENTS
════════════════════

Operating System: Ubuntu 24.04 LTS (or Debian-based)
Python: 3.12+ (3.9+ minimum)

System Tools:
├─ arp-scan       (device discovery)
├─ nmap           (port scanning)
├─ tshark         (WiFi monitoring)
└─ iw             (monitor mode control)

Python Packages: See requirements.txt

Permissions:
├─ arp-scan:   CAP_NET_RAW (or sudo)
├─ nmap:       CAP_NET_RAW (or sudo)
├─ tshark:     CAP_NET_RAW, CAP_NET_ADMIN (or sudo)
└─ iw:         CAP_NET_ADMIN (or sudo)

Hardware:
├─ WiFi Interface (with Monitor Mode support)
├─ Router admin access
└─ 10 GB disk space minimum


ETHICAL GUIDELINES
═══════════════════

✅ AUTHORIZED:
   - Monitor your own home network
   - Administer network you're responsible for
   - Educational lab environment

❌ UNAUTHORIZED:
   - Monitor neighbor's WiFi
   - Scan networks without authorization
   - Hidden monitoring without consent
   - Any malicious use

Read ETHICAL_GUIDELINES.md for full details


PRODUCTION DEPLOYMENT
══════════════════════

As systemd service:
1. Copy to: /opt/defensive-twin
2. Create service file in /etc/systemd/system/
3. Enable: systemctl enable defensive-twin
4. Start: systemctl start defensive-twin

See README.md "Running as a Service" section


SUPPORT & DOCUMENTATION
═════════════════════════

- README.md              - Complete documentation
- ETHICAL_GUIDELINES.md  - Legal & ethical constraints
- SYSTEM_REQUIREMENTS.md - Installation guide
- config/config.yaml    - Configuration options
- Logs: logs/defensive_twin.log


VERSION: 1.0.0
LAST UPDATED: June 2024
"""

if __name__ == '__main__':
    print(PROJECT_STRUCTURE)
