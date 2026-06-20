"""
Device Discovery Module
Discovers and tracks all devices on the home network
"""

import subprocess
import re
import json
from datetime import datetime
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, asdict
import socket

from config import get_config, get_logger
from db import KnownDevice, AlertLog, SystemEvent, get_db

logger = get_logger(__name__)


@dataclass
class NetworkDevice:
    """Represents a discovered network device"""
    mac: str
    ip: str
    vendor: str = "Unknown"
    hostname: str = "Unknown"
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow()


class OUIDatabase:
    """
    Handles MAC address to Vendor lookup using OUI (Organizationally Unique Identifier)
    OUI file format: first 6 hex chars (MAC prefix) -> Vendor name
    """
    
    def __init__(self, oui_cache_path='data/oui.txt'):
        self.cache_path = oui_cache_path
        self.oui_map = {}
        self.load_oui_database()
    
    def load_oui_database(self):
        """Load OUI database from cache or build from scratch"""
        import os
        if os.path.exists(self.cache_path):
            self._load_from_cache()
        else:
            logger.warning(f"OUI cache not found at {self.cache_path}. Vendor names will be unavailable.")
            self._build_basic_oui()
    
    def _load_from_cache(self):
        """Load pre-downloaded OUI file"""
        try:
            with open(self.cache_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    # OUI format: XX-XX-XX (hex)   (hex) Vendor Name
                    # or: XXXXXX   Vendor Name
                    if '(hex)' in line:
                        parts = line.split('(hex)')
                        if len(parts) >= 2:
                            mac_prefix = parts[0].strip().replace('-', '').upper()
                            vendor = parts[1].strip()
                            if len(mac_prefix) == 6 and vendor:
                                self.oui_map[mac_prefix[:6]] = vendor
            logger.info(f"✓ Loaded {len(self.oui_map)} OUI entries")
        except Exception as e:
            logger.error(f"❌ Failed to load OUI database: {e}")
            self._build_basic_oui()
    
    def _build_basic_oui(self):
        """Build basic OUI map for common vendors"""
        self.oui_map = {
            '000000': 'XEROX',
            '000010': 'Sylex',
            '000020': 'DIAB',
            '080001': 'Computer Consoles',
            '080002': 'Netronix',
            'FFFFFFFFFFFF': 'Broadcast',
            '010000': 'Xerox',
            # Common home network vendors
            '50465B': 'Apple',
            '00D46C': 'TP-Link',
            '843835': 'ASUS',
            '001018': 'ASUS',
            'B8A44F': 'ASUS',
            '8C142D': 'TP-Link',
        }
        logger.debug("Using basic OUI map for vendor lookup")
    
    def lookup(self, mac_address: str) -> str:
        """
        Lookup vendor name from MAC address
        MAC format: AA:BB:CC:DD:EE:FF
        """
        if not mac_address:
            return "Unknown"
        
        # Extract first 3 octets (OUI)
        try:
            oui = mac_address.replace(':', '').upper()[:6]
            return self.oui_map.get(oui, "Unknown")
        except Exception as e:
            logger.debug(f"OUI lookup failed for {mac_address}: {e}")
            return "Unknown"


class HostnameResolver:
    """
    Attempts to resolve hostnames from IP addresses
    """
    
    @staticmethod
    def resolve(ip: str, timeout: float = 1.0) -> str:
        """Try to reverse resolve hostname from IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except (socket.herror, socket.timeout):
            return "Unknown"


class ARPScanner:
    """
    Uses arp-scan to discover devices on the network
    ARP is passive and doesn't require packet injection
    """
    
    def __init__(self, network_range: str):
        self.network_range = network_range
        self.oui_db = OUIDatabase()
    
    def scan(self) -> List[NetworkDevice]:
        """
        Scan network using arp-scan
        Returns list of discovered devices
        """
        devices = []
        
        try:
            # arp-scan requires sudo
            cmd = ['sudo', 'arp-scan', '--localnet', '--quiet']
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode != 0:
                logger.warning(f"arp-scan warning: {result.stderr}")
            
            # Parse arp-scan output
            # Format: IP	HWaddress	Vendor(...)
            for line in result.stdout.split('\n'):
                if not line.strip() or line.startswith('Interface'):
                    continue
                
                parts = line.split('\t')
                if len(parts) >= 2:
                    ip = parts[0].strip()
                    mac = parts[1].strip().upper()
                    vendor = parts[2].strip() if len(parts) > 2 else "Unknown"
                    
                    # Clean vendor string (remove extra chars)
                    vendor = vendor.split('(')[0].strip() if '(' in vendor else vendor
                    
                    if not vendor:
                        vendor = self.oui_db.lookup(mac)
                    
                    hostname = HostnameResolver.resolve(ip)
                    
                    device = NetworkDevice(
                        mac=mac,
                        ip=ip,
                        vendor=vendor,
                        hostname=hostname
                    )
                    devices.append(device)
            
            logger.debug(f"ARP scan found {len(devices)} devices")
            return devices
        
        except subprocess.TimeoutExpired:
            logger.error("arp-scan timed out after 30 seconds")
            return []
        except FileNotFoundError:
            logger.error("arp-scan not found. Install with: sudo apt-get install arp-scan")
            return []
        except Exception as e:
            logger.error(f"ARP scan failed: {e}")
            return []


class DeviceDiscovery:
    """
    Main Device Discovery module
    """
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.scanner = ARPScanner(self.config.network_range)
    
    def run(self):
        """
        Execute device discovery scan
        """
        logger.info("Starting device discovery scan...")
        
        try:
            # Get current devices from scan
            discovered_devices = self.scanner.scan()
            
            if not discovered_devices:
                logger.warning("No devices discovered in ARP scan")
                return
            
            # Get known devices from database
            session = self.db.get_session()
            known_macs = {d.mac for d in session.query(KnownDevice.mac).all()}
            session.close()
            
            # Find new devices
            new_devices = []
            for device in discovered_devices:
                if device.mac not in known_macs:
                    new_devices.append(device)
            
            # Process new devices
            if new_devices:
                logger.warning(f"Found {len(new_devices)} new device(s)")
                for device in new_devices:
                    self._handle_new_device(device)
            else:
                logger.info("No new devices found")
            
            # Update last_seen for all discovered devices
            self._update_last_seen(discovered_devices)
            
            # Log event
            self._log_event(
                'device_discovery_complete',
                'info',
                f"Scan complete: {len(discovered_devices)} devices online, {len(new_devices)} new"
            )
        
        except Exception as e:
            logger.error(f"❌ Device discovery failed: {e}", exc_info=True)
            self._log_event('device_discovery_error', 'error', str(e))
    
    def _handle_new_device(self, device: NetworkDevice):
        """
        Handle discovery of a new device
        """
        try:
            session = self.db.get_session()
            
            # Add to database with pending_review status
            new_device = KnownDevice(
                mac=device.mac,
                ip=device.ip,
                vendor=device.vendor,
                hostname=device.hostname,
                status='pending_review',
                first_seen=device.timestamp,
                last_seen=device.timestamp
            )
            session.add(new_device)
            session.commit()
            session.close()
            
            logger.info(
                f"New device registered: {device.mac} ({device.vendor}) @ {device.ip}"
            )
            
            # Alert user
            from notifications.telegram_alert import TelegramAlert
            alert = TelegramAlert()
            alert.send_device_discovery(device)
        
        except Exception as e:
            logger.error(f"Failed to handle new device {device.mac}: {e}")
            if 'session' in locals():
                session.close()
    
    def _update_last_seen(self, discovered_devices: List[NetworkDevice]):
        """
        Update last_seen timestamp for all discovered devices
        """
        try:
            session = self.db.get_session()
            
            for device in discovered_devices:
                db_device = session.query(KnownDevice).filter_by(mac=device.mac).first()
                if db_device:
                    db_device.last_seen = datetime.utcnow()
                    db_device.ip = device.ip  # Update IP if changed
            
            session.commit()
            session.close()
        
        except Exception as e:
            logger.error(f"Failed to update last_seen: {e}")
            if 'session' in locals():
                session.close()
    
    def _log_event(self, category: str, level: str, message: str):
        """
        Log system event to database
        """
        try:
            session = self.db.get_session()
            
            event = SystemEvent(
                category=category,
                level=level,
                source='device_discovery',
                message=message
            )
            session.add(event)
            session.commit()
            session.close()
        
        except Exception as e:
            logger.debug(f"Failed to log event: {e}")


def test_device_discovery():
    """Test device discovery (for standalone execution)"""
    from config import init_config
    from db import init_database
    
    # Initialize
    init_config()
    init_database()
    
    # Run discovery
    discovery = DeviceDiscovery()
    discovery.run()


if __name__ == '__main__':
    test_device_discovery()
