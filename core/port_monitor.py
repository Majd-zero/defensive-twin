"""
Port Scanner and Monitor Module
Detects changes in open ports on known devices
"""

import subprocess
import json
import re
from datetime import datetime
from typing import Dict, List, Set, Optional, Tuple

from config import get_config, get_logger
from db import KnownDevice, PortScanHistory, get_db
from notifications.telegram_alert import TelegramAlert

logger = get_logger(__name__)


class PortScanner:
    """
    Port scanning using nmap
    Rate-limited and non-aggressive (T2 timing)
    """
    
    def __init__(self, ports: str = "1-1000", timeout: int = 30, timing: str = "T2"):
        self.ports = ports
        self.timeout = timeout
        self.timing = timing  # T2 = sneaky, T3 = normal, T4 = aggressive
        self.alert = TelegramAlert()
    
    def scan_host(self, ip: str, device_mac: str) -> Tuple[bool, Dict]:
        """
        Scan single host for open ports
        Returns: (success: bool, results: dict)
        """
        try:
            # Build nmap command
            # -sV: Version detection
            # -p: Port specification
            # --open: Only show open ports
            # -T2: Sneaky timing (slow, won't overwhelm network)
            # --timeout: Per-port timeout
            cmd = [
                'nmap',
                '-sV',
                f'-p{self.ports}',
                '--open',
                f'-{self.timing}',
                '--script-timeout', str(self.timeout),
                '--host-timeout', f'{self.timeout * 2}s',
                '-oX', '-',  # XML output to stdout
                ip
            ]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout * 3
            )
            
            if result.returncode not in [0, 1]:  # 0 = found ports, 1 = no ports found
                logger.warning(f"nmap returned code {result.returncode} for {ip}")
                return False, {'error': f'nmap error code {result.returncode}'}
            
            # Parse XML output
            return True, self._parse_nmap_xml(result.stdout)
        
        except subprocess.TimeoutExpired:
            logger.warning(f"nmap scan timed out for {ip}")
            return False, {'error': 'scan_timeout'}
        except FileNotFoundError:
            logger.error("nmap not found. Install with: sudo apt-get install nmap")
            return False, {'error': 'nmap_not_found'}
        except Exception as e:
            logger.error(f"Port scan failed for {ip}: {e}")
            return False, {'error': str(e)}
    
    def _parse_nmap_xml(self, xml_output: str) -> Dict:
        """
        Parse nmap XML output (simplified parser)
        Returns dict with open_ports and services
        """
        try:
            # Very basic XML parsing for ports
            # Format: <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" ...
            
            open_ports = []
            services = {}
            
            # Extract port tags
            port_pattern = r'<port protocol="(\w+)" portid="(\d+)">.*?<state state="(\w+)".*?(?:<service name="([^"]*)")?'
            
            for match in re.finditer(port_pattern, xml_output, re.DOTALL):
                protocol, port, state, service_name = match.groups()
                
                if state == 'open':
                    port_num = int(port)
                    open_ports.append(port_num)
                    services[str(port_num)] = service_name or 'unknown'
            
            return {
                'open_ports': sorted(open_ports),
                'services': services,
                'status': 'success'
            }
        
        except Exception as e:
            logger.error(f"Failed to parse nmap output: {e}")
            return {
                'open_ports': [],
                'services': {},
                'status': 'parse_error'
            }


class PortMonitor:
    """
    Main port monitoring module
    Compares current port scan with baseline and detects changes
    """
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.scanner = PortScanner(
            ports=self.config.get('port_scanning', 'ports', '1-10000'),
            timeout=self.config.get('port_scanning', 'timeout', 30),
            timing=self.config.get('port_scanning', 'timing_template', 'T2')
        )
        self.alert = TelegramAlert()
    
    def run(self):
        """
        Execute port monitoring for all approved devices
        """
        logger.info("Starting port monitoring scan...")
        
        try:
            session = self.db.get_session()
            
            # Get all approved devices
            approved_devices = session.query(KnownDevice).filter_by(
                status='approved'
            ).all()
            
            if not approved_devices:
                logger.info("No approved devices to scan")
                session.close()
                return
            
            logger.info(f"Scanning {len(approved_devices)} approved device(s)")
            
            for device in approved_devices:
                self._scan_device(device)
            
            session.close()
        
        except Exception as e:
            logger.error(f"❌ Port monitoring failed: {e}", exc_info=True)
            if 'session' in locals():
                session.close()
    
    def _scan_device(self, device: KnownDevice):
        """
        Scan single device and detect changes
        """
        logger.debug(f"Scanning device: {device.mac} @ {device.ip}")
        
        try:
            # Perform scan
            success, scan_result = self.scanner.scan_host(device.ip, device.mac)
            
            if not success:
                logger.warning(f"Failed to scan {device.ip}: {scan_result.get('error')}")
                return
            
            # Save scan result to database
            session = self.db.get_session()
            
            # Get previous scan
            last_scan = session.query(PortScanHistory).filter_by(
                device_mac=device.mac
            ).order_by(PortScanHistory.timestamp.desc()).first()
            
            # Get current open ports
            current_ports = set(scan_result['open_ports'])
            previous_ports = set() if not last_scan else set(
                json.loads(last_scan.open_ports)
            )
            
            # Detect changes
            new_ports = current_ports - previous_ports
            closed_ports = previous_ports - current_ports
            
            # Record scan
            history = PortScanHistory(
                device_mac=device.mac,
                timestamp=datetime.utcnow(),
                open_ports=json.dumps(sorted(list(current_ports))),
                services=json.dumps(scan_result['services']),
                scan_status='success'
            )
            session.add(history)
            session.commit()
            
            # Alert if changes detected
            if new_ports or closed_ports:
                logger.warning(
                    f"Port changes detected for {device.mac}:"
                    f" new={new_ports}, closed={closed_ports}"
                )
                self.alert.send_port_change_alert(
                    device_mac=device.mac,
                    device_ip=device.ip,
                    new_ports=sorted(list(new_ports)),
                    closed_ports=sorted(list(closed_ports))
                )
            
            logger.debug(
                f"✓ Scan complete for {device.ip}: "
                f"{len(current_ports)} ports open"
            )
            
            session.close()
        
        except Exception as e:
            logger.error(f"Failed to scan device {device.mac}: {e}")
            if 'session' in locals():
                session.close()


def test_port_monitor():
    """Test port monitoring"""
    from config import init_config
    from db import init_database
    
    print("Initializing port monitor test...")
    init_config()
    init_database()
    
    monitor = PortMonitor()
    monitor.run()


if __name__ == '__main__':
    test_port_monitor()
