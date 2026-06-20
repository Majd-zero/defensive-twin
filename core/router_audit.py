"""
Router Hardening Audit Module
Checks and monitors router security configuration
"""

import json
import hashlib
import requests
from datetime import datetime
from typing import Dict, Optional
from urllib.parse import urljoin
from bs4 import BeautifulSoup

from config import get_config, get_logger
from db import RouterAuditLog, get_db
from notifications.telegram_alert import TelegramAlert

logger = get_logger(__name__)


class RouterAuditException(Exception):
    """Base exception for router audit errors"""
    pass


class RouterConnector:
    """
    Generic router connector
    Should be extended for specific router models
    """
    
    def __init__(self, router_ip: str, username: str, password: str, timeout: int = 10):
        self.router_ip = router_ip
        self.router_url = f'http://{router_ip}'
        self.username = username
        self.password = password
        self.timeout = timeout
        
        # Disable SSL warnings for self-signed certs
        requests.packages.urllib3.disable_warnings(
            requests.packages.urllib3.exceptions.InsecureRequestWarning
        )
    
    def login(self) -> bool:
        """
        Attempt to login to router
        Override in subclasses for specific router models
        """
        try:
            # Basic HTTP Auth attempt
            response = requests.get(
                self.router_url,
                auth=(self.username, self.password),
                verify=False,
                timeout=self.timeout
            )
            return response.status_code == 200
        except Exception as e:
            logger.error(f"Router login failed: {e}")
            return False
    
    def get_config_page(self, path: str = '/') -> Optional[str]:
        """
        Get router configuration page (HTML)
        """
        try:
            response = requests.get(
                urljoin(self.router_url, path),
                auth=(self.username, self.password),
                verify=False,
                timeout=self.timeout
            )
            if response.status_code == 200:
                return response.text
        except Exception as e:
            logger.error(f"Failed to fetch router config page: {e}")
        
        return None


class GenericRouterAudit:
    """
    Generic router audit (works with most routers)
    Looks for common security settings in config pages
    """
    
    # Security settings to check
    SECURITY_CHECKS = {
        'wps_enabled': {
            'description': 'WPS (WiFi Protected Setup)',
            'ideal_value': False,
            'risk': 'WPS is vulnerable to brute-force attacks'
        },
        'encryption_type': {
            'description': 'WiFi Encryption',
            'ideal_value': 'WPA3',  # Fallback: WPA2
            'risk': 'Weak encryption enables packet capture'
        },
        'default_password': {
            'description': 'Default admin password',
            'ideal_value': False,
            'risk': 'Default credentials allow unauthorized access'
        },
        'upnp_enabled': {
            'description': 'UPnP (Universal Plug and Play)',
            'ideal_value': False,
            'risk': 'UPnP can be exploited for port mapping attacks'
        },
        'remote_mgmt_enabled': {
            'description': 'Remote management',
            'ideal_value': False,
            'risk': 'Remote access allows remote attacks'
        },
        'firmware_up_to_date': {
            'description': 'Firmware version',
            'ideal_value': True,
            'risk': 'Outdated firmware has known vulnerabilities'
        }
    }
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.connector = RouterConnector(
            router_ip=self.config.router_ip,
            username=self.config.router_username,
            password=self.config.router_password
        )
        self.alert = TelegramAlert()
    
    def run(self):
        """Execute router security audit"""
        logger.info("Starting router hardening audit...")
        
        try:
            # Test connection
            if not self.connector.login():
                logger.error("❌ Failed to connect to router")
                raise RouterAuditException("Router connection failed")
            
            logger.info("✓ Connected to router")
            
            # Get configuration
            config_page = self.connector.get_config_page()
            if not config_page:
                raise RouterAuditException("Failed to retrieve router config")
            
            # Parse security settings
            settings = self._parse_config(config_page)
            
            # Compare with baseline
            changes = self._detect_changes(settings)
            
            # Save audit log
            self._save_audit_log(settings, changes, config_page)
            
            # Alert on changes
            if changes:
                logger.warning(f"Router configuration changes detected: {changes}")
                self.alert.send_router_config_change_alert(changes)
            else:
                logger.info("No security changes detected")
        
        except RouterAuditException as e:
            logger.error(f"❌ Router audit failed: {e}")
        except Exception as e:
            logger.error(f"❌ Unexpected error during router audit: {e}", exc_info=True)
    
    def _parse_config(self, html_content: str) -> Dict:
        """
        Parse router configuration from HTML
        This is a generic parser; specific routers may need custom parsers
        """
        settings = {}
        
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Look for common patterns in HTML
            # This is router-agnostic; extend for specific models
            
            # WPS Detection
            if any(text in html_content.lower() for text in ['wps enabled', 'wps on']):
                settings['wps_enabled'] = True
            elif any(text in html_content.lower() for text in ['wps disabled', 'wps off']):
                settings['wps_enabled'] = False
            
            # Encryption type
            for encryption in ['WPA3', 'WPA2', 'WPA', 'WEP', 'Open']:
                if encryption in html_content or encryption.lower() in html_content.lower():
                    settings['encryption_type'] = encryption
                    break
            
            # UPnP
            if any(text in html_content.lower() for text in ['upnp enabled', 'upnp on']):
                settings['upnp_enabled'] = True
            elif any(text in html_content.lower() for text in ['upnp disabled', 'upnp off']):
                settings['upnp_enabled'] = False
            
            # Remote management
            if any(text in html_content.lower() for text in ['remote management', 'remote access']):
                if 'enabled' in html_content.lower():
                    settings['remote_mgmt_enabled'] = True
                else:
                    settings['remote_mgmt_enabled'] = False
            
            # Get firmware version if visible
            firmware_match = None
            for pattern in ['firmware version:', 'fw version:', 'software version:']:
                if pattern in html_content.lower():
                    idx = html_content.lower().find(pattern)
                    firmware_match = html_content[idx:idx+100]
                    break
            
            if firmware_match:
                # Extract version (usually: X.X.X format)
                import re
                version_match = re.search(r'(\d+\.\d+\.\d+)', firmware_match)
                if version_match:
                    settings['firmware_version'] = version_match.group(1)
            
            settings['scan_timestamp'] = datetime.utcnow().isoformat()
            
            logger.debug(f"Parsed router settings: {settings}")
            return settings
        
        except Exception as e:
            logger.error(f"Failed to parse router config: {e}")
            return {'error': str(e)}
    
    def _detect_changes(self, current_settings: Dict) -> Dict:
        """
        Compare current settings with last audit
        Return dict of changes
        """
        try:
            session = self.db.get_session()
            
            # Get last audit
            last_audit = session.query(RouterAuditLog).order_by(
                RouterAuditLog.timestamp.desc()
            ).first()
            
            if not last_audit:
                logger.info("First router audit (no baseline to compare)")
                session.close()
                return {}  # No baseline, no changes
            
            # Compare security settings
            changes = {}
            
            for key, value in current_settings.items():
                if key == 'scan_timestamp':
                    continue
                
                # Get last value
                last_value = getattr(last_audit, key, None)
                
                if last_value != value:
                    # Safety check: only alert on negative security changes
                    if key == 'wps_enabled' and value == True and last_value != True:
                        changes[key] = f'WPS disabled → ENABLED (security risk!)'
                    elif key == 'upnp_enabled' and value == True and last_value != True:
                        changes[key] = f'UPnP disabled → ENABLED (security risk!)'
                    elif key == 'remote_mgmt_enabled' and value == True and last_value != True:
                        changes[key] = f'Remote mgmt disabled → ENABLED (security risk!)'
                    elif key == 'encryption_type':
                        changes[key] = f'{last_value} → {value}'
            
            session.close()
            return changes
        
        except Exception as e:
            logger.error(f"Failed to detect changes: {e}")
            return {}
    
    def _save_audit_log(self, settings: Dict, changes: Dict, html_snapshot: str):
        """Save audit result to database"""
        try:
            session = self.db.get_session()
            
            audit = RouterAuditLog(
                timestamp=datetime.utcnow(),
                wps_enabled=settings.get('wps_enabled'),
                encryption_type=settings.get('encryption_type'),
                firmware_version=settings.get('firmware_version'),
                upnp_enabled=settings.get('upnp_enabled'),
                remote_mgmt_enabled=settings.get('remote_mgmt_enabled'),
                raw_snapshot=html_snapshot[:10000],  # Store first 10k chars
                changes=json.dumps(changes)
            )
            
            session.add(audit)
            session.commit()
            session.close()
            
            logger.info("✓ Router audit saved to database")
        
        except Exception as e:
            logger.error(f"Failed to save audit log: {e}")
            if 'session' in locals():
                session.close()


def test_router_audit():
    """Test router audit"""
    from config import init_config
    from db import init_database
    
    print("Initializing router audit test...")
    init_config()
    init_database()
    
    audit = GenericRouterAudit()
    audit.run()


if __name__ == '__main__':
    test_router_audit()
