"""
Telegram Alert System for Defensive Twin
Sends real-time alerts and periodic reports
"""

import asyncio
import json
from datetime import datetime, timedelta
from typing import Optional, Dict
from collections import defaultdict

from config import get_config, get_logger
from db import AlertLog, get_db

logger = get_logger(__name__)


class TelegramAlert:
    """
    Manages Telegram bot notifications
    """
    
    # Alert type severity emojis
    SEVERITY_EMOJI = {
        'critical': '🔴',
        'high': '🟠',
        'medium': '🟡',
        'low': '🟢',
        'info': '🔵'
    }
    
    # Alert rate limiting: (alert_type, cooldown_minutes)
    # Prevents flooding from repeated alerts of same type
    RATE_LIMITS = {
        'device_new': 5,
        'port_change': 10,
        'deauth_flood': 5,
        'rogue_ap': 5,
        'router_config_change': 60,
    }
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.token = self.config.telegram_token
        self.chat_id = self.config.telegram_chat_id
        
        # Check for required dependencies
        try:
            from telegram import Bot
            self.telegram_bot = Bot(token=self.token)
            self.use_telegram_bot = True
        except ImportError:
            logger.warning("python-telegram-bot not available. Will use requests fallback.")
            self.use_telegram_bot = False
        
        # Rate limiter: {alert_type: last_send_time}
        self.last_alert_time = defaultdict(lambda: datetime.utcnow() - timedelta(hours=1))
    
    def _should_send(self, alert_type: str) -> bool:
        """
        Check if alert should be sent based on rate limiting
        """
        if alert_type not in self.RATE_LIMITS:
            return True  # No rate limit for unknown types
        
        cooldown = self.RATE_LIMITS[alert_type]
        last_sent = self.last_alert_time.get(alert_type, datetime.utcnow() - timedelta(hours=1))
        time_since_last = (datetime.utcnow() - last_sent).total_seconds() / 60
        
        if time_since_last < cooldown:
            logger.debug(f"Rate limited: {alert_type} (cooldown: {cooldown}m)")
            return False
        
        self.last_alert_time[alert_type] = datetime.utcnow()
        return True
    
    def _format_message(self, title: str, severity: str, details: Dict) -> str:
        """
        Format alert message for Telegram
        """
        emoji = self.SEVERITY_EMOJI.get(severity, '❓')
        
        message = f"{emoji} *{title}*\n"
        message += f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        message += f"🔴 Severity: {severity.upper()}\n\n"
        
        for key, value in details.items():
            # Format key nicely
            key_formatted = key.replace('_', ' ').title()
            message += f"• {key_formatted}: `{value}`\n"
        
        return message
    
    async def _send_async(self, message: str):
        """
        Send message to Telegram asynchronously using Bot API
        """
        try:
            if self.use_telegram_bot:
                # Using python-telegram-bot library
                await self.telegram_bot.send_message(
                    chat_id=self.chat_id,
                    text=message,
                    parse_mode='Markdown'
                )
            else:
                # Using requests HTTP API
                import requests
                url = f'https://api.telegram.org/bot{self.token}/sendMessage'
                data = {
                    'chat_id': self.chat_id,
                    'text': message,
                    'parse_mode': 'Markdown'
                }
                response = requests.post(url, json=data, timeout=10)
                response.raise_for_status()
            
            return True
        except Exception as e:
            logger.error(f"❌ Failed to send Telegram alert: {e}")
            return False
    
    def send(self, alert_type: str, severity: str, title: str, details: Dict) -> bool:
        """
        Send alert to Telegram
        Thread-safe wrapper around async send
        """
        # Check rate limiting
        if not self._should_send(alert_type):
            return False
        
        try:
            message = self._format_message(title, severity, details)
            
            # Try async send
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            success = loop.run_until_complete(self._send_async(message))
            loop.close()
            
            # Log alert to database
            self._log_alert(alert_type, severity, message)
            
            return success
        
        except Exception as e:
            logger.error(f"Failed to send alert: {e}")
            return False
    
    def send_device_discovery(self, device):
        """
        Send new device discovery alert
        """
        details = {
            'MAC Address': device.mac,
            'IP Address': device.ip,
            'Vendor': device.vendor,
            'Hostname': device.hostname,
            'First Seen': device.timestamp.strftime('%Y-%m-%d %H:%M:%S')
        }
        
        return self.send(
            alert_type='device_new',
            severity='medium',
            title='🆕 New Device Detected',
            details=details
        )
    
    def send_port_change_alert(self, device_mac: str, device_ip: str, 
                              new_ports: list, closed_ports: list) -> bool:
        """
        Send port change alert
        """
        details = {
            'Device MAC': device_mac,
            'Device IP': device_ip,
            'New Ports': ', '.join(map(str, new_ports)) or 'None',
            'Closed Ports': ', '.join(map(str, closed_ports)) or 'None'
        }
        
        return self.send(
            alert_type='port_change',
            severity='high',
            title='🔧 Port Change Detected',
            details=details
        )
    
    def send_deauth_flood_alert(self, frame_count: int, window_seconds: int,
                               target_bssid: str) -> bool:
        """
        Send deauthentication flood alert
        """
        details = {
            'Deauth Frames': frame_count,
            'Time Window': f'{window_seconds}s',
            'Target BSSID': target_bssid,
            'Status': '🚨 Possible WiFi attack detected'
        }
        
        return self.send(
            alert_type='deauth_flood',
            severity='critical',
            title='🚨 Deauthentication Flood Detected',
            details=details
        )
    
    def send_rogue_ap_alert(self, rogue_ssid: str, rogue_bssid: str,
                           expected_bssid: str) -> bool:
        """
        Send rogue AP alert
        """
        details = {
            'Rogue SSID': rogue_ssid,
            'Rogue BSSID': rogue_bssid,
            'Expected BSSID': expected_bssid,
            'Status': '🚨 Potential Evil Twin AP'
        }
        
        return self.send(
            alert_type='rogue_ap',
            severity='critical',
            title='🚨 Rogue Access Point Detected',
            details=details
        )
    
    def send_router_config_change_alert(self, changes: Dict) -> bool:
        """
        Send router configuration change alert
        """
        details = {
            'Change Type': 'Router Security Settings',
            'Changes': json.dumps(changes, indent=2)
        }
        
        return self.send(
            alert_type='router_config_change',
            severity='high',
            title='⚙️ Router Configuration Changed',
            details=details
        )
    
    def send_test_alert(self) -> bool:
        """
        Send a test alert to verify Telegram connectivity
        """
        details = {
            'Status': 'Telegram connectivity verified ✓',
            'Timestamp': datetime.now().isoformat(),
            'System': 'Defensive Twin v1.0'
        }
        
        return self.send(
            alert_type='system_test',
            severity='info',
            title='✅ System Test Alert',
            details=details
        )
    
    def _log_alert(self, alert_type: str, severity: str, message: str) -> bool:
        """
        Log alert to database
        """
        try:
            session = self.db.get_session()
            
            alert = AlertLog(
                alert_type=alert_type,
                severity=severity,
                message=message,
                platform='telegram',
                delivery_status='sent'
            )
            session.add(alert)
            session.commit()
            session.close()
            
            logger.debug(f"Alert logged: {alert_type}")
            return True
        
        except Exception as e:
            logger.error(f"Failed to log alert: {e}")
            if 'session' in locals():
                session.close()
            return False


def test_telegram_alert():
    """Test Telegram connectivity"""
    from config import init_config
    from db import init_database
    
    print("Initializing Defensive Twin test...")
    init_config()
    init_database()
    
    alert = TelegramAlert()
    print(f"Telegram token: {alert.token[:10]}...")
    print(f"Telegram chat ID: {alert.chat_id}")
    
    print("\nSending test alert...")
    success = alert.send_test_alert()
    
    if success:
        print("✓ Test alert sent successfully!")
    else:
        print("❌ Failed to send test alert")


if __name__ == '__main__':
    test_telegram_alert()
