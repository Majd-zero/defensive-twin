"""
Passive WiFi Threat Detection Module
Monitors for deauth floods and rogue APs using Monitor mode
CRITICAL SECURITY: This module ONLY performs passive sniffing - NO packet injection whatsoever
"""

import subprocess
import re
import json
import struct
import socket
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from config import get_config, get_logger
from db import WiFiThreatEvent, get_db
from notifications.telegram_alert import TelegramAlert

logger = get_logger(__name__)


class WiFiThreatException(Exception):
    """Base exception for WiFi threat detection"""
    pass


class MonitorModeManager:
    """
    Manages WiFi interface monitor mode
    PASSIVE ONLY - no packet injection
    """
    
    def __init__(self, interface: str):
        self.interface = interface
        self.original_state = None
    
    def enable_monitor_mode(self) -> bool:
        """
        Enable monitor mode on wireless interface
        PASSIVE LISTENING ONLY
        """
        try:
            logger.info(f"Enabling monitor mode on {self.interface}...")
            
            # Check current mode
            result = subprocess.run(
                ['iw', 'dev', self.interface, 'link'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            if 'Connected' in result.stdout or 'SSID' in result.stdout:
                logger.info(f"Interface is in managed mode")
                self.original_state = 'managed'
            
            # Set monitor mode using iw (preferred over airmon-ng for cleaner operation)
            subprocess.run(
                ['sudo', 'iw', 'dev', self.interface, 'set', 'monitor'],
                check=True,
                capture_output=True,
                timeout=5
            )
            
            logger.info(f"✓ Monitor mode enabled on {self.interface}")
            return True
        
        except subprocess.CalledProcessError as e:
            logger.error(f"❌ Failed to enable monitor mode: {e.stderr}")
            return False
        except Exception as e:
            logger.error(f"❌ Monitor mode error: {e}")
            return False
    
    def disable_monitor_mode(self) -> bool:
        """
        Return interface to managed mode after detection is complete
        """
        try:
            logger.info(f"Restoring {self.interface} to managed mode...")
            
            # Restore managed mode
            subprocess.run(
                ['sudo', 'iw', 'dev', self.interface, 'set', 'manage'],
                check=False,  # Don't fail if already managed
                capture_output=True,
                timeout=5
            )
            
            logger.info(f"✓ Interface {self.interface} restored to managed mode")
            return True
        
        except Exception as e:
            logger.warning(f"⚠ Failed to restore managed mode: {e}")
            return False


class FrameParser:
    """
    Parses WiFi frames captured by tshark
    Focus on Beacon and Deauthentication frames
    """
    
    # Frame type constants
    FRAME_TYPE_BEACON = 0x80
    FRAME_TYPE_DEAUTH = 0xC0
    FRAME_TYPE_DISASSOC = 0xA0
    
    @staticmethod
    def parse_tshark_output(tshark_line: str) -> Optional[Dict]:
        """
        Parse single line of tshark JSON output
        """
        try:
            # tshark outputs JSON when using -T json
            frame_data = json.loads(tshark_line)
            
            return {
                'timestamp': frame_data.get('_source', {}).get('layers', {}).get('frame', {}).get('frame_time'),
                'source_mac': frame_data.get('_source', {}).get('layers', {}).get('wlan', {}).get('wlan_sa'),
                'dest_mac': frame_data.get('_source', {}).get('layers', {}).get('wlan', {}).get('wlan_da'),
                'bssid': frame_data.get('_source', {}).get('layers', {}).get('wlan', {}).get('wlan_bssid'),
                'frame_type': frame_data.get('_source', {}).get('layers', {}).get('wlan', {}).get('wlan_fc_type'),
                'raw_data': frame_data
            }
        except (json.JSONDecodeError, KeyError):
            return None


class PassiveWiFiSniffer:
    """
    Captures WiFi frames using tshark in monitor mode
    PASSIVE ONLY - listens to frames on the air
    """
    
    def __init__(self, interface: str, target_bssid: str, duration: int = 30):
        """
        Initialize sniffer
        duration: seconds to listen
        """
        self.interface = interface
        self.target_bssid = target_bssid.upper().replace('-', ':')
        self.duration = duration
    
    def sniff(self) -> Tuple[bool, List[Dict]]:
        """
        Sniff WiFi frames using tshark
        Returns: (success: bool, frames: list)
        
        CRITICAL: This only LISTENS to frames. Zero injection.
        """
        try:
            logger.debug(f"Starting passive WiFi sniffer on {self.interface} for {self.duration}s")
            
            # tshark filter to capture WiFi frames relevant to our network
            # Focus on: Beacons, Deauth, Disassoc from the target BSSID area
            wlan_filter = (
                f'(wlan.bssid=={self.target_bssid} or '
                f'wlan.da=={self.target_bssid} or '
                f'wlan.sa=={self.target_bssid}) and '
                f'(wlan.fc.type_subtype==0x08 or '  # Beacon
                f'wlan.fc.type_subtype==0xc0 or '  # Deauth
                f'wlan.fc.type_subtype==0xa0)'  # Disassoc
            )
            
            cmd = [
                'sudo', 'tshark',
                '-i', self.interface,
                '-a', f'duration:{self.duration}',
                '-f', wlan_filter,
                '-T', 'json',  # JSON output
                '-l'  # Line-buffered
            ]
            
            frames = []
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.duration + 10
            )
            
            if result.returncode != 0 and result.returncode != 1:
                logger.warning(f"tshark returned code {result.returncode}")
            
            # Parse JSON output
            for line in result.stdout.strip().split('\n'):
                if line.strip() and line.startswith('['):
                    try:
                        # tshark outputs array of frames
                        parsed_frames = json.loads(line)
                        for frame_json in parsed_frames:
                            frame = self._extract_frame_info(frame_json)
                            if frame:
                                frames.append(frame)
                    except json.JSONDecodeError:
                        pass
            
            logger.debug(f"Captured {len(frames)} relevant frames")
            return True, frames
        
        except subprocess.TimeoutExpired:
            logger.warning("tshark capture timed out")
            return False, []
        except FileNotFoundError:
            logger.error("tshark not found. Install with: sudo apt-get install tshark")
            return False, []
        except Exception as e:
            logger.error(f"WiFi sniffing error: {e}")
            return False, []
    
    def _extract_frame_info(self, frame_json: Dict) -> Optional[Dict]:
        """Extract relevant information from captured frame"""
        try:
            layers = frame_json.get('_source', {}).get('layers', {})
            wlan = layers.get('wlan', [{}])[0] if isinstance(layers.get('wlan'), list) else layers.get('wlan', {})
            frame_info = layers.get('frame', [{}])[0] if isinstance(layers.get('frame'), list) else layers.get('frame', {})
            
            return {
                'timestamp': frame_info.get('frame_time'),
                'source': wlan.get('wlan_sa'),
                'dest': wlan.get('wlan_da'),
                'bssid': wlan.get('wlan_bssid'),
                'type': wlan.get('wlan_fc_type'),
                'subtype': wlan.get('wlan_fc_subtype'),
                'ssid': wlan.get('wlan_ssid'),
                'raw': frame_json
            }
        except (KeyError, IndexError, TypeError):
            return None


class WiFiThreatDetector:
    """
    Main WiFi threat detection engine
    Detects: Deauth floods, Rogue APs, anomalies
    """
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.alert = TelegramAlert()
        
        self.target_bssid = self.config.router_bssid
        self.interface = self.config.wifi_interface
        self.deauth_threshold = self.config.deauth_threshold  # 10 frames
        self.deauth_window = self.config.deauth_window  # 30 seconds
    
    def run(self):
        """Execute WiFi threat detection"""
        logger.info(f"Starting WiFi threat detection on {self.interface}")
        logger.info(f"Target BSSID: {self.target_bssid}")
        
        monitor_manager = None
        
        try:
            # Enable monitor mode
            monitor_manager = MonitorModeManager(self.interface)
            if not monitor_manager.enable_monitor_mode():
                raise WiFiThreatException("Failed to enable monitor mode")
            
            # Perform passive sniffing
            sniffer = PassiveWiFiSniffer(
                self.interface,
                self.target_bssid,
                duration=30
            )
            
            success, frames = sniffer.sniff()
            
            if not success:
                raise WiFiThreatException("WiFi sniffing failed")
            
            if not frames:
                logger.debug("No relevant frames captured")
                return
            
            # Analyze frames for threats
            self._analyze_frames(frames)
        
        except WiFiThreatException as e:
            logger.error(f"❌ WiFi threat detection error: {e}")
        except Exception as e:
            logger.error(f"❌ Unexpected error in WiFi detection: {e}", exc_info=True)
        
        finally:
            # Always restore managed mode
            if monitor_manager:
                monitor_manager.disable_monitor_mode()
    
    def _analyze_frames(self, frames: List[Dict]):
        """
        Analyze captured frames for threats
        """
        logger.debug(f"Analyzing {len(frames)} frames")
        
        # Group deauth frames by time window
        deauth_frames = defaultdict(list)
        rogue_ap_candidates = []
        
        for frame in frames:
            subtype = frame.get('subtype')
            
            # Deauth frames (subtype 0xc0)
            if subtype == '0xc0':
                timestamp = datetime.fromisoformat(frame['timestamp'].replace('Z', '+00:00'))
                deauth_frames[timestamp].append(frame)
            
            # Beacon frames - check for rogue AP
            elif frame.get('type') == 0x80 and frame.get('ssid'):
                # Check if BSSID matches our target
                if frame['bssid'].upper() != self.target_bssid.upper():
                    # Different BSSID, same SSID = potential rogue AP
                    rogue_ap_candidates.append(frame)
        
        # Check for deauth flood
        if deauth_frames:
            self._detect_deauth_flood(deauth_frames)
        
        # Check for rogue APs
        if rogue_ap_candidates:
            self._detect_rogue_ap(rogue_ap_candidates)
    
    def _detect_deauth_flood(self, deauth_frames: Dict):
        """Detect deauthentication flood attack"""
        logger.debug("Checking for deauth flood...")
        
        # Check deauth frame density
        timestamps = sorted(deauth_frames.keys())
        
        if not timestamps:
            return
        
        time_window_start = timestamps[0]
        time_window_end = time_window_start + timedelta(seconds=self.deauth_window)
        
        frames_in_window = sum(
            len(frames) for ts, frames in deauth_frames.items()
            if time_window_start <= ts <= time_window_end
        )
        
        if frames_in_window >= self.deauth_threshold:
            logger.warning(
                f"🚨 DEAUTH FLOOD DETECTED: {frames_in_window} frames "
                f"in {self.deauth_window} seconds"
            )
            
            # Save event
            self._save_threat_event(
                event_type='deauth_flood',
                severity='critical',
                frame_count=frames_in_window,
                details={
                    'threshold': self.deauth_threshold,
                    'detected': frames_in_window,
                    'time_window': self.deauth_window
                }
            )
            
            # Send alert
            self.alert.send_deauth_flood_alert(
                frame_count=frames_in_window,
                window_seconds=self.deauth_window,
                target_bssid=self.target_bssid
            )
    
    def _detect_rogue_ap(self, rogue_candidates: List[Dict]):
        """Detect rogue/evil-twin access points"""
        logger.warning(f"🚨 ROGUE AP DETECTED: {len(rogue_candidates)} candidate(s)")
        
        for candidate in rogue_candidates:
            ssid = candidate.get('ssid', 'Unknown')
            bssid = candidate.get('bssid', 'Unknown')
            
            logger.warning(
                f"Rogue AP: SSID='{ssid}', BSSID={bssid} "
                f"(expected: {self.target_bssid})"
            )
            
            # Save event
            self._save_threat_event(
                event_type='rogue_ap',
                severity='critical',
                source_bssid=bssid,
                target_bssid=self.target_bssid,
                details={
                    'rogue_ssid': ssid,
                    'rogue_bssid': bssid,
                    'expected_bssid': self.target_bssid
                }
            )
            
            # Send alert
            self.alert.send_rogue_ap_alert(
                rogue_ssid=ssid,
                rogue_bssid=bssid,
                expected_bssid=self.target_bssid
            )
    
    def _save_threat_event(self, event_type: str, severity: str,
                          source_bssid: Optional[str] = None,
                          target_bssid: Optional[str] = None,
                          frame_count: Optional[int] = None,
                          details: Optional[Dict] = None):
        """Save threat event to database"""
        try:
            session = self.db.get_session()
            
            event = WiFiThreatEvent(
                timestamp=datetime.utcnow(),
                event_type=event_type,
                severity=severity,
                source_bssid=source_bssid,
                target_bssid=target_bssid,
                frame_count=frame_count,
                details=json.dumps(details or {}),
                alert_sent=True
            )
            
            session.add(event)
            session.commit()
            session.close()
            
            logger.info(f"✓ Threat event saved: {event_type}")
        
        except Exception as e:
            logger.error(f"Failed to save threat event: {e}")
            if 'session' in locals():
                session.close()


def test_wifi_threat_detector():
    """Test WiFi threat detection"""
    from config import init_config
    from db import init_database
    
    print("Initializing WiFi threat detector test...")
    print("⚠ This will require sudo privileges to enable monitor mode")
    print("⚠ Make sure tshark is installed: sudo apt-get install tshark\n")
    
    init_config()
    init_database()
    
    detector = WiFiThreatDetector()
    detector.run()


if __name__ == '__main__':
    test_wifi_threat_detector()
