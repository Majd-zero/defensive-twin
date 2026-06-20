"""
Database Models for Defensive Twin
Using SQLAlchemy ORM for database schema
"""

from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, Text, Float
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os

Base = declarative_base()


class KnownDevice(Base):
    """
    Tracks all known/approved devices on the home network
    """
    __tablename__ = 'known_devices'
    
    mac = Column(String(17), primary_key=True)  # MAC address format: AA:BB:CC:DD:EE:FF
    ip = Column(String(15))  # IPv4 address
    vendor = Column(String(255))  # Vendor name (from OUI lookup)
    hostname = Column(String(255))
    
    # Status: pending_review, approved, blocked
    status = Column(String(20), default='pending_review')
    
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    
    # Optional notes from user
    notes = Column(Text)
    
    def __repr__(self):
        return f"<KnownDevice(mac={self.mac}, ip={self.ip}, vendor={self.vendor}, status={self.status})>"


class RouterAuditLog(Base):
    """
    Logs of router security configuration audits
    """
    __tablename__ = 'router_audit_log'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Router settings snapshot
    wps_enabled = Column(Boolean)
    encryption_type = Column(String(50))  # WEP, WPA, WPA2, WPA3, Open, etc.
    firmware_version = Column(String(100))
    upnp_enabled = Column(Boolean)
    remote_mgmt_enabled = Column(Boolean)
    
    # Full HTML/JSON snapshot for forensics
    raw_snapshot = Column(Text)
    
    # Changes detected from previous scan
    changes = Column(Text)  # JSON format
    
    def __repr__(self):
        return f"<RouterAuditLog(timestamp={self.timestamp}, encryption={self.encryption_type})>"


class PortScanHistory(Base):
    """
    Tracks port scanning results over time for each device
    """
    __tablename__ = 'port_scan_history'
    
    id = Column(Integer, primary_key=True)
    device_mac = Column(String(17), index=True)  # Foreign key reference to known_devices.mac
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Open ports in JSON format: [22, 80, 443, ...]
    open_ports = Column(Text)  # JSON array
    
    # Service versions in JSON: {"22": "OpenSSH 7.4", "80": "Apache 2.4.6"}
    services = Column(Text)  # JSON dict
    
    # Scan status: success, timeout, error
    scan_status = Column(String(20), default='success')
    
    # Any errors during scan
    errors = Column(Text)
    
    def __repr__(self):
        return f"<PortScanHistory(device_mac={self.device_mac}, timestamp={self.timestamp})>"


class WiFiThreatEvent(Base):
    """
    Detects WiFi-level threats: Deauth floods, Rogue APs, etc.
    """
    __tablename__ = 'wifi_threat_events'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Event type: deauth_flood, rogue_ap, beacon_anomaly, etc.
    event_type = Column(String(50), index=True)
    
    # Threat severity: low, medium, high, critical
    severity = Column(String(20), default='medium')
    
    # BSSID/MAC involved in the threat (if applicable)
    source_bssid = Column(String(17))
    target_bssid = Column(String(17))  # Might be our own BSSID
    
    # Frame count or detailed metrics
    frame_count = Column(Integer)
    
    # Full event details (JSON)
    details = Column(Text)
    
    # Whether alert was sent for this event
    alert_sent = Column(Boolean, default=False)
    
    def __repr__(self):
        return f"<WiFiThreatEvent(timestamp={self.timestamp}, type={self.event_type}, severity={self.severity})>"


class AlertLog(Base):
    """
    Logs all alerts sent to user (Telegram, webhooks, etc.)
    """
    __tablename__ = 'alerts_sent'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Alert type: device_new, port_change, deauth_flood, rogue_ap, router_config_change, etc.
    alert_type = Column(String(50), index=True)
    
    # Severity: info, warning, critical
    severity = Column(String(20), default='warning')
    
    # Alert message text
    message = Column(Text)
    
    # Platform: telegram, webhook, email, etc.
    platform = Column(String(20), default='telegram')
    
    # Platform-specific ID (e.g., Telegram message ID)
    platform_message_id = Column(String(100))
    
    # Whether delivery was successful
    delivery_status = Column(String(20), default='pending')  # pending, sent, failed
    
    def __repr__(self):
        return f"<AlertLog(timestamp={self.timestamp}, type={self.alert_type}, platform={self.platform})>"


class SystemEvent(Base):
    """
    Logs system-level events for debugging/auditing
    """
    __tablename__ = 'system_events'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    
    # Event category: module_start, module_error, config_load, db_operation, etc.
    category = Column(String(50), index=True)
    
    # Event severity: debug, info, warning, error, critical
    level = Column(String(20), default='info')
    
    # Event source (which module)
    source = Column(String(50))
    
    # Event message
    message = Column(Text)
    
    # Additional context (JSON)
    context = Column(Text)
    
    def __repr__(self):
        return f"<SystemEvent(timestamp={self.timestamp}, category={self.category}, level={self.level})>"


# Database initialization and session management
class DatabaseManager:
    """
    Handles database connections and session management
    """
    
    def __init__(self, db_url='sqlite:///db/defensive_twin.db'):
        self.db_url = db_url
        self.engine = None
        self.Session = None
    
    def initialize(self):
        """Create engine and tables"""
        self.engine = create_engine(
            self.db_url,
            connect_args={'check_same_thread': False} if 'sqlite' in self.db_url else {},
            echo=False
        )
        self.Session = sessionmaker(bind=self.engine)
        
        # Create all tables
        Base.metadata.create_all(self.engine)
        print(f"✓ Database initialized: {self.db_url}")
    
    def get_session(self):
        """Get a new database session"""
        if self.Session is None:
            raise RuntimeError("Database not initialized. Call initialize() first.")
        return self.Session()
    
    def close(self):
        """Close all connections"""
        if self.engine:
            self.engine.dispose()


# Global database manager instance
db_manager = None


def init_database(db_path='db/defensive_twin.db'):
    """
    Initialize the database globally
    """
    global db_manager
    
    # Create db directory if it doesn't exist
    os.makedirs(os.path.dirname(db_path) or '.', exist_ok=True)
    
    db_url = f'sqlite:///{db_path}'
    db_manager = DatabaseManager(db_url)
    db_manager.initialize()
    
    return db_manager


def get_db():
    """Get global database manager"""
    if db_manager is None:
        raise RuntimeError("Database not initialized. Call init_database() first.")
    return db_manager
