"""
Configuration loader and manager for Defensive Twin
Handles loading config.yaml and secrets.env
"""

import os
import sys
from pathlib import Path
import yaml
from dotenv import load_dotenv


class ConfigManager:
    """
    Centralized configuration manager
    Loads config.yaml and secrets.env
    """
    
    def __init__(self, config_dir='config'):
        self.config_dir = Path(config_dir)
        self.config_file = self.config_dir / 'config.yaml'
        self.secrets_file = self.config_dir / 'secrets.env'
        
        self.config = {}
        self.load_all()
    
    def load_all(self):
        """Load configuration and secrets"""
        self._load_secrets()
        self._load_config()
        self._validate_config()
    
    def _load_secrets(self):
        """Load secrets from .env file"""
        if self.secrets_file.exists():
            load_dotenv(self.secrets_file)
        else:
            print(f"⚠ Warning: {self.secrets_file} not found.")
            print(f"  Please copy config/secrets.env.example to config/secrets.env and fill in your values.")
    
    def _load_config(self):
        """Load configuration from YAML"""
        if not self.config_file.exists():
            raise FileNotFoundError(f"Configuration file not found: {self.config_file}")
        
        with open(self.config_file, 'r') as f:
            self.config = yaml.safe_load(f)
        
        if not self.config:
            raise ValueError(f"Configuration file is empty: {self.config_file}")
        
        print(f"✓ Configuration loaded from {self.config_file}")
    
    def _validate_config(self):
        """Validate critical configuration values"""
        required_keys = ['wifi', 'router', 'telegram', 'monitoring', 'database']
        
        for key in required_keys:
            if key not in self.config:
                raise ValueError(f"Missing required config section: {key}")
        
        # Check WiFi BSSID
        if self.config['wifi'].get('router_bssid') == '00:11:22:33:44:55':
            raise ValueError(
                "❌ CRITICAL: router_bssid is still default! "
                "Please set your actual router BSSID in config/config.yaml"
            )
        
        # Check Telegram token
        token = os.getenv(self.config['telegram'].get('token_env_var'))
        if not token or token == 'your_bot_token_here':
            raise ValueError(
                "❌ CRITICAL: Telegram bot token not configured! "
                "Please set TELEGRAM_BOT_TOKEN in config/secrets.env"
            )
        
        # Check Telegram chat ID
        chat_id = os.getenv(self.config['telegram'].get('chat_id_env_var'))
        if not chat_id or chat_id == '123456789':
            raise ValueError(
                "❌ CRITICAL: Telegram chat ID not configured! "
                "Please set TELEGRAM_CHAT_ID in config/secrets.env"
            )
        
        print("✓ Configuration validation passed")
    
    # Getter methods for easy access
    def get(self, section, key=None, default=None):
        """Get config value: config.get('wifi', 'router_bssid')"""
        if section not in self.config:
            return default
        
        if key is None:
            return self.config[section]
        
        return self.config[section].get(key, default)
    
    def get_env(self, env_var_name, default=None):
        """Get environment variable value"""
        return os.getenv(env_var_name, default)
    
    @property
    def router_bssid(self):
        return self.get('wifi', 'router_bssid')
    
    @property
    def wifi_interface(self):
        return self.get('wifi', 'interface')
    
    @property
    def network_range(self):
        return self.get('wifi', 'network_range')
    
    @property
    def router_ip(self):
        return self.get('router', 'ip')
    
    @property
    def router_username(self):
        return self.get('router', 'username')
    
    @property
    def router_password(self):
        return self.get_env(self.get('router', 'password_env_var'))
    
    @property
    def telegram_token(self):
        return self.get_env(self.config['telegram']['token_env_var'])
    
    @property
    def telegram_chat_id(self):
        return self.get_env(self.config['telegram']['chat_id_env_var'])
    
    @property
    def device_discovery_interval(self):
        return self.get('monitoring', 'device_discovery_interval', 300)
    
    @property
    def router_audit_interval(self):
        return self.get('monitoring', 'router_audit_interval', 86400)
    
    @property
    def port_scan_interval(self):
        return self.get('monitoring', 'port_scan_interval', 3600)
    
    @property
    def wifi_threat_interval(self):
        return self.get('monitoring', 'wifi_threat_interval', 30)
    
    @property
    def database_path(self):
        return self.get('database', 'path', 'db/defensive_twin.db')
    
    @property
    def log_file(self):
        return self.get('logging', 'log_file', 'logs/defensive_twin.log')
    
    @property
    def log_level(self):
        return self.get('logging', 'level', 'INFO')
    
    @property
    def deauth_threshold(self):
        return self.get('wifi_threat_detection', 'deauth_threshold', 10)
    
    @property
    def deauth_window(self):
        return self.get('wifi_threat_detection', 'deauth_window', 30)


# Global config instance
_config = None


def init_config(config_dir='config'):
    """Initialize global config"""
    global _config
    _config = ConfigManager(config_dir)
    return _config


def get_config():
    """Get global config instance"""
    if _config is None:
        raise RuntimeError("Config not initialized. Call init_config() first.")
    return _config
