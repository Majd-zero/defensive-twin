"""
Centralized Logging Configuration for Defensive Twin
"""

import logging
import logging.handlers
import os
from pathlib import Path
from datetime import datetime


class LoggerSetup:
    """
    Centralized logger configuration
    """
    
    def __init__(self, name, log_file='logs/defensive_twin.log', level='INFO'):
        self.name = name
        self.log_file = Path(log_file)
        self.level = getattr(logging, level.upper(), logging.INFO)
        
        # Create logs directory if needed
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        
        self.logger = logging.getLogger(name)
        self.setup()
    
    def setup(self):
        """Configure logger with both file and console handlers"""
        if self.logger.handlers:
            return  # Already configured
        
        self.logger.setLevel(self.level)
        
        # Format
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # File handler (rotating)
        try:
            file_handler = logging.handlers.RotatingFileHandler(
                self.log_file,
                maxBytes=10_000_000,  # 10 MB
                backupCount=5
            )
            file_handler.setLevel(self.level)
            file_handler.setFormatter(formatter)
            self.logger.addHandler(file_handler)
        except Exception as e:
            print(f"❌ Failed to setup file logging: {e}")
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(self.level)
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)
        
        return self.logger
    
    def get_logger(self):
        return self.logger


# Global logger instances
_loggers = {}


def get_logger(name, log_file='logs/defensive_twin.log', level='INFO'):
    """
    Get or create a named logger
    Usage: logger = get_logger(__name__)
    """
    if name not in _loggers:
        setup = LoggerSetup(name, log_file, level)
        _loggers[name] = setup.get_logger()
    
    return _loggers[name]
