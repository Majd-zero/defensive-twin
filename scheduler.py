"""
APScheduler - Main Scheduler for Defensive Twin
Coordinates all monitoring modules with their respective intervals
"""

import sys
import signal
from datetime import datetime
import logging
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.cron import CronTrigger

from config import init_config, get_config, get_logger
from db import init_database, get_db

# Import all monitoring modules
from core.device_discovery import DeviceDiscovery
from core.port_monitor import PortMonitor
from core.router_audit import GenericRouterAudit
from core.wifi_threat_detector import WiFiThreatDetector
from notifications.telegram_alert import TelegramAlert

logger = get_logger(__name__)


class DefensiveTwinScheduler:
    """
    Main scheduler orchestrating all defensive monitoring
    """
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.scheduler = BackgroundScheduler()
        self.is_running = False
        
        # Initialize telegram for alerts
        self.telegram = TelegramAlert()
    
    def schedule_all_tasks(self):
        """Schedule all monitoring tasks"""
        logger.info("=" * 70)
        logger.info("DEFENSIVE TWIN - Home Network Defensive Monitoring System")
        logger.info("=" * 70)
        
        try:
            # Device Discovery (every 5 minutes)
            device_discovery_interval = self.config.device_discovery_interval
            logger.info(
                f"📱 Device Discovery scheduled every {device_discovery_interval}s"
            )
            self.scheduler.add_job(
                self._run_device_discovery,
                IntervalTrigger(seconds=device_discovery_interval),
                id='device_discovery',
                name='Device Discovery Scanner',
                max_instances=1
            )
            
            # Router Audit (every 24 hours)
            router_audit_enabled = self.config.get('router', 'enabled', True)
            if router_audit_enabled:
                router_audit_interval = self.config.router_audit_interval
                logger.info(
                    f"🔧 Router Hardening Audit scheduled every {router_audit_interval}s"
                )
                self.scheduler.add_job(
                    self._run_router_audit,
                    IntervalTrigger(seconds=router_audit_interval),
                    id='router_audit',
                    name='Router Hardening Audit',
                    max_instances=1
                )
            else:
                logger.info(
                    "⏸ Router Hardening Audit DISABLED (router.enabled=false in config.yaml) — skipping"
                )
            
            # Port Monitoring (every 1 hour)
            port_scan_interval = self.config.port_scan_interval
            logger.info(
                f"🔌 Port Monitoring scheduled every {port_scan_interval}s"
            )
            self.scheduler.add_job(
                self._run_port_monitor,
                IntervalTrigger(seconds=port_scan_interval),
                id='port_monitor',
                name='Port/Service Monitoring',
                max_instances=1
            )
            
            # WiFi Threat Detection (every 30 seconds)
            wifi_threat_interval = self.config.wifi_threat_interval
            logger.info(
                f"📡 WiFi Threat Detection scheduled every {wifi_threat_interval}s"
            )
            self.scheduler.add_job(
                self._run_wifi_threat_detector,
                IntervalTrigger(seconds=wifi_threat_interval),
                id='wifi_threat_detector',
                name='Passive WiFi Threat Detection',
                max_instances=1
            )
            
            # Daily Report (8 AM)
            logger.info("📊 Daily report scheduled for 08:00 AM")
            self.scheduler.add_job(
                self._run_daily_report,
                CronTrigger(hour=8, minute=0),
                id='daily_report',
                name='Daily Summary Report',
                max_instances=1
            )
            
            # Weekly Report (Monday 9 AM)
            logger.info("📈 Weekly report scheduled for Monday 09:00 AM")
            self.scheduler.add_job(
                self._run_weekly_report,
                CronTrigger(day_of_week='mon', hour=9, minute=0),
                id='weekly_report',
                name='Weekly Comprehensive Report',
                max_instances=1
            )
            
            logger.info("✓ All tasks scheduled successfully")
            logger.info("=" * 70)
        
        except Exception as e:
            logger.error(f"❌ Failed to schedule tasks: {e}", exc_info=True)
            raise
    
    def _run_device_discovery(self):
        """Scheduled Device Discovery task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Running Device Discovery...")
            discovery = DeviceDiscovery()
            discovery.run()
        except Exception as e:
            logger.error(f"❌ Device Discovery error: {e}", exc_info=True)
    
    def _run_port_monitor(self):
        """Scheduled Port Monitor task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Running Port Monitor...")
            monitor = PortMonitor()
            monitor.run()
        except Exception as e:
            logger.error(f"❌ Port Monitor error: {e}", exc_info=True)
    
    def _run_router_audit(self):
        """Scheduled Router Audit task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Running Router Hardening Audit...")
            audit = GenericRouterAudit()
            audit.run()
        except Exception as e:
            logger.error(f"❌ Router Audit error: {e}", exc_info=True)
    
    def _run_wifi_threat_detector(self):
        """Scheduled WiFi Threat Detection task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Running WiFi Threat Detection...")
            detector = WiFiThreatDetector()
            detector.run()
        except Exception as e:
            logger.error(f"❌ WiFi Threat Detection error: {e}", exc_info=True)
    
    def _run_daily_report(self):
        """Scheduled Daily Report task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Generating Daily Report...")
            from reports.generator import ReportGenerator
            generator = ReportGenerator()
            generator.generate_daily_report()
        except Exception as e:
            logger.error(f"❌ Daily Report error: {e}", exc_info=True)
    
    def _run_weekly_report(self):
        """Scheduled Weekly Report task"""
        try:
            logger.info("─" * 70)
            logger.info("▶ Generating Weekly Report...")
            from reports.generator import ReportGenerator
            generator = ReportGenerator()
            generator.generate_weekly_report()
        except Exception as e:
            logger.error(f"❌ Weekly Report error: {e}", exc_info=True)
    
    def start(self):
        """Start the scheduler"""
        try:
            self.scheduler.start()
            self.is_running = True
            logger.info("✓ Defensive Twin Scheduler STARTED")
            logger.info(f"🕐 System time: {datetime.now()}")
            logger.info("Press Ctrl+C to stop...")
        except Exception as e:
            logger.error(f"❌ Failed to start scheduler: {e}")
            raise
    
    def stop(self):
        """Stop the scheduler gracefully"""
        logger.info("\n" + "=" * 70)
        logger.info("Shutting down Defensive Twin...")
        
        if self.is_running:
            self.scheduler.shutdown()
            logger.info("✓ Scheduler stopped")
        
        logger.info("=" * 70)
    
    def print_job_status(self):
        """Print current job status"""
        jobs = self.scheduler.get_jobs()
        
        if not jobs:
            logger.info("No jobs scheduled")
            return
        
        logger.info("\nScheduled Jobs:")
        logger.info("─" * 70)
        for job in jobs:
            next_run = job.next_run_time if job.next_run_time else "Not scheduled"
            logger.info(f"  • {job.name}")
            logger.info(f"    ID: {job.id}")
            logger.info(f"    Next run: {next_run}")
        logger.info("─" * 70)


def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    logger.info("\n⚠ Received interrupt signal")
    sys.exit(0)


def main():
    """Main entry point"""
    try:
        # Initialize configuration and database
        logger.info("Initializing Defensive Twin...")
        init_config()
        init_database()
        
        # Create and schedule
        scheduler = DefensiveTwinScheduler()
        scheduler.schedule_all_tasks()
        scheduler.print_job_status()
        
        # Register signal handlers
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Send startup notification
        telegram = TelegramAlert()
        telegram.send(
            alert_type='system_startup',
            severity='info',
            title='✅ Defensive Twin Started',
            details={
                'Status': 'Monitoring system activated',
                'Timestamp': datetime.now().isoformat(),
                'System': 'Defensive Twin v1.0'
            }
        )
        
        # Start
        scheduler.start()
        
        # Keep running
        while True:
            pass
    
    except KeyboardInterrupt:
        logger.info("Keyboard interrupt received")
        scheduler.stop()
        
        # Send shutdown notification
        telegram = TelegramAlert()
        telegram.send(
            alert_type='system_shutdown',
            severity='info',
            title='🛑 Defensive Twin Stopped',
            details={
                'Status': 'Monitoring system deactivated',
                'Timestamp': datetime.now().isoformat()
            }
        )
    
    except Exception as e:
        logger.error(f"❌ Fatal error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == '__main__':
    main()
