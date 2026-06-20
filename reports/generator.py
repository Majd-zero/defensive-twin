"""
Report Generator - Produces Daily and Weekly HTML/Markdown Reports
"""

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List

from jinja2 import Environment, FileSystemLoader

from config import get_config, get_logger
from db import (
    KnownDevice, RouterAuditLog, PortScanHistory,
    WiFiThreatEvent, AlertLog, SystemEvent, get_db
)

logger = get_logger(__name__)


class ReportGenerator:
    """
    Generates comprehensive security reports in HTML and Markdown formats
    """
    
    def __init__(self):
        self.config = get_config()
        self.db = get_db()
        self.output_dir = Path('reports/output')
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Setup Jinja2 template engine
        self.jinja_env = Environment(
            loader=FileSystemLoader('reports/templates')
        )
    
    def generate_daily_report(self) -> bool:
        """Generate daily digest report"""
        logger.info("Generating daily report...")
        
        try:
            # Collect data for last 24 hours
            data = self._collect_daily_data()
            
            # Render HTML
            html_report = self._render_daily_html(data)
            markdown_report = self._render_daily_markdown(data)
            
            # Save reports
            timestamp = datetime.now().strftime('%Y-%m-%d')
            html_path = self.output_dir / f'daily_{timestamp}.html'
            md_path = self.output_dir / f'daily_{timestamp}.md'
            
            html_path.write_text(html_report)
            md_path.write_text(markdown_report)
            
            logger.info(f"✓ Daily report saved: {html_path}")
            return True
        
        except Exception as e:
            logger.error(f"❌ Failed to generate daily report: {e}", exc_info=True)
            return False
    
    def generate_weekly_report(self) -> bool:
        """Generate comprehensive weekly report"""
        logger.info("Generating weekly report...")
        
        try:
            # Collect data for last 7 days
            data = self._collect_weekly_data()
            
            # Render HTML
            html_report = self._render_weekly_html(data)
            markdown_report = self._render_weekly_markdown(data)
            
            # Save reports
            timestamp = datetime.now().strftime('%Y-W%W')  # Year-Week number
            html_path = self.output_dir / f'weekly_{timestamp}.html'
            md_path = self.output_dir / f'weekly_{timestamp}.md'
            
            html_path.write_text(html_report)
            md_path.write_text(markdown_report)
            
            logger.info(f"✓ Weekly report saved: {html_path}")
            return True
        
        except Exception as e:
            logger.error(f"❌ Failed to generate weekly report: {e}", exc_info=True)
            return False
    
    def _collect_daily_data(self) -> Dict:
        """Collect data for daily report (last 24 hours)"""
        session = self.db.get_session()
        now = datetime.utcnow()
        yesterday = now - timedelta(hours=24)
        
        try:
            data = {
                'timestamp': now.isoformat(),
                'period': 'Daily',
                'date_range': f'{yesterday.strftime("%Y-%m-%d %H:%M")} to {now.strftime("%Y-%m-%d %H:%M")}',
                
                # Device statistics
                'total_devices': session.query(KnownDevice).count(),
                'approved_devices': session.query(KnownDevice).filter_by(status='approved').count(),
                'pending_devices': session.query(KnownDevice).filter_by(status='pending_review').count(),
                'blocked_devices': session.query(KnownDevice).filter_by(status='blocked').count(),
                
                # New devices discovered
                'new_devices': session.query(KnownDevice).filter(
                    KnownDevice.first_seen >= yesterday
                ).all(),
                
                # Recent alerts
                'recent_alerts': session.query(AlertLog).filter(
                    AlertLog.timestamp >= yesterday
                ).all(),
                
                # WiFi threat events
                'threat_events': session.query(WiFiThreatEvent).filter(
                    WiFiThreatEvent.timestamp >= yesterday
                ).all(),
                
                # Port changes
                'port_changes': session.query(PortScanHistory).filter(
                    PortScanHistory.timestamp >= yesterday
                ).all(),
                
                # System events
                'system_events': session.query(SystemEvent).filter(
                    SystemEvent.timestamp >= yesterday
                ).order_by(SystemEvent.timestamp.desc()).all(),
            }
            
            session.close()
            return data
        
        except Exception as e:
            logger.error(f"Failed to collect daily data: {e}")
            session.close()
            return {}
    
    def _collect_weekly_data(self) -> Dict:
        """Collect data for weekly report (last 7 days)"""
        session = self.db.get_session()
        now = datetime.utcnow()
        week_ago = now - timedelta(days=7)
        
        try:
            # Get device statistics
            all_devices = session.query(KnownDevice).all()
            
            data = {
                'timestamp': now.isoformat(),
                'period': 'Weekly',
                'date_range': f'{week_ago.strftime("%Y-%m-%d")} to {now.strftime("%Y-%m-%d")}',
                
                # Device statistics
                'total_devices': len(all_devices),
                'approved_devices': len([d for d in all_devices if d.status == 'approved']),
                'pending_devices': len([d for d in all_devices if d.status == 'pending_review']),
                'blocked_devices': len([d for d in all_devices if d.status == 'blocked']),
                
                # New devices discovered this week
                'new_devices': session.query(KnownDevice).filter(
                    KnownDevice.first_seen >= week_ago
                ).all(),
                
                # All device details
                'all_devices': all_devices,
                
                # Alerts this week
                'alerts_by_type': self._aggregate_alerts(week_ago),
                
                # Threat events
                'threat_events': session.query(WiFiThreatEvent).filter(
                    WiFiThreatEvent.timestamp >= week_ago
                ).order_by(WiFiThreatEvent.timestamp.desc()).all(),
                
                # Router audits
                'router_audits': session.query(RouterAuditLog).filter(
                    RouterAuditLog.timestamp >= week_ago
                ).order_by(RouterAuditLog.timestamp.desc()).all(),
                
                # Port scan summary
                'port_scans_count': session.query(PortScanHistory).filter(
                    PortScanHistory.timestamp >= week_ago
                ).count(),
                
                # Recommendations
                'recommendations': self._generate_recommendations(all_devices)
            }
            
            session.close()
            return data
        
        except Exception as e:
            logger.error(f"Failed to collect weekly data: {e}")
            session.close()
            return {}
    
    def _aggregate_alerts(self, since: datetime) -> Dict:
        """Count alerts by type"""
        session = self.db.get_session()
        
        try:
            alerts = session.query(AlertLog).filter(
                AlertLog.timestamp >= since
            ).all()
            
            aggregated = {}
            for alert in alerts:
                alert_type = alert.alert_type
                aggregated[alert_type] = aggregated.get(alert_type, 0) + 1
            
            session.close()
            return aggregated
        
        except Exception as e:
            logger.error(f"Failed to aggregate alerts: {e}")
            session.close()
            return {}
    
    def _generate_recommendations(self, devices: List[KnownDevice]) -> List[str]:
        """Generate security recommendations"""
        recommendations = []
        
        # Check if there are unapproved devices
        unapproved = [d for d in devices if d.status == 'pending_review']
        if unapproved:
            recommendations.append(
                f"⚠ {len(unapproved)} device(s) pending review - verify and approve known devices"
            )
        
        # Check if there are blocked devices
        blocked = [d for d in devices if d.status == 'blocked']
        if blocked:
            recommendations.append(
                f"🚫 {len(blocked)} device(s) blocked - review and unblock if legitimate"
            )
        
        # General security recommendations
        recommendations.extend([
            "✓ Ensure all approved devices are known and trusted",
            "✓ Review port changes for suspicious activity",
            "✓ Keep router firmware updated",
            "✓ Use WPA3 encryption if supported by router"
        ])
        
        return recommendations
    
    def _render_daily_html(self, data: Dict) -> str:
        """Render daily report as HTML"""
        template = self.jinja_env.get_template('daily_report.html')
        return template.render(data=data)
    
    def _render_daily_markdown(self, data: Dict) -> str:
        """Render daily report as Markdown"""
        template = self.jinja_env.get_template('daily_report.md')
        return template.render(data=data)
    
    def _render_weekly_html(self, data: Dict) -> str:
        """Render weekly report as HTML"""
        template = self.jinja_env.get_template('weekly_report.html')
        return template.render(data=data)
    
    def _render_weekly_markdown(self, data: Dict) -> str:
        """Render weekly report as Markdown"""
        template = self.jinja_env.get_template('weekly_report.md')
        return template.render(data=data)


def test_report_generator():
    """Test report generation"""
    from config import init_config
    from db import init_database
    
    print("Initializing report generator test...")
    init_config()
    init_database()
    
    generator = ReportGenerator()
    generator.generate_daily_report()
    generator.generate_weekly_report()


if __name__ == '__main__':
    test_report_generator()
