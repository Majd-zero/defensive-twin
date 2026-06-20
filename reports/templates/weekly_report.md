# 🛡️ Defensive Twin - Weekly Report

**Report Period: {{ data.date_range }}**

---

## 📊 Network Overview

| Metric | Count |
|--------|-------|
| **Total Devices** | {{ data.total_devices }} |
| **Approved** | {{ data.approved_devices }} |
| **Pending Review** | {{ data.pending_devices }} |
| **Blocked** | {{ data.blocked_devices }} |
| **WiFi Threats** | {{ data.threat_events|length }} |
| **Port Scans** | {{ data.port_scans_count }} |

---

## 📱 All Network Devices

| MAC Address | IP Address | Vendor | Status |
|-------------|-----------|--------|--------|
{% for device in data.all_devices %}
| {{ device.mac }} | {{ device.ip }} | {{ device.vendor }} | **{{ device.status|upper }}** |
{% endfor %}

---

{% if data.new_devices %}
## 🆕 New Devices Discovered ({{ data.new_devices|length }})

{% for device in data.new_devices %}
- **{{ device.mac }}** @ {{ device.ip }}
  - Vendor: {{ device.vendor }}
  - First Seen: {{ device.first_seen }}

{% endfor %}
{% else %}
## 🆕 New Devices
No new devices discovered this week.

{% endif %}

---

{% if data.threat_events %}
## 🚨 Security Incidents ({{ data.threat_events|length }})

{% for threat in data.threat_events %}
- **{{ threat.event_type|upper }}** [{{ threat.severity|upper }}]
  - Time: {{ threat.timestamp }}
  - Details: {{ threat.details|truncate(100) }}

{% endfor %}
{% else %}
## 🚨 Security Incidents
No threats detected this week.

{% endif %}

---

{% if data.router_audits %}
## 🔧 Router Configuration

### Latest Configuration
{% set latest_audit = data.router_audits[0] %}
- **Encryption**: {{ latest_audit.encryption_type }}
- **WPS Enabled**: {{ latest_audit.wps_enabled }}
- **UPnP Enabled**: {{ latest_audit.upnp_enabled }}
- **Remote Management**: {{ latest_audit.remote_mgmt_enabled }}
- **Firmware**: {{ latest_audit.firmware_version }}

{% endif %}

---

## 💡 Security Recommendations

{% for rec in data.recommendations %}
- {{ rec }}
{% endfor %}

---

## 📈 Activity Summary

- **Alert Summary**: 
  {%- for alert_type, count in data.alerts_by_type.items() %}
  - {{ alert_type }}: {{ count }}
  {%- endfor %}

---

**Generated**: {{ data.timestamp }}

*Defensive Twin v1.0 - Continuous Home Network Defensive Monitoring*
