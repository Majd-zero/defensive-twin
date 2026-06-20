# 🛡️ Defensive Twin - Ethical & Legal Guidelines

## ⚠️ CRITICAL DISCLAIMER

This system is **EXCLUSIVELY** designed for monitoring **networks you own or have explicit written authorization to monitor**. 

**Unauthorized network monitoring may violate:**
- Computer Fraud and Abuse Act (CFAA) - USA
- Computer Misuse Act (CMA) - UK
- GDPR - EU
- Various national cybercrime laws

---

## 📋 Authorized Use Cases

### ✅ AUTHORIZED - Monitor Your Own Home Network

```
- You are the network owner
- You own the router
- You own the devices on the network
- You manage the WiFi credentials
- You have full administrative access
```

**Example**: Monitoring your home WiFi network for unauthorized intruders while you're away.

### ✅ AUTHORIZED - Monitor a Network You Administer

```
- You have written authorization from the network owner
- You manage network infrastructure
- You have admin credentials
- Security monitoring is your responsibility
```

**Example**: System administrator monitoring a small office network you manage.

### ✅ AUTHORIZED - Educational/Lab Environment

```
- Private network you control
- Lab environment with test devices you own
- No connection to external/production networks
- Used for learning defensive security
```

**Example**: Running threat detection on your isolated home lab network.

---

## 📛 UNAUTHORIZED Use Cases

### ❌ UNAUTHORIZED - Monitoring Other People's Networks

**DO NOT USE:**
- Your neighbor's WiFi
- Coffee shop WiFi
- Corporate network without authorization
- Public WiFi
- Networks belonging to others

### ❌ UNAUTHORIZED - Hidden Monitoring

**DO NOT USE:**
- Running scanner without device owner knowledge
- Monitoring devices in shared household without consent
- Monitoring employee devices without their knowledge
- Scanning networks you don't own

### ❌ UNAUTHORIZED - Malicious Intent

**DO NOT USE FOR:**
- Pre-attack reconnaissance
- Finding vulnerabilities to exploit
- Stealing data or credentials
- Denying service to legitimate users
- Any form of attack preparation

---

## 🔒 Specific Constraint Enforcement

### Constraint 1: No Packet Injection

**Why This Matters:**
- Packet injection can damage networks and devices
- Deauth/WPS attacks can lock out legitimate users
- Handshake capture is used for credential theft

**What's Blocked:**
```
❌ Deauthentication injection
❌ Rogue AP creation
❌ ARP spoofing
❌ DNS hijacking
❌ Man-in-the-middle attacks
❌ WPS PIN brute-forcing
```

**What's Allowed:**
```
✅ Passive frame capture (tshark listen mode)
✅ Reading public beacon frames
✅ Observing existing deauth frames from attacks
✅ Detecting rogue APs others are broadcasting
```

### Constraint 2: RFC1918 Networks Only

**Why This Matters:**
- Prevents accidental scanning of external networks
- Protects against legal liability
- Ensures focus on personal network

**What's Blocked:**
```
❌ Scanning 8.8.8.8 (external)
❌ Scanning public IP ranges
❌ Probing DMZ networks
❌ Cross-network scanning
```

**What's Allowed:**
```
✅ 192.168.0.0 - 192.168.255.255
✅ 10.0.0.0 - 10.255.255.255
✅ 172.16.0.0 - 172.31.255.255
```

**Code Enforcement:**
```python
from ipaddress import ip_network, IPv4Network

PRIVATE_RANGES = [
    IPv4Network('192.168.0.0/16'),
    IPv4Network('10.0.0.0/8'),
    IPv4Network('172.16.0.0/12')
]

def is_private_network(ip: str) -> bool:
    """Enforce private network constraint"""
    ip_obj = IPv4Address(ip)
    return any(ip_obj in network for network in PRIVATE_RANGES)

# In scanner code:
if not is_private_network(target_ip):
    logger.error(f"❌ REJECTED: {target_ip} is not private network")
    raise SecurityConstraintViolation("External network scanning is forbidden")
```

### Constraint 3: BSSID Filtering

**Why This Matters:**
- Prevents monitoring adjacent networks
- Respects neighbor privacy
- Ensures focus on YOUR network

**What's Blocked:**
```
❌ Monitoring neighbor's WiFi
❌ Scanning other BSSIDs
❌ Passive listening to foreign networks
```

**What's Allowed:**
```
✅ Only monitoring your configured BSSID
✅ Detecting attacks FROM others AGAINST your BSSID
```

**Code Enforcement:**
```python
TARGET_BSSID = get_config().router_bssid  # From config.yaml

def is_target_network(bssid: str) -> bool:
    """Only process frames from target BSSID"""
    return bssid.upper() == TARGET_BSSID.upper()

# In packet processor:
if not is_target_network(frame['bssid']):
    logger.debug(f"Ignoring frame from {frame['bssid']} (not target)")
    continue  # Skip processing
```

### Constraint 4: Device Approval Required

**Why This Matters:**
- Prevents scanning of devices without owner consent
- Protects privacy of unknown devices
- Creates audit trail of authorized scanning

**What's Blocked:**
```
❌ Port scanning unknown devices
❌ Collecting service info on unapproved devices
❌ Profiling non-approved equipment
```

**What's Allowed:**
```
✅ Device discovery (ARP - everyone is discovered)
✅ Port scanning ONLY approved devices
```

**Code Enforcement:**
```python
# In port_monitor.py:
approved_devices = session.query(KnownDevice).filter_by(
    status='approved'  # ← Enforce approval
).all()

for device in approved_devices:
    scan_result = scanner.scan_host(device.ip)  # Only scan approved
```

---

## ⚡ Real-World Scenarios

### Scenario 1: Found Unknown Device

**Situation**: Device Discovery finds new MAC address `AA:BB:CC:DD:EE:FF`

**What Happens** ✅
1. System alerts: "New device detected: Apple iPhone X"
2. Device marked: `status = 'pending_review'`
3. Telegram alert sent to you
4. Port scanning: **NOT performed** (not approved yet)
5. You investigate: Is this a device you recognize?

**If YES - You Approve** ✅
1. You approve: `status = 'approved'`
2. Next scan cycle: Port scanning begins
3. Service detection runs
4. Baseline established

**If NO - You Block** ✅
1. You block: `status = 'blocked'`
2. CRITICAL alert sent to you
3. Potential security incident investigation

### Scenario 2: Possible Attack Detected

**Situation**: WiFi detector captures 15 deauth frames in 20 seconds

**What Happens** 🚨
1. System detects: Deauth flood > threshold (10 frames in 30s)
2. **PASSIVE ONLY**: System only READ frames from air
3. System did NOT send deauth frames
4. CRITICAL alert: "🚨 Deauthentication Flood Detected"
5. System logs: Frame sources, timestamps, details
6. Telegram alert with all evidence
7. You can investigate:
   - Check who is on network
   - Review router logs
   - Identify attacker device
   - Take action (block, isolate)

**Key Point**: System detected attack it COULD NOT HAVE CREATED

### Scenario 3: Rogue AP Detected

**Situation**: System captures beacon frame with same SSID as your WiFi, different BSSID

**What Happens** 🚨
1. System detects: SSID matches "MyNetwork", but BSSID != configured BSSID
2. Indicates: Possible evil-twin attack
3. System alerts: "🚨 Rogue Access Point Detected"
4. Evidence provided: SSID, Rogue BSSID, Expected BSSID
5. You can investigate:
   - Check nearby networks
   - Verify your real WiFi is accessible
   - Check for devices connected to rogue AP
   - Report to authorities if necessary

---

## 🔐 User Responsibilities

### Before Running Defensive Twin

- [ ] Verify you own the network
- [ ] Get written authorization if needed
- [ ] Secure `config/secrets.env` (don't share!)
- [ ] Review config.yaml settings
- [ ] Test in isolated environment first
- [ ] Read this entire document

### While Running Defensive Twin

- [ ] Monitor alerts carefully
- [ ] Don't manually run offensive tools alongside
- [ ] Keep system logs for audit trail
- [ ] Update configuration regularly
- [ ] Review recommendations and act on them

### Security Incident Response

If you detect an attack:

1. **Document Everything**
   - Screenshot alerts
   - Export database records
   - Note timestamps

2. **Investigate**
   - Check connected devices
   - Review router logs
   - Identify attacker

3. **Respond**
   - Block malicious devices
   - Change WiFi password
   - Update router firmware
   - Consider police report if necessary

4. **Prevent Future**
   - Strengthen password
   - Update encryption
   - Enable WPA3 if supported
   - Disable WPS
   - Review open ports

---

## 📜 Legal Compliance Checklist

### United States (CFAA)

- ✅ Operating on own network only
- ✅ No unauthorized access to systems
- ✅ No disruption/denial of service
- ✅ No interception without authorization
- ✅ Complete documentation of authorization

### European Union (GDPR)

- ✅ Device owners informed of monitoring
- ✅ Data minimization (only necessary data)
- ✅ Data retention policy (auto-cleanup in DB)
- ✅ Privacy impact assessment
- ✅ Secure storage of credentials

### United Kingdom (CMA)

- ✅ Authorized access only
- ✅ No unauthorized access attempts
- ✅ No disruption to systems
- ✅ No data interception

### General

- ✅ Document authorization
- ✅ Maintain audit logs
- ✅ Secure credentials
- ✅ Respect privacy
- ✅ Follow incident response

---

## 🚫 Hard Stops - Features We Don't Have

### ❌ These Features Will NEVER Exist

1. **Deauth Injection**: ❌ Removed by design
2. **WPS Brute Force**: ❌ Not implemented
3. **Handshake Cracking**: ❌ Not included
4. **ARP Spoofing**: ❌ Never added
5. **External Network Scanning**: ❌ Blocked in code
6. **Device Profiling**: ❌ Only approved devices
7. **Man-in-the-Middle**: ❌ Not in scope
8. **Credential Theft**: ❌ Connections encrypted

### ✅ These Features ARE Included

1. Passive listening for threats
2. Device inventory (non-intrusive)
3. Port scanning approved devices (low-speed)
4. Configuration auditing (with credentials)
5. Alert and reporting
6. Audit logging

---

## 💬 If You're Unsure

**Ask yourself:**

1. Do I own this network?
   - If NO → Don't use this tool
   - If YES → Continue

2. Do all device owners know they're being monitored?
   - If NO → Get written consent
   - If YES → Continue

3. Am I using this for defensive purposes only?
   - If NO → Don't use this tool
   - If YES → Continue

4. Would I feel comfortable explaining this to law enforcement?
   - If NO → Don't use this tool
   - If YES → You're good to go

---

## 📞 Reporting Ethical Concerns

If you discover this tool is being used unethically:

1. **Do not use it yourself**
2. **Document the misuse**
3. **Report to project maintainers**
4. **Consider reporting to authorities** if criminal activity

---

## 🎓 Educational Note

This system is designed to teach **defensive security** through practical implementation:

- ✅ Learn passive monitoring techniques
- ✅ Understand network security concepts
- ✅ Practice defensive detection
- ✅ Implement real-world protections

**Not for:**
- ❌ Learning to attack networks
- ❌ Practicing exploitation
- ❌ Unauthorized access
- ❌ Malicious reconnaissance

---

**Remember: Great power comes with great responsibility.**

Use Defensive Twin ethically and legally. 🛡️
