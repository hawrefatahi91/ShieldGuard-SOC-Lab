# ShieldGuard SOC Lab

A hands-on cybersecurity home lab focused on security
operations, detection engineering, threat hunting
and incident response.

## About the Project

ShieldGuard SOC Lab is an independent cybersecurity
portfolio project developed by Hawre Fatahi, a BSc (Hons)
Applied Cyber Security graduate and CCNA-certified
professional.

The project bridges academic knowledge and practical
SOC analyst workflows through controlled security
simulations, custom detection rules, security event
investigation and technical documentation.

## Lab Environment

| Technology | Purpose |
|---|---|
| VMware Workstation | Virtualisation and isolation |
| Wazuh SIEM | Security monitoring and detection |
| Windows 11 | Monitored endpoint |
| Amazon Linux | SIEM infrastructure |
| Sysmon | Endpoint telemetry |
| PowerShell | Controlled security simulations |
| MITRE ATT&CK | Detection mapping |
| GitHub | Technical documentation and version control |

## SOC Case Studies

| Case | Detection | MITRE ATT&CK | Status |
|---|---|---|---|
| [SG-001](Cases/SG-001-Encoded-PowerShell/README.md) | Encoded PowerShell Execution | T1059.001 | Lab validated |
| SG-002 | Suspicious Failed Logins | Planned | Planned |
| SG-003 | Suspicious Account Creation | Planned | Planned |
| SG-004 | Scheduled Task Persistence | Planned | Planned |
| SG-005 | Suspicious Network Activity | Planned | Planned |
| SG-006 | File Integrity Monitoring | Planned | Planned |

## Demonstrated Skills

- SIEM deployment and configuration
- Windows endpoint monitoring
- Log collection and analysis
- Detection engineering
- YAML detection rule development
- Threat hunting
- MITRE ATT&CK mapping
- Security alert triage
- Positive and negative detection validation
- Technical troubleshooting
- Incident documentation
- Git version control

## Methodology

Each completed case documents:

1. Detection objectives
2. Controlled security simulation
3. Custom detection logic
4. Positive and negative testing
5. Investigation and classification
6. Supporting evidence
7. Limitations and lessons learned

## Ethical and Safety Statement

All security simulations are conducted within an
authorised, isolated home lab environment.

Detection rules are experimental and are not presented
as production-ready security solutions.

## About the Author

Hawre Fatahi

- BSc (Hons) Applied Cyber Security
- Creator of ShieldGuard.no

Website: https://shieldguard.no
