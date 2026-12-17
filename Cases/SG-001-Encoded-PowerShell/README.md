# SG-001 — Detection and Investigation of Encoded PowerShell Execution

**Project:** ShieldGuard SOC Lab  
**Author:** Hawre Fatahi  
**Date:** 17 December 2026  
**Revision:** 1 — exported-rule verification and evidence index  
**Environment:** Isolated VMware home lab  
**Status:** Validated against two controlled test cases; experimental detection  
**Severity:** Medium | **MITRE ATT&CK:** T1059.001 — PowerShell

## 1. Executive summary

This project demonstrates an end-to-end security monitoring workflow: Windows endpoint instrumentation, centralised event collection, custom detection engineering, alert triage and validation.

A custom Wazuh detector was configured to identify Windows PowerShell process creation events containing the `-EncodedCommand` parameter. Two authorised, harmless test commands were executed on a Windows virtual machine. Both were ingested as Sysmon events. The encoded command generated a Medium-severity finding, while the ordinary command produced no matching finding.

The encoded payload was decoded as a benign test marker. The finding was therefore assessed as a benign true positive: the intended behaviour was detected, but the activity was authorised and did not constitute a security incident.

These results establish functionality for the tested examples, not general detection accuracy or production readiness.

## 2. Lab architecture and scope

| Component | Configuration |
|---|---|
| Hypervisor | VMware Workstation |
| SIEM | SOC-SIEM-01, Wazuh 5.0.0, Amazon Linux |
| Endpoint | SOC-CLIENT-01, Windows 11 Enterprise Evaluation |
| Endpoint agent | Wazuh agent 002 |
| Telemetry | Microsoft Sysmon, Event ID 1 (Process Create) |
| Network | VMware host-only lab network |
| Integration | `shieldguard_soc` |
| Detector | `shieldguard_soc_detector` |
| Detector configuration | Custom space, active, every minute |
| Data source | `wazuh-events-v5-system-activity` |
| Rule ID | `2e39ec98-3779-4fdd-a608-b538526c2a02` |

```mermaid
flowchart LR
    A["SOC-CLIENT-01<br/>Windows 11 + Sysmon"] --> B["Wazuh agent 002"]
    B -->|"Host-only network"| C["SOC-SIEM-01<br/>Wazuh manager and index"]
    C --> D["SG-001 custom detector"]
    D --> E["Threat Hunting findings"]
```

Only systems within the author's own lab were used. No malware, third-party targets or destructive commands were involved.

## 3. Detection objective and logic

PowerShell supports Base64-encoded command input. This can be legitimate, including for complex command arguments, but also warrants contextual investigation when observed during endpoint monitoring. MITRE ATT&CK documents PowerShell abuse under T1059.001, a sub-technique of T1059 (Command and Scripting Interpreter) in the Execution tactic.

The enabled rule in the Custom space was exported from the Wazuh rule view. Its selection logic is:

```yaml
detection:
  condition: selection
  selection:
    process.name: powershell.exe
    event.action: started
    event.dataset: sysmon
    process.command_line|contains: '-EncodedCommand'
```

The complete YAML is stored in [detection/SG-001-Encoded-PowerShell.yml](detection/SG-001-Encoded-PowerShell.yml). The operator provided the full exported text and confirmed that the YAML copy was saved locally; its four selection fields match the tested logic. The file has not been independently reimported into a fresh Wazuh instance.

| Rule metadata | Value |
|---|---|
| Rule ID | `2e39ec98-3779-4fdd-a608-b538526c2a02` |
| Product / category | `shieldguard_soc` / `process_creation` |
| Rule level / status | Medium / Experimental |
| Enabled | Yes |
| Tactic | Execution (TA0002) |
| Technique | Command and Scripting Interpreter (T1059) |
| Sub-technique | PowerShell (T1059.001) |
| Last modified (exported metadata, UTC) | 2026-12-17T21:07:46Z |

Known benign triggers recorded in the rule include legitimate administrative scripts, authorised IT automation and security testing. All four selection conditions must match for the rule to generate its intended finding.

The relevant data was normalized into fields including `event.dataset`, `event.code`, `process.command_line`, `process.parent.name` and `user.name`. Sysmon Event ID 1 supplies process creation information including the executable command line and configured executable hashes.

## 4. Controlled validation

Reproduction script: [simulation/SG-001-Simulation.ps1](simulation/SG-001-Simulation.ps1). Run only in the authorised Windows lab VM.

### Test A — negative control: ordinary PowerShell

```powershell
powershell.exe -NoProfile -Command "Write-Output 'SG001NegativeTest'"
```

Expected: a Sysmon process creation event, without an SG-001 finding.

Discover query (time range covering the test, `wazuh-events-v5*`):

```text
event.dataset: sysmon AND wazuh.agent.id: "002" AND process.command_line: *SG001NegativeTest*
```

Observed: one event, timestamp displayed as **22:13:57.722058205** on 17 December 2026. Applying the same search within Threat Hunting returned no matching results in both Dashboard and Findings (screenshots). The final Findings screenshot used a three-hour window covering the original test.

### Test B — positive control: encoded PowerShell

```powershell
$command = "Write-Output 'SG001PositiveTest'"
$encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($command))
powershell.exe -EncodedCommand $encoded
```

Expected: Sysmon process creation telemetry and an SG-001 finding.

Observed: one Medium-severity SG-001 finding in Threat Hunting for SOC-CLIENT-01. The finding's command line contained the encoded test marker.

The use of an encoded command here is a benign simulation of the behaviour being monitored, not an attempted compromise.

## 5. Investigation and evidence

| Field | Observed value |
|---|---|
| Finding title | SG-001 - Encoded PowerShell Execution |
| Finding timestamp (dashboard local display) | 17 December 2026, 22:14:17.894638995 |
| Event start (dashboard local display) | 17 December 2026, 22:14:11.945 |
| Host | SOC-CLIENT-01 |
| Event code | 1 |
| Event dataset | sysmon |
| Event action | started |
| Event outcome | success |
| Process executable | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parent executable | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Parent PID | 8348 |
| User | soc-admin |
| Integrity level | High |
| Executable SHA-256 | `8BB6FA8C283B4D92120B1EF249A9B311B0F804D4CABBE9981159976C8BE76A5E` |
| Finding index | `.ds-wazuh-findings-v5-system-activity-000001` |

The difference between the displayed event start and finding timestamps is approximately 5.95 seconds for this event. This is an observed timestamp interval, not a measured detector performance benchmark; it depends on clock alignment and timestamp semantics.

### Command-line examination

The recorded Base64 argument was:

```text
VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMARwAwADAAMQBQAG8AcwBpAHQAaQB2AGUAVABlAHMAdAAnAA==
```

Decode without executing:

```powershell
$base64 = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMARwAwADAAMQBQAG8AcwBpAHQAaQB2AGUAVABlAHMAdAAnAA=="
[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($base64))
```

Decoded content:

```powershell
Write-Output 'SG001PositiveTest'
```

The decoded string matches the authorised test. Base64 is an encoding rather than encryption; the presence of encoded input does not establish malicious intent. The SHA-256 value in this event identifies the executable file, not the encoded command, and the hash alone is not a verdict on the activity.

### Triage disposition

- **Classification:** Benign true positive (authorised security test).
- **Reason:** Observed behaviour matches the rule and the decoded payload matches the controlled test marker.
- **Containment:** Not required for this authorised lab test.
- **Closure:** Document the finding, validation results and remaining gaps.

## 6. Results

| Check | Expected | Observed | Result |
|---|---|---|---|
| Ordinary command logged | Yes | One matching event | PASS |
| Ordinary command triggers SG-001 | No | No matching finding | PASS |
| Encoded command logged | Yes | Sysmon process event | PASS |
| Encoded command triggers SG-001 | Yes | One Medium finding | PASS |

The two planned scenarios passed. This is not a statistically meaningful estimate of false-positive or false-negative rates.

## 7. Troubleshooting and lessons learned

During lab setup, Discover initially returned no matching results even though the agent was connected. Direct index queries confirmed Windows events were already present. Searching an absolute time range revealed that some event timestamps were ahead of the dashboard's current time. VMware guest time synchronization was corrected, and a new benign marker was successfully located in the recent time window.

Key lessons:

- An agent being connected does not prove that every expected event is searchable.
- Validate event availability and timestamp alignment before changing detection logic.
- Distinguish raw telemetry from a generated security finding.
- Use both a positive and a negative control to check expected rule behaviour.
- Investigate command contents and execution context before assigning a malicious verdict.
- Maintain evidence and reproducible tests for later review.

## 8. Limitations and next steps

- The rule was validated with only one positive and one negative test pattern.
- Legitimate encoded commands from administrators, automation and security tools can trigger it.
- The selection focuses on the specified executable name and parameter spelling. Alternative process names, invocation forms and variations in command-line representation require additional coverage testing.
- The rule depends on complete process telemetry, correct field normalization and reliable system clocks.
- The test does not demonstrate a compromise, blocking, containment automation or performance at production scale.
- Add a wider set of authorised benign test cases, account for expected administrative behaviour, verify reproducible deployment of the exported rule in a fresh lab, and evaluate detections against a larger dataset before making production claims.

## 9. Evidence

The following screenshots were collected during the lab and final validation. Relative links target the filenames shown in the local project folder. Review all evidence before publishing; the optional decode screenshot is not required to reproduce the analysis.

| Evidence | Screenshot |
|---|---|
| Active detector and SG-001 rule | [01-detector-active.png](evidence/01-detector-active.png) |
| One Medium-severity SG-001 finding | [02-positive-finding.webp](evidence/02-positive-finding.webp) |
| Expanded finding details | [03-finding-details.webp](evidence/03-finding-details.webp) |
| One matching ordinary PowerShell event | [04-negative-raw-event.webp](evidence/04-negative-raw-event.webp) |
| Findings: no matching negative-control finding | [05-negative-no-findings.png](evidence/05-negative-no-findings.png) |
| Additional Dashboard view: no matching finding | [05a-negative-dashboard-no-findings.webp](evidence/05a-negative-dashboard-no-findings.webp) |
| Optional additional screenshot of the non-executing Base64 decode | `06-decoded-command.png` (add if captured) |
| YAML rule displayed in Wazuh Custom space | [07-rule-yaml-view.webp](evidence/07-rule-yaml-view.webp) |

### Positive detection evidence

![Threat Hunting dashboard showing one Medium-severity finding for SG-001](evidence/02-positive-finding.webp)

### Negative control evidence

![Threat Hunting Findings showing no matches for the ordinary PowerShell control](evidence/05-negative-no-findings.png)

## 10. References

- MITRE ATT&CK — [T1059.001: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- Microsoft Sysinternals — [Sysmon: Process Creation (Event ID 1)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft Learn — [about_PowerShell_exe: EncodedCommand](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)
