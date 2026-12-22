# Endpoint Threat Detection Lab

A Windows detection lab using Sysmon and Wazuh 5.0.0. I wrote custom detections for encoded PowerShell and scheduled task creation, bypassed my own PowerShell rule, fixed it and retested.

## Lab setup

| Component | Details |
|---|---|
| Endpoint | Windows 11 Home, agent `Prisha-windows-host` |
| Telemetry | Sysmon v15.31, installed with default settings |
| Server | Wazuh 5.0.0 all-in-one on Ubuntu Server 26.04.1 LTS |
| Virtualisation | VirtualBox 7.2.8 |

**Data flow:** Windows activity → Sysmon → Wazuh agent → Wazuh server → custom rules and detector → finding → investigation

The agent reads the `Microsoft-Windows-Sysmon/Operational` event channel.

## Detections

| Rule | Level | MITRE ATT&CK | File |
|---|---|---|---|
| PowerShell test marker (pipeline check) | Low | none | [marker.yml](rules/marker.yml) |
| Encoded PowerShell command | Medium | T1059.001 | [encoded-powershell.yml](rules/encoded-powershell.yml) |
| Scheduled task created | Medium | T1053.005 | [scheduled-task.yml](rules/scheduled-task.yml) |

## Bypass and fix

The first version of the PowerShell rule matched only `-e`, `-ec`, `-enc` and `-encodedcommand`. PowerShell also accepts other shortened forms, and `-enco` got past the rule. I added the shortened forms and confirmed a finding on retest.

- [Rule before](evidence/detections/13-encoded-rule-v1.png)
- [`-enco` event before the fix](evidence/detections/27-enco-event-before-fix.png)
- [Findings for the test string](evidence/detections/21-encoded-findings.png): none for that run, only the `-EncodedCommand` test at 15:02 and the retest at 15:09
- [Rule after](evidence/detections/17-encoded-rule-v2.png)
- [Finding after the fix](evidence/detections/16-enco-finding-after-fix.png)

## Tests

| Test | Result | Evidence |
|---|---|---|
| Test marker `SOC_LAB_TEST_2026` | Finding | [screenshot](evidence/detections/26-marker-finding.png) |
| `-EncodedCommand` | Finding | [screenshot](evidence/detections/15-encoded-finding-title.png) |
| `-enco` after the fix | Finding | [screenshot](evidence/detections/16-enco-finding-after-fix.png) |
| `schtasks.exe /create` | Finding | [screenshot](evidence/detections/20-schtask-finding.png) |
| Benign `Write-Output HELLO` | Event logged, no finding | [event](evidence/detections/11-negative-test-HELLO-event.png), [findings](evidence/detections/12-negative-test-HELLO-no-finding.png) |

## Investigations

- [INV-01: Encoded PowerShell execution](investigations/INV-01-encoded-powershell.md)
- [INV-02: Scheduled task creation](investigations/INV-02-scheduled-task.md)

## Limitations

- One endpoint and a small set of controlled tests.
- Unusual capitalisation or `/enc` may evade the PowerShell rule.
- The task rule watches only `schtasks.exe`, so `Register-ScheduledTask` and the Task Scheduler window are missed.
- Legitimate software that creates tasks will also be flagged.

## Repository layout

- `rules/`: detection rules
- `evidence/`: setup and detection screenshots
- `investigations/`: investigation reports
