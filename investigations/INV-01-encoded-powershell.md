# INV-01: Encoded PowerShell execution

**Summary:** A PowerShell process ran with a Base64-encoded command
using the shortened -enco flag.

| **Field**    | **Detail**                                 |
|--------------|--------------------------------------------|
| Time         | 22 Dec 2026, 15:09:32 (dashboard time)     |
| Host         | Prisha-windows-host                          |
| User         | Lab user (redacted)                        |
| Process      | powershell.exe -NoProfile -enco \<Base64\> |
| Parent       | powershell.exe                             |
| Rule         | LAB - Encoded PowerShell command (medium)  |
| MITRE ATT&CK | T1059.001, PowerShell                      |

**Analysis:** Decoding the string gave Write-Output BYPASS_TEST, which
only prints text. The activity matches a planned bypass test, and the
fields reviewed show no download or persistence.

**Verdict:** Benign. Authorised test; the rule's detection logic was
correct to flag encoding.

**Detection note:** The first version of the rule missed -enco. I added
the shortened forms of the flag and confirmed a finding on retest.

**Response:** No containment needed. In a real incident I would check
the parent process chain, related network connections and new
persistence, and isolate the host if the decoded command were malicious.

**Limitations:** Only the event fields above were reviewed. Variants
such as /enc or unusual capitalisation may evade the rule.

## Evidence

- [16-enco-finding-after-fix.png](../evidence/detections/16-enco-finding-after-fix.png)
- [21-encoded-findings.png](../evidence/detections/21-encoded-findings.png)
