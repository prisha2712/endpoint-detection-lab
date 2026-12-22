# INV-02: Scheduled task creation

**Summary:** A scheduled task was created from PowerShell using
schtasks.exe.

| **Field**    | **Detail**                                                                              |
|--------------|-----------------------------------------------------------------------------------------|
| Time         | 22 Dec 2026, 15:18:17 (dashboard time)                                                  |
| Host         | Prisha-windows-host                                                                       |
| Process      | schtasks.exe /create /tn SOC_LAB_Task /tr "cmd.exe /c echo test" /sc daily /st 23:59 /f |
| Parent       | powershell.exe                                                                          |
| Rule         | LAB - Scheduled task created (medium)                                                   |
| MITRE ATT&CK | T1053.005, Scheduled Task                                                               |

**Analysis:** The task, SOC_LAB_Task, was set to run daily at 23:59. Its
action only prints the word "test". The /f flag would overwrite an
existing task of the same name without asking. The activity matches a
planned test.

**Verdict:** Benign, authorised test.

**Response:** Delete the test task. In a real incident I would check
what the task runs, who created it and what launched PowerShell, then
remove the task and isolate the host if malicious.

**Cleanup:** Task deleted. A follow-up query returned an error that the
task could not be found, confirming removal.

**Limitations:** The rule only watches schtasks.exe. Tasks created
through PowerShell's Register-ScheduledTask or the Task Scheduler window
would be missed. It will also flag legitimate software that creates
tasks.

## Evidence

- [19-schtask-create-and-delete.png](../evidence/detections/19-schtask-create-and-delete.png)
- [20-schtask-finding.png](../evidence/detections/20-schtask-finding.png)
- [23-schtask-removed-check.png](../evidence/detections/23-schtask-removed-check.png)
