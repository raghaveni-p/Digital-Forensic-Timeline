# Investigation Report - chain C01

Generated: 2026-12-02 17:14:05 UTC  
Window: 2026-07-08 10:20:14 -> 2026-07-08 10:42:01 (UTC)  
Entities: PC-001  
Users: jsmith

## Attack Confidence Index: 87.6% (Critical)
Suggested response: Immediate incident response escalation

| Component | Value | Weight | Contribution | Explanation |
|---|---|---|---|---|
| S_src | 0.667 | 0.15 | 10.0 | 2 of 3 sources carry non-benign evidence: Firewall / Network, Windows / Sysmon |
| T_coh | 1.0 | 0.15 | 15.0 | gaps between steps (min): [4.0, 4.3, 3.0, 3.9, 3.6, 3.0]; score 1.0 up to 15 min, 0.0 at 120 min |
| R_ent | 0.988 | 0.2 | 19.8 | entities ['PC-001'] with confidences [0.988] |
| M_pat | 0.857 | 0.5 | 42.9 | template 'Credential theft and data exfiltration': 6/7 stages matched (coverage 0.857), order score 1.0 |

Chain suspicion h(P) = 0.4695 over 7 events

## Reconstructed timeline

| Step | Time (UTC) | Event | Risk | Source | Entity | Rule | Summary |
|---|---|---|---|---|---|---|---|
| 1 | 2026-07-08 10:20:14 | LOGIN | benign | Windows / Sysmon | PC-001 | W-4624 | User jsmith logged on to PC-001 (logon type 2) |
| 2 | 2026-07-08 10:24:12 | POWERSHELL_EXEC | suspicious | Windows / Sysmon | PC-001 | W-PROC-POWERSHELL | PowerShell started by jsmith on PC-001 with suspicious flags ['-enc', '-nop', '-w hidden'] |
| 3 | 2026-07-08 10:28:33 | CREDENTIAL_DUMP | high | Windows / Sysmon | PC-001 | W-SYSMON10-LSASS | powershell.exe opened a handle to lsass.exe on PC-001 (memory read) |
| 4 | 2026-07-08 10:31:31 | VPN_LOGIN | benign | VPN / Auth | PC-001 | VPN-CONNECT | VPN session S-4471 established for jsmith from 192.168.1.25 (tunnel IP 10.8.0.14) |
| 5 | 2026-07-08 10:35:22 | DB_ACCESS | suspicious | Firewall / Network | PC-001 | FW-DBPORT | 10.8.0.14 connected to MSSQL database at 10.0.5.20:1433 |
| 6 | 2026-07-08 10:39:01 | ARCHIVE_CREATED | suspicious | Windows / Sysmon | PC-001 | W-SYSMON11-ARCHIVE | Archive C:\Users\jsmith\AppData\Local\Temp\export_2026.zip created by 7z.exe on PC-001 |
| 7 | 2026-07-08 10:42:01 | EXTERNAL_UPLOAD | high | Firewall / Network | PC-001 | FW-BIGUPLOAD | 192.168.1.25 sent 500 MB to external host 203.0.113.50:443 |

## Potential missing events

- PRIVILEGE_ESCALATION (confidence 93%) expected between 10:28:33 and 10:31:31: Template 'Credential theft and data exfiltration' expects PRIVILEGE_ESCALATION between CREDENTIAL_ACCESS and LATERAL_MOVEMENT; no matching event was found.

## Evidence sources

- Firewall / Network: 2 event(s), records [79, 83]
- VPN / Auth: 1 event(s), records [77]
- Windows / Sysmon: 4 event(s), records [70, 72, 74, 81]

## Recommendations

- Reset credentials of every account that was logged on to PC-001; treat jsmith as compromised
- Block attacker IP 203.0.113.50 at the perimeter and assess data loss
- Investigate PowerShell execution on PC-001 (command: powershell.exe)
- Audit database access from 10.8.0.14 to 10.0.5.20
- Inspect archive C:\Users\jsmith\AppData\Local\Temp\export_2026.zip on PC-001 for staged data

## Machine Learning Anomaly Detection

Algorithm: Isolation Forest

Total events analyzed: 65

Anomalies detected: 7

| Source | Event | Stage | Process | ML Result |
|---|---|---|---|---|
| firewall | CONNECTION_BLOCKED | EXFILTRATION | UNKNOWN | Anomaly |
| windows_sysmon | CREDENTIAL_DUMP | CREDENTIAL_ACCESS | powershell.exe | Anomaly |
| windows_sysmon | ARCHIVE_CREATED | COLLECTION | powershell.exe | Anomaly |
| firewall | DB_ACCESS | COLLECTION | UNKNOWN | Anomaly |
| windows_sysmon | ARCHIVE_CREATED | COLLECTION | 7z.exe | Anomaly |
| firewall | EXTERNAL_UPLOAD | EXFILTRATION | UNKNOWN | Anomaly |
| vpn_auth | VPN_AUTH_FAILED | INITIAL_ACCESS | UNKNOWN | Anomaly |

**Interpretation:** ML anomalies indicate unusual feature patterns. They are not confirmed attacks and require investigation.
