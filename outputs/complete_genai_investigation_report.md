# Digital Forensic Investigation Report

**Generated:** 2026-12-06 05:51:04 UTC

## Executive Summary

This report combines deterministic forensic analysis, investigation-chain reconstruction, machine-learning anomaly detection, retrieval-augmented evidence, and AI-assisted interpretation.

The deterministic forensic pipeline is the authoritative source of recorded facts. Machine-learning and AI results are supplementary and require investigator review.

# Deterministic Investigation Overview

Total investigation chains: 2

## C01

- Risk classification: Not available
- ACI score: Not available
- Entity: Not available
- User: Not available
- Event count: 7
- Recorded activity: LOGIN, POWERSHELL_EXEC, CREDENTIAL_DUMP, VPN_LOGIN, DB_ACCESS, ARCHIVE_CREATED, EXTERNAL_UPLOAD
- Matched stages: Not available
- Missing stages: Not available

## C02

- Risk classification: Not available
- ACI score: Not available
- Entity: Not available
- User: Not available
- Event count: 4
- Recorded activity: LOGIN_FAILED, LOGIN, PROCESS_CREATE, CONNECTION_BLOCKED
- Matched stages: Not available
- Missing stages: Not available

## Interpretation safeguards

- ACI scores support investigation prioritization; they are not attack probabilities.
- Missing stages represent evidence gaps, not proof of activity.
- Machine-learning anomalies require independent investigation.
- AI-generated commentary is supplementary to recorded evidence.


# Original Deterministic Forensic Report

# Investigation Report - chain C01

Generated: 2026-12-02 16:46:48 UTC  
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

---

# Investigation Report - chain C02

Generated: 2026-12-02 16:46:48 UTC  
Window: 2026-07-08 09:35:00 -> 2026-07-08 10:10:00 (UTC)  
Entities: PC-003  
Users: rkumar

## Attack Confidence Index: 44.3% (Medium)
Suggested response: Analyst review within shift

| Component | Value | Weight | Contribution | Explanation |
|---|---|---|---|---|
| S_src | 0.667 | 0.15 | 10.0 | 2 of 3 sources carry non-benign evidence: Firewall / Network, Windows / Sysmon |
| T_coh | 0.965 | 0.15 | 14.5 | gaps between steps (min): [1.0, 26.0, 8.0]; score 1.0 up to 15 min, 0.0 at 120 min |
| R_ent | 0.99 | 0.2 | 19.8 | entities ['PC-003'] with confidences [0.99] |
| M_pat | 0.0 | 0.5 | 0.0 | template 'Insider data theft': 1/3 stages matched (coverage 0.333), order score 1.0; fewer than 2 stages matched - not a multi-stage pattern |

Chain suspicion h(P) = 0.264 over 4 events

## Reconstructed timeline

| Step | Time (UTC) | Event | Risk | Source | Entity | Rule | Summary |
|---|---|---|---|---|---|---|---|
| 1 | 2026-07-08 09:35:00 | LOGIN_FAILED | suspicious | Windows / Sysmon | PC-003 | W-4625 | Failed logon for rkumar on PC-003 |
| 2 | 2026-07-08 09:36:00 | LOGIN | benign | Windows / Sysmon | PC-003 | W-4624 | User rkumar logged on to PC-003 (logon type 2) |
| 3 | 2026-07-08 10:02:00 | PROCESS_CREATE | benign | Windows / Sysmon | PC-003 | W-PROC-CREATE | teams.exe started by rkumar on PC-003 |
| 4 | 2026-07-08 10:10:00 | CONNECTION_BLOCKED | suspicious | Firewall / Network | PC-003 | FW-DENY | Firewall blocked 192.168.1.31 -> 203.0.113.99:8443 |

## Potential missing events

- none

## Evidence sources

- Firewall / Network: 1 event(s), records [64]
- Windows / Sysmon: 3 event(s), records [49, 51, 62]

## Recommendations

- Check for brute-force activity against rkumar and enforce lockout policy
- Review blocked outbound connection from 192.168.1.31 to 203.0.113.99

# Entity Information

The following entities were identified by the forensic pipeline.

```json
[
  {
    "entity_id": "ENT-001",
    "label": "SRV-01",
    "identifiers": "host:SRV-01, ip:10.0.5.10",
    "identifier_count": 2,
    "link_count": 1,
    "confidence": 1.0
  },
  {
    "entity_id": "ENT-002",
    "label": "PC-001",
    "identifiers": "host:PC-001, ip:10.8.0.14, ip:192.168.1.25, session:S-4471, device:jsmith/User Device",
    "identifier_count": 5,
    "link_count": 4,
    "confidence": 0.988
  },
  {
    "entity_id": "ENT-003",
    "label": "PC-002",
    "identifiers": "host:PC-002, ip:10.8.0.21, ip:192.168.1.30, session:S-4830, device:amartin/Laptop-AM",
    "identifier_count": 5,
    "link_count": 4,
    "confidence": 0.988
  },
  {
    "entity_id": "ENT-004",
    "label": "PC-003",
    "identifiers": "host:PC-003, ip:10.8.0.22, ip:192.168.1.31, session:S-4825, device:rkumar/Laptop-RK",
    "identifier_count": 5,
    "link_count": 5,
    "confidence": 0.99
  }
]
```

# Machine Learning Analysis

## ml_evaluation_results.csv

- Records: 65
- Columns: event_id, source, event_type, stage, process, dst_port, entity_confidence, user, host, command_line, file_path, hour, ml_prediction, ml_result, anomaly_score, anomaly_rank

```json
[
  {
    "event_id": 0,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "entity_confidence": 1.0,
    "user": "svc_backup",
    "host": "SRV-01",
    "command_line": "UNKNOWN",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.022421,
    "anomaly_rank": 13
  },
  {
    "event_id": 1,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "entity_confidence": 0.988,
    "user": "jsmith",
    "host": "PC-001",
    "command_line": "UNKNOWN",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.061977,
    "anomaly_rank": 45
  },
  {
    "event_id": 2,
    "source": "vpn_auth",
    "event_type": "VPN_LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "entity_confidence": 0.988,
    "user": "amartin",
    "host": "UNKNOWN",
    "command_line": "UNKNOWN",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.004108,
    "anomaly_rank": 8
  },
  {
    "event_id": 3,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "entity_confidence": 0.99,
    "user": "rkumar",
    "host": "PC-003",
    "command_line": "UNKNOWN",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.050226,
    "anomaly_rank": 32
  },
  {
    "event_id": 4,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "teams.exe",
    "dst_port": 0.0,
    "entity_confidence": 1.0,
    "user": "svc_backup",
    "host": "SRV-01",
    "command_line": "\"teams.exe\"",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.023192,
    "anomaly_rank": 14
  },
  {
    "event_id": 5,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "entity_confidence": 0.988,
    "user": "amartin",
    "host": "PC-002",
    "command_line": "UNKNOWN",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.029907,
    "anomaly_rank": 15
  },
  {
    "event_id": 6,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "dst_port": 0.0,
    "entity_confidence": 1.0,
    "user": "svc_backup",
    "host": "SRV-01",
    "command_line": "\"outlook.exe\"",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.068115,
    "anomaly_rank": 55
  },
  {
    "event_id": 7,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "excel.exe",
    "dst_port": 0.0,
    "entity_confidence": 0.988,
    "user": "jsmith",
    "host": "PC-001",
    "command_line": "\"excel.exe\"",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.049906,
    "anomaly_rank": 31
  },
  {
    "event_id": 8,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "chrome.exe",
    "dst_port": 0.0,
    "entity_confidence": 0.988,
    "user": "jsmith",
    "host": "PC-001",
    "command_line": "\"chrome.exe\"",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.071285,
    "anomaly_rank": 58
  },
  {
    "event_id": 9,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "dst_port": 0.0,
    "entity_confidence": 1.0,
    "user": "svc_backup",
    "host": "SRV-01",
    "command_line": "\"outlook.exe\"",
    "file_path": "UNKNOWN",
    "hour": 8,
    "ml_prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.068115,
    "anomaly_rank": 56
  }
]
```

## ml_model_comparison.csv

- Records: 65
- Columns: event_id, event_type, stage, prediction_original, anomaly_score_original, anomaly_rank_original, prediction_updated, anomaly_score_updated, anomaly_rank_updated, detection_changed, rank_change, score_change

```json
[
  {
    "event_id": 0,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction_original": 1,
    "anomaly_score_original": -0.01738305663796047,
    "anomaly_rank_original": 10,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.022420815152297047,
    "anomaly_rank_updated": 13,
    "detection_changed": false,
    "rank_change": 3,
    "score_change": -0.005037758514336577
  },
  {
    "event_id": 1,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction_original": 1,
    "anomaly_score_original": -0.09478690267190565,
    "anomaly_rank_original": 24,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.06197714124520787,
    "anomaly_rank_updated": 45,
    "detection_changed": false,
    "rank_change": 21,
    "score_change": 0.03280976142669778
  },
  {
    "event_id": 2,
    "event_type": "VPN_LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction_original": 1,
    "anomaly_score_original": -0.02902904674738338,
    "anomaly_rank_original": 11,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.004108134378867645,
    "anomaly_rank_updated": 8,
    "detection_changed": false,
    "rank_change": -3,
    "score_change": 0.024920912368515735
  },
  {
    "event_id": 3,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction_original": 1,
    "anomaly_score_original": -0.09376551777415304,
    "anomaly_rank_original": 22,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.050225800290964684,
    "anomaly_rank_updated": 32,
    "detection_changed": false,
    "rank_change": 10,
    "score_change": 0.043539717483188356
  },
  {
    "event_id": 4,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction_original": 1,
    "anomaly_score_original": -0.07511581700509412,
    "anomaly_rank_original": 16,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.02319213085874655,
    "anomaly_rank_updated": 14,
    "detection_changed": false,
    "rank_change": -2,
    "score_change": 0.05192368614634757
  },
  {
    "event_id": 5,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction_original": 1,
    "anomaly_score_original": -0.09478690267190565,
    "anomaly_rank_original": 25,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.029906613556728023,
    "anomaly_rank_updated": 15,
    "detection_changed": false,
    "rank_change": -10,
    "score_change": 0.06488028911517763
  },
  {
    "event_id": 6,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction_original": 1,
    "anomaly_score_original": -0.10179116254249637,
    "anomaly_rank_original": 29,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.0681148877842131,
    "anomaly_rank_updated": 55,
    "detection_changed": false,
    "rank_change": 26,
    "score_change": 0.033676274758283276
  },
  {
    "event_id": 7,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction_original": 1,
    "anomaly_score_original": -0.10800865731014092,
    "anomaly_rank_original": 34,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.04990559051626342,
    "anomaly_rank_updated": 31,
    "detection_changed": false,
    "rank_change": -3,
    "score_change": 0.0581030667938775
  },
  {
    "event_id": 8,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction_original": 1,
    "anomaly_score_original": -0.14824123006722734,
    "anomaly_rank_original": 54,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.07128527455585287,
    "anomaly_rank_updated": 58,
    "detection_changed": false,
    "rank_change": 4,
    "score_change": 0.07695595551137446
  },
  {
    "event_id": 9,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction_original": 1,
    "anomaly_score_original": -0.10179116254249637,
    "anomaly_rank_original": 30,
    "prediction_updated": 1,
    "anomaly_score_updated": -0.0681148877842131,
    "anomaly_rank_updated": 56,
    "detection_changed": false,
    "rank_change": 26,
    "score_change": 0.033676274758283276
  }
]
```

## ml_all_models_comparison.csv

- Records: 65
- Columns: event_id, original_result, original_score, original_rank, updated_result, updated_score, updated_rank, advanced_result, advanced_score, advanced_rank, event_type, stage, process, user, host, detection_count, detected_by_all

```json
[
  {
    "event_id": 0,
    "original_result": "Normal",
    "original_score": -0.01738305663796047,
    "original_rank": 10,
    "updated_result": "Normal",
    "updated_score": -0.022421,
    "updated_rank": 13,
    "advanced_result": "Normal",
    "advanced_score": -0.023735,
    "advanced_rank": 12,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "user": "svc_backup",
    "host": "SRV-01",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 1,
    "original_result": "Normal",
    "original_score": -0.09478690267190565,
    "original_rank": 24,
    "updated_result": "Normal",
    "updated_score": -0.061977,
    "updated_rank": 45,
    "advanced_result": "Normal",
    "advanced_score": -0.074305,
    "advanced_rank": 23,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "user": "jsmith",
    "host": "PC-001",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 2,
    "original_result": "Normal",
    "original_score": -0.02902904674738338,
    "original_rank": 11,
    "updated_result": "Normal",
    "updated_score": -0.004108,
    "updated_rank": 8,
    "advanced_result": "Anomaly",
    "advanced_score": 0.018636,
    "advanced_rank": 6,
    "event_type": "VPN_LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "user": "amartin",
    "host": "UNKNOWN",
    "detection_count": 1,
    "detected_by_all": false
  },
  {
    "event_id": 3,
    "original_result": "Normal",
    "original_score": -0.09376551777415304,
    "original_rank": 22,
    "updated_result": "Normal",
    "updated_score": -0.050226,
    "updated_rank": 32,
    "advanced_result": "Normal",
    "advanced_score": -0.062359,
    "advanced_rank": 18,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "user": "rkumar",
    "host": "PC-003",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 4,
    "original_result": "Normal",
    "original_score": -0.07511581700509412,
    "original_rank": 16,
    "updated_result": "Normal",
    "updated_score": -0.023192,
    "updated_rank": 14,
    "advanced_result": "Normal",
    "advanced_score": -0.092709,
    "advanced_rank": 35,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "teams.exe",
    "user": "svc_backup",
    "host": "SRV-01",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 5,
    "original_result": "Normal",
    "original_score": -0.09478690267190565,
    "original_rank": 25,
    "updated_result": "Normal",
    "updated_score": -0.029907,
    "updated_rank": 15,
    "advanced_result": "Normal",
    "advanced_score": -0.040026,
    "advanced_rank": 14,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "user": "amartin",
    "host": "PC-002",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 6,
    "original_result": "Normal",
    "original_score": -0.10179116254249637,
    "original_rank": 29,
    "updated_result": "Normal",
    "updated_score": -0.068115,
    "updated_rank": 55,
    "advanced_result": "Normal",
    "advanced_score": -0.109559,
    "advanced_rank": 50,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "user": "svc_backup",
    "host": "SRV-01",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 7,
    "original_result": "Normal",
    "original_score": -0.10800865731014092,
    "original_rank": 34,
    "updated_result": "Normal",
    "updated_score": -0.049906,
    "updated_rank": 31,
    "advanced_result": "Normal",
    "advanced_score": -0.069029,
    "advanced_rank": 20,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "excel.exe",
    "user": "jsmith",
    "host": "PC-001",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 8,
    "original_result": "Normal",
    "original_score": -0.14824123006722734,
    "original_rank": 54,
    "updated_result": "Normal",
    "updated_score": -0.071285,
    "updated_rank": 58,
    "advanced_result": "Normal",
    "advanced_score": -0.12178,
    "advanced_rank": 60,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "chrome.exe",
    "user": "jsmith",
    "host": "PC-001",
    "detection_count": 0,
    "detected_by_all": false
  },
  {
    "event_id": 9,
    "original_result": "Normal",
    "original_score": -0.10179116254249637,
    "original_rank": 30,
    "updated_result": "Normal",
    "updated_score": -0.068115,
    "updated_rank": 56,
    "advanced_result": "Normal",
    "advanced_score": -0.109559,
    "advanced_rank": 51,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "user": "svc_backup",
    "host": "SRV-01",
    "detection_count": 0,
    "detected_by_all": false
  }
]
```

## ml_stability_summary.csv

- Records: 3
- Columns: contamination, total_events, normal_events, anomalies, anomaly_percentage, detected_events

```json
[
  {
    "contamination": 0.05,
    "total_events": 65,
    "normal_events": 61,
    "anomalies": 4,
    "anomaly_percentage": 6.15,
    "detected_events": "ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 53: ARCHIVE_CREATED (COLLECTION, 7z.exe)"
  },
  {
    "contamination": 0.1,
    "total_events": 65,
    "normal_events": 58,
    "anomalies": 7,
    "anomaly_percentage": 10.77,
    "detected_events": "ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 50: ARCHIVE_CREATED (COLLECTION, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 53: ARCHIVE_CREATED (COLLECTION, 7z.exe); ID 54: EXTERNAL_UPLOAD (EXFILTRATION, UNKNOWN); ID 62: VPN_AUTH_FAILED (INITIAL_ACCESS, UNKNOWN)"
  },
  {
    "contamination": 0.15,
    "total_events": 65,
    "normal_events": 55,
    "anomalies": 10,
    "anomaly_percentage": 15.38,
    "detected_events": "ID 0: LOGIN (INITIAL_ACCESS, UNKNOWN); ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 47: POWERSHELL_EXEC (EXECUTION, powershell.exe); ID 50: ARCHIVE_CREATED (COLLECTION, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 53: ARCHIVE_CREATED (COLLECTION, 7z.exe); ID 54: EXTERNAL_UPLOAD (EXFILTRATION, UNKNOWN); ID 62: VPN_AUTH_FAILED (INITIAL_ACCESS, UNKNOWN); ID 64: VPN_LOGIN (INITIAL_ACCESS, UNKNOWN)"
  }
]
```

## ml_stability_event_details.csv

- Records: 65
- Columns: event_id, source, event_type, stage, process, dst_port, anomaly_0.05, anomaly_0.10, anomaly_0.15, detection_count, stability_percentage

```json
[
  {
    "event_id": 0,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": true,
    "detection_count": 1,
    "stability_percentage": 33.33333333333333
  },
  {
    "event_id": 1,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 2,
    "source": "vpn_auth",
    "event_type": "VPN_LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 3,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 4,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "teams.exe",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 5,
    "source": "windows_sysmon",
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "process": "UNKNOWN",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 6,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 7,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "excel.exe",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 8,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "chrome.exe",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  },
  {
    "event_id": 9,
    "source": "windows_sysmon",
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "process": "outlook.exe",
    "dst_port": 0.0,
    "anomaly_0.05": false,
    "anomaly_0.10": false,
    "anomaly_0.15": false,
    "detection_count": 0,
    "stability_percentage": 0.0
  }
]
```

## ml_stability_model_comparison.csv

- Records: 65
- Columns: event_id, event_type, 11_feature_stability, 15_feature_stability, stability_change

```json
[
  {
    "event_id": 0,
    "event_type": "LOGIN",
    "11_feature_stability": 33.33333333333333,
    "15_feature_stability": 0.0,
    "stability_change": -33.33333333333333
  },
  {
    "event_id": 1,
    "event_type": "LOGIN",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 2,
    "event_type": "VPN_LOGIN",
    "11_feature_stability": 0.0,
    "15_feature_stability": 66.66666666666666,
    "stability_change": 66.66666666666666
  },
  {
    "event_id": 3,
    "event_type": "LOGIN",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 4,
    "event_type": "PROCESS_CREATE",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 5,
    "event_type": "LOGIN",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 6,
    "event_type": "PROCESS_CREATE",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 7,
    "event_type": "PROCESS_CREATE",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 8,
    "event_type": "PROCESS_CREATE",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  },
  {
    "event_id": 9,
    "event_type": "PROCESS_CREATE",
    "11_feature_stability": 0.0,
    "15_feature_stability": 0.0,
    "stability_change": 0.0
  }
]
```

## ml_ground_truth_evaluation.csv

- Records: 3
- Columns: model, known_attacks, detected, missed, coverage_percent

```json
[
  {
    "model": "Original 6-feature",
    "known_attacks": 7,
    "detected": 4,
    "missed": 3,
    "coverage_percent": 57.14
  },
  {
    "model": "Updated 11-feature",
    "known_attacks": 7,
    "detected": 4,
    "missed": 3,
    "coverage_percent": 57.14
  },
  {
    "model": "Advanced 15-feature",
    "known_attacks": 7,
    "detected": 4,
    "missed": 3,
    "coverage_percent": 57.14
  }
]
```

## ml_feature_ablation.csv

- Records: 260
- Columns: event_id, event_type, stage, prediction, ml_result, anomaly_score, anomaly_rank, experiment

```json
[
  {
    "event_id": 0,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.022420815152297047,
    "anomaly_rank": 13,
    "experiment": "All 11 features"
  },
  {
    "event_id": 1,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.06197714124520787,
    "anomaly_rank": 45,
    "experiment": "All 11 features"
  },
  {
    "event_id": 2,
    "event_type": "VPN_LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.004108134378867645,
    "anomaly_rank": 8,
    "experiment": "All 11 features"
  },
  {
    "event_id": 3,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.050225800290964684,
    "anomaly_rank": 32,
    "experiment": "All 11 features"
  },
  {
    "event_id": 4,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.02319213085874655,
    "anomaly_rank": 14,
    "experiment": "All 11 features"
  },
  {
    "event_id": 5,
    "event_type": "LOGIN",
    "stage": "INITIAL_ACCESS",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.029906613556728023,
    "anomaly_rank": 15,
    "experiment": "All 11 features"
  },
  {
    "event_id": 6,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.0681148877842131,
    "anomaly_rank": 55,
    "experiment": "All 11 features"
  },
  {
    "event_id": 7,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.04990559051626342,
    "anomaly_rank": 31,
    "experiment": "All 11 features"
  },
  {
    "event_id": 8,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.07128527455585287,
    "anomaly_rank": 58,
    "experiment": "All 11 features"
  },
  {
    "event_id": 9,
    "event_type": "PROCESS_CREATE",
    "stage": "EXECUTION",
    "prediction": 1,
    "ml_result": "Normal",
    "anomaly_score": -0.0681148877842131,
    "anomaly_rank": 56,
    "experiment": "All 11 features"
  }
]
```

## ml_advanced_stability_summary.csv

- Records: 3
- Columns: contamination, total_events, normal_events, anomalies, anomaly_percentage, detected_events

```json
[
  {
    "contamination": 0.05,
    "total_events": 65,
    "normal_events": 61,
    "anomalies": 4,
    "anomaly_percentage": 6.15,
    "detected_events": "ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 54: EXTERNAL_UPLOAD (EXFILTRATION, UNKNOWN)"
  },
  {
    "contamination": 0.1,
    "total_events": 65,
    "normal_events": 58,
    "anomalies": 7,
    "anomaly_percentage": 10.77,
    "detected_events": "ID 2: VPN_LOGIN (INITIAL_ACCESS, UNKNOWN); ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 44: POWERSHELL_EXEC (EXECUTION, powershell.exe); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 50: ARCHIVE_CREATED (COLLECTION, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 54: EXTERNAL_UPLOAD (EXFILTRATION, UNKNOWN)"
  },
  {
    "contamination": 0.15,
    "total_events": 65,
    "normal_events": 55,
    "anomalies": 10,
    "anomaly_percentage": 15.38,
    "detected_events": "ID 2: VPN_LOGIN (INITIAL_ACCESS, UNKNOWN); ID 37: CONNECTION_BLOCKED (EXFILTRATION, UNKNOWN); ID 44: POWERSHELL_EXEC (EXECUTION, powershell.exe); ID 46: CREDENTIAL_DUMP (CREDENTIAL_ACCESS, powershell.exe); ID 50: ARCHIVE_CREATED (COLLECTION, powershell.exe); ID 51: DB_ACCESS (COLLECTION, UNKNOWN); ID 53: ARCHIVE_CREATED (COLLECTION, 7z.exe); ID 54: EXTERNAL_UPLOAD (EXFILTRATION, UNKNOWN); ID 62: VPN_AUTH_FAILED (INITIAL_ACCESS, UNKNOWN); ID 64: VPN_LOGIN (INITIAL_ACCESS, UNKNOWN)"
  }
]
```

## final_ml_report.md

# Digital Forensic Timeline - Final ML Report

## 1. Project Overview
This report compares the original 6-feature, updated 11-feature, and experimental 15-feature Isolation Forest models.

Dataset: 65 forensic events
Algorithm: Isolation Forest
Contamination: 0.10
Estimators: 100

## 2. Three-Model Comparison

The following table compares anomaly detection results from all three models for each forensic event.

|   event_id | original_result   |   original_score |   original_rank | updated_result   |   updated_score |   updated_rank | advanced_result   |   advanced_score |   advanced_rank | event_type         | stage             | process        | user       | host    |   detection_count | detected_by_all   |
|-----------:|:------------------|-----------------:|----------------:|:-----------------|----------------:|---------------:|:------------------|-----------------:|----------------:|:-------------------|:------------------|:---------------|:-----------|:--------|------------------:|:------------------|
|          0 | Normal            |      -0.0173831  |              10 | Normal           |       -0.022421 |             13 | Normal            |        -0.023735 |              12 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | svc_backup | SRV-01  |                 0 | False             |
|          1 | Normal            |      -0.0947869  |              24 | Normal           |       -0.061977 |             45 | Normal            |        -0.074305 |              23 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | jsmith     | PC-001  |                 0 | False             |
|          2 | Normal            |      -0.029029   |              11 | Normal           |       -0.004108 |              8 | Anomaly           |         0.018636 |               6 | VPN_LOGIN          | INITIAL_ACCESS    | UNKNOWN        | amartin    | UNKNOWN |                 1 | False             |
|          3 | Normal            |      -0.0937655  |              22 | Normal           |       -0.050226 |             32 | Normal            |        -0.062359 |              18 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | rkumar     | PC-003  |                 0 | False             |
|          4 | Normal            |      -0.0751158  |              16 | Normal           |       -0.023192 |             14 | Normal            |        -0.092709 |              35 | PROCESS_CREATE     | EXECUTION         | teams.exe      | svc_backup | SRV-01  |                 0 | False             |
|          5 | Normal            |      -0.0947869  |              25 | Normal           |       -0.029907 |             15 | Normal            |        -0.040026 |              14 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | amartin    | PC-002  |                 0 | False             |
|          6 | Normal            |      -0.101791   |              29 | Normal           |       -0.068115 |             55 | Normal            |        -0.109559 |              50 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | svc_backup | SRV-01  |                 0 | False             |
|          7 | Normal            |      -0.108009   |              34 | Normal           |       -0.049906 |             31 | Normal            |        -0.069029 |              20 | PROCESS_CREATE     | EXECUTION         | excel.exe      | jsmith     | PC-001  |                 0 | False             |
|          8 | Normal            |      -0.148241   |              54 | Normal           |       -0.071285 |             58 | Normal            |        -0.12178  |              60 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | jsmith     | PC-001  |                 0 | False             |
|          9 | Normal            |      -0.101791   |              30 | Normal           |       -0.068115 |             56 | Normal            |        -0.109559 |              51 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | svc_backup | SRV-01  |                 0 | False             |
|         10 | Normal            |      -0.0959054  |              27 | Normal           |       -0.048241 |             27 | Normal            |        -0.070169 |              21 | PROCESS_CREATE     | EXECUTION         | excel.exe      | rkumar     | PC-003  |                 0 | False             |
|         11 | Normal            |      -0.148241   |              55 | Normal           |       -0.04582  |             24 | Normal            |        -0.077449 |              24 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | amartin    | PC-002  |                 0 | False             |
|         12 | Normal            |      -0.127662   |              43 | Normal           |       -0.062833 |             47 | Normal            |        -0.10582  |              49 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | rkumar     | PC-003  |                 0 | False             |
|         13 | Normal    

## ML limitations

- Anomaly detection results are not confirmed attack labels.
- Unlabelled events must not be treated as known benign events.
- Model predictions should be reviewed against original forensic evidence.


# RAG Evidence Retrieval

Retrieved documents: 1

## Retrieved Evidence 1

FORENSIC EVENT Event ID: 46 Record ID: 74 Timestamp: 2026-07-08 10:28:33 Source: windows_sysmon Event Type: CREDENTIAL_DUMP Attack Stage: CREDENTIAL_ACCESS Risk Classification: high Rule: W-SYSMON10-LSASS Summary: powershell.exe opened a handle to lsass.exe on PC-001 (memory read) Host: PC-001 User: jsmith Source IP: Unknown Destination IP: Unknown Destination Port: Unknown Process: powershell.exe Command Line: Unknown File Path: Unknown Entity ID: ENT-002 Entity Label: PC-001 Entity Confidence: 0.988 Raw Evidence: 07/08/2026 10:28:33 AM,Sysmon,10,PC-001,CORP\jsmith,,C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe,,,C:\Windows\System32\lsass.exe,0x1010,,,,

**Source metadata**

```json
{
  "type": "forensic_event",
  "event_id": 46,
  "timestamp": "2026-07-08 10:28:33",
  "event_type": "CREDENTIAL_DUMP",
  "stage": "CREDENTIAL_ACCESS",
  "risk": "high",
  "source": "windows_sysmon",
  "entity_id": "ENT-002"
}
```

# Chain-specific Investigation Interpretation

Each chain is interpreted independently. Where AI output does not meet the evidence and formatting requirements, a rule-based evidence-grounded interpretation is provided.

## Investigation Chain C01

**Interpretation source:** Evidence-grounded forensic interpretation

## Chain-specific interpretation
The recorded activity includes access to a credential-related process. The chain also records an external data transfer, database access, archive creation, PowerShell execution and authentication activity, which should be correlated with the surrounding activity.

## Important uncertainties
- The available evidence does not establish that credentials were successfully extracted.
- The transfer alone does not establish that sensitive data was disclosed or stolen.

## Suggested evidence validation
- Review process-access telemetry, memory-related artifacts, and endpoint security records.
- Verify the destination, transfer purpose, and available network records.


## Investigation Chain C02

**Interpretation source:** Evidence-grounded forensic interpretation

## Chain-specific interpretation
The records include a blocked network connection. The chain also records an unsuccessful authentication attempt, authentication activity and process creation, which should be correlated with the surrounding activity.

## Important uncertainties
- A blocked connection does not establish successful communication or data transfer.
- A failed login alone does not establish brute-force activity or unauthorized access.

## Suggested evidence validation
- Correlate firewall records with endpoint and network telemetry.
- Correlate authentication records with account, host, and session activity.


# AI Generation Summary

- Model: qwen2.5:1.5b
- Generation status: completed_with_evidence_grounded_fallbacks
- Chains using evidence-grounded fallback: 2
- Generation attempts: 4

# Limitations and Forensic Safeguards

- AI interpretations are supplementary and must be independently reviewed.
- Machine-learning anomalies are not confirmed attacks.
- Missing evidence must not be interpreted as proof of an event.
- Original logs and artifacts should be preserved.
- Findings should be validated using source-system records.

# Conclusion

The system combines forensic event analysis, timeline reconstruction, entity correlation, anomaly detection, RAG-based evidence retrieval, and AI-assisted reporting to support digital forensic investigations.

---

*End of Digital Forensic Investigation Report*
