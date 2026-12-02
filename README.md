# Digital Forensic Timeline Reconstruction

Rule-based, explainable implementation of the seven-stage pipeline from
*An Explainable Framework for Digital Forensic Timeline Reconstruction Using Heterogeneous System Logs*,
restricted to three log sources: **Windows / Sysmon**, **Firewall / Network**, **VPN / Auth**.

Stack: Python 3.10+, pandas, NetworkX, SQLite, Streamlit, matplotlib. No ML, no external APIs, no Docker.

```
Log Collection -> Log Normalization -> Event Extraction -> Entity Resolution
-> Cross-Source Event Graph -> Timeline Reconstruction -> Investigation Report
```

## Run it

```bash
pip install -r requirements.txt
python -m forensic.sample_data          # (re)generate synthetic sample logs   -> data/samples/
python -m forensic.pipeline             # run end-to-end on the samples, print the top report
python -m forensic.evaluate             # score the top chain against data/samples/ground_truth.json
python -m pytest -q                     # unit + pipeline + Streamlit page smoke tests
streamlit run app.py                    # dashboard: Upload / Timeline / Graph / Investigation Report
```

## Layout

| Path | Stage | Contents |
|---|---|---|
| `forensic/config.py` | all | Every rule table, weight, threshold and template. Tune here. |
| `forensic/collection.py` | 1 | `RawLog`, rule-based source detection, file / upload / directory loaders |
| `forensic/normalization.py` | 2 | Per-source parsers into one canonical schema; AM/PM, epoch and ISO-8601 timestamps -> UTC |
| `forensic/extraction.py` | 3 | Rule functions per source; each event stores the `rule` id that fired |
| `forensic/entity_resolution.py` | 4 | Union-find over identifiers with three link rules and per-entity confidence |
| `forensic/graph_builder.py` | 5 | NetworkX DAG of events; same-entity / temporal edges with transition weights alpha |
| `forensic/timeline.py` | 6 | Max-suspicion chain search h(P)=prod(alpha), template matching, missing-event detection |
| `forensic/report.py` | 7 | Attack Confidence Index (Eq. 2) with per-component explanations, evidence, recommendations |
| `forensic/pipeline.py` | - | Orchestration; `run_pipeline(raw_logs, settings)` -> `PipelineResult` |
| `forensic/storage.py` | - | SQLite persistence (`data/forensic.db`); runs reload on dashboard start |
| `forensic/sample_data.py` | - | Seeded synthetic log generator + `ground_truth.json` |
| `forensic/evaluate.py` | - | Timeline completeness / precision / ordering vs ground truth |
| `app.py`, `pages/` | UI | Home, Upload, Timeline, Graph, Investigation Report |
| `ui/common.py`, `ui/plots.py` | UI | Sidebar settings, state, tables, matplotlib figures |
| `tests/` | - | pytest suite (26 tests) |

## How each module works (what to say when explaining it)

**1. Log Collection** - reads files as text, never modifies them. Source is detected from shape:
CSV header with `EventID` -> Windows/Sysmon; `session=`/`client_ip=` keys -> VPN; `<epoch> ... src=` -> firewall.
The Upload page lets you override the detection.

**2. Log Normalization** - every record becomes the same 22-column schema (`config.CANONICAL_COLUMNS`).
Timestamp handling: `07/08/2026 10:20:15 PM` (Windows), `1783549215` (firewall epoch) and
`2026-07-08T22:20:15Z` (VPN ISO-8601) all become the same tz-naive UTC datetime. The Windows clock's
UTC offset is a setting (`windows_tz_offset_hours`). `CORP\JSmith` -> `jsmith`, image paths -> process
basename, VPN device labels are qualified by user (`jsmith/User Device`) because "User Device" alone is generic.

**3. Event Extraction** - plain `if` rules (`extraction.py`):
`4624`->LOGIN (logon type 3/7/10 -> LOGIN_REMOTE), `4625`->LOGIN_FAILED, `4672`->PRIVILEGE_ESCALATION,
`4698`->SCHEDULED_TASK, `4720`->USER_CREATED, `6416`->USB_DEVICE_ATTACHED,
Sysmon `1`/`4688` process create -> CREDENTIAL_DUMP if the command mentions lsass/mimikatz/procdump/...,
else POWERSHELL_EXEC if powershell/pwsh, else PROCESS_CREATE; Sysmon `10` with target `lsass.exe` -> CREDENTIAL_DUMP;
Sysmon `11` -> ARCHIVE_CREATED for .zip/.rar/.7z/... else FILE_CREATE; Sysmon `12-14` on Run/RunOnce keys -> REGISTRY_RUN_KEY.
Firewall: DENY/DROP -> CONNECTION_BLOCKED; allowed traffic to a DB port from a non-whitelisted client -> DB_ACCESS;
>= 50 MB to a non-internal IP -> EXTERNAL_UPLOAD. VPN: connect -> VPN_LOGIN, auth_failed -> VPN_AUTH_FAILED.
Each type has a stage and a risk level (benign / suspicious / high) in `config.EVENT_CATALOG`.
Records matching no rule are not events but still feed entity resolution (e.g. Sysmon 3 network connections).

**4. Entity Resolution** - identifiers are `(kind, value)` pairs: host, ip, session, device.
Links: identifiers in the same record (`co_occurrence`, 1.0; e.g. Sysmon 3 gives `PC-001 <-> 192.168.1.25`,
a VPN connect gives `S-4471 <-> 192.168.1.25 <-> jsmith/User Device`), the tunnel IP of a session
(`vpn_session`, 0.95), and the same user seen in two sources within 60 min (`user_bridge`, 0.70, nearest record only).
Union-find merges them; entity confidence = mean link confidence. Every link is listed with the record that proves it.

**5. Cross-Source Event Graph** - nodes are events; edges point forward in time.
`same_entity` edge when both events belong to one resolved entity within 60 min; `temporal` edge when they share a
user across entities within 5 min. Edge weight alpha comes from `config.TRANSITION_WEIGHTS`
(e.g. POWERSHELL_EXEC -> CREDENTIAL_DUMP = 0.95) or from stage order (forward 0.55 / same 0.35 / backward 0.15).

**6. Timeline Reconstruction** - Eq. 1: `h(P) = prod(alpha_i)`. A dynamic programme over the time-ordered DAG finds,
for every event and chain length, the highest-h chain ending there (only edges with alpha >= 0.5 are followed,
chains below `chain_threshold` are dropped, ties broken by the smaller time gap). Chains with no suspicious/high event
are discarded and chains whose evidence set is contained in another chain's are removed. The surviving chain is
sorted chronologically and compared with the templates in `config.ATTACK_TEMPLATES`; a template stage that is
absent between two present stages is a **potential missing event** with confidence
`0.5*coverage + 0.25*[previous stage present] + 0.25*[next stage present]`.

**7. Investigation Report** - Eq. 2: `ACI = w1*S_src + w2*T_coh + w3*R_ent + w4*M_pat`
- `S_src` = distinct sources with non-benign evidence / 3
- `T_coh` = mean gap score (1.0 for gaps <= 15 min, linearly to 0.0 at 120 min)
- `R_ent` = mean confidence of the chain's entities
- `M_pat` = template coverage x chronological-order score (0 when fewer than two stages match)
Default weights 0.15 / 0.15 / 0.20 / 0.50, tunable in the sidebar. Tiers follow Table 1 of the paper
(Low < 35, Medium < 60, High < 82, Critical >= 82). Recommendations are one-line rules per event type.
The report lists every log source and record id behind the score and can be downloaded as Markdown or JSON.

## Sample data

`data/samples/` holds three files with the Section-1 scenario injected at 10:20-10:42 UTC on host PC-001
(user jsmith) plus seeded benign noise from three other hosts, a failed logon, a blocked connection, a legitimate
app-server DB query and a routine PowerShell job. `ground_truth.json` lists the seven attack events; the pipeline
never reads it. `python -m forensic.sample_data --seed N` regenerates with different noise (also from the Upload page).

Expected result on the bundled sample: chain C01 = LOGIN -> POWERSHELL_EXEC -> CREDENTIAL_DUMP -> VPN_LOGIN ->
DB_ACCESS -> ARCHIVE_CREATED -> EXTERNAL_UPLOAD on entity PC-001, ACI in the Critical tier, PRIVILEGE_ESCALATION
flagged as a potential missing event; the failed-logon/blocked-connection noise on PC-003 ranks as a Medium chain.
Numbers are computed at run time, not stored.

## Uploading your own logs

One file per source, formats as in `data/samples/`:
- Windows/Sysmon CSV with columns `TimeCreated,Channel,EventID,Computer,User,LogonType,Image,CommandLine,TargetFilename,TargetImage,GrantedAccess,SourceIp,DestinationIp,DestinationPort,Message`
  (extra columns are ignored; `IpAddress`, `NewProcessName`, `TargetObject` are accepted aliases)
- Firewall: `<epoch> action=ALLOW|DENY src=<ip> spt=<port> dst=<ip> dpt=<port> proto=TCP bytes_out=<n> bytes_in=<n>`
- VPN: `<ISO-8601Z> <gateway> action=connect|disconnect|auth_failed user=<u> session=<id> device="<label>" client_ip=<ip> assigned_ip=<ip>`

## Limitations (mirrors Section 7 of the paper)

Synthetic / small logs only; ACI weights and transition weights are hand-set, not learned; entity resolution needs at
least one record that ties identifiers together (a VPN log with only a session id will not link without the user
bridge); clock skew is handled only by a global per-source offset.

## Machine Learning - Anomaly Detection

This project includes an experimental unsupervised machine learning
module using the Isolation Forest algorithm.

### ML Features
- Extracts 65 forensic events from the existing pipeline.
- Prepares six machine learning features.
- Encodes categorical features using OneHotEncoder.
- Scales numerical features using StandardScaler.
- Detects unusual event patterns using Isolation Forest.

### Experimental Results
- Total events analyzed: 65
- Normal events: 58
- Anomalies detected: 7
- Contamination setting: 10%

### Generated ML Report

The enhanced investigation report is generated at:

`outputs/ml_enhanced_report.md`

### Run the ML Model

```bash
python -m ml.features
python -m ml.anomaly_model
python -m ml.enhanced_report
```

**Note:** Anomaly detections indicate unusual patterns, not confirmed
cyberattacks. The current dataset is small and requires further
validation before production use.
