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
|         13 | Normal            |      -0.101791   |              31 | Normal           |       -0.068115 |             57 | Normal            |        -0.109559 |              52 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | svc_backup | SRV-01  |                 0 | False             |
|         14 | Normal            |      -0.148241   |              56 | Normal           |       -0.084643 |             62 | Normal            |        -0.135514 |              64 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | jsmith     | PC-001  |                 0 | False             |
|         15 | Normal            |      -0.0664275  |              15 | Normal           |       -0.033837 |             17 | Normal            |        -0.079411 |              26 | PROCESS_CREATE     | EXECUTION         | explorer.exe   | svc_backup | SRV-01  |                 0 | False             |
|         16 | Normal            |      -0.11651    |              39 | Normal           |       -0.047649 |             25 | Normal            |        -0.116115 |              56 | PROCESS_CREATE     | EXECUTION         | notepad.exe    | jsmith     | PC-001  |                 0 | False             |
|         17 | Normal            |      -0.102384   |              33 | Normal           |       -0.041118 |             21 | Normal            |        -0.102518 |              41 | PROCESS_CREATE     | EXECUTION         | explorer.exe   | rkumar     | PC-003  |                 0 | False             |
|         18 | Normal            |      -0.0981864  |              28 | Normal           |       -0.03901  |             20 | Normal            |        -0.079774 |              27 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | amartin    | PC-002  |                 0 | False             |
|         19 | Normal            |      -0.11651    |              40 | Normal           |       -0.047649 |             26 | Normal            |        -0.116115 |              57 | PROCESS_CREATE     | EXECUTION         | notepad.exe    | jsmith     | PC-001  |                 0 | False             |
|         20 | Normal            |      -0.0936309  |              21 | Normal           |       -0.035479 |             18 | Normal            |        -0.083623 |              28 | PROCESS_CREATE     | EXECUTION         | notepad.exe    | rkumar     | PC-003  |                 0 | False             |
|         21 | Normal            |      -0.116183   |              36 | Normal           |       -0.086291 |             64 | Normal            |        -0.119035 |              58 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | svc_backup | SRV-01  |                 0 | False             |
|         22 | Normal            |      -0.148241   |              57 | Normal           |       -0.084643 |             63 | Normal            |        -0.135514 |              65 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | jsmith     | PC-001  |                 0 | False             |
|         23 | Normal            |      -0.131012   |              44 | Normal           |       -0.067348 |             53 | Normal            |        -0.121786 |              61 | PROCESS_CREATE     | EXECUTION         | teams.exe      | rkumar     | PC-003  |                 0 | False             |
|         24 | Normal            |      -0.0505464  |              14 | Normal           |       -0.035486 |             19 | Normal            |        -0.037773 |              13 | LOGIN_FAILED       | INITIAL_ACCESS    | UNKNOWN        | rkumar     | PC-003  |                 0 | False             |
|         25 | Normal            |      -0.116183   |              37 | Normal           |       -0.086291 |             65 | Normal            |        -0.119035 |              59 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | svc_backup | SRV-01  |                 0 | False             |
|         26 | Normal            |      -0.0937655  |              23 | Normal           |       -0.053959 |             39 | Normal            |        -0.070913 |              22 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | rkumar     | PC-003  |                 0 | False             |
|         27 | Normal            |      -0.13867    |              50 | Normal           |       -0.059588 |             41 | Normal            |        -0.110681 |              55 | PROCESS_CREATE     | EXECUTION         | teams.exe      | jsmith     | PC-001  |                 0 | False             |
|         28 | Normal            |      -0.121357   |              41 | Normal           |       -0.064762 |             50 | Normal            |        -0.127173 |              62 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | rkumar     | PC-003  |                 0 | False             |
|         29 | Normal            |      -0.108009   |              35 | Normal           |       -0.051283 |             34 | Normal            |        -0.063877 |              19 | PROCESS_CREATE     | EXECUTION         | excel.exe      | amartin    | PC-002  |                 0 | False             |
|         30 | Normal            |      -0.152445   |              58 | Normal           |       -0.064979 |             52 | Normal            |        -0.10133  |              39 | FILE_CREATE        | COLLECTION        | explorer.exe   | jsmith     | PC-001  |                 0 | False             |
|         31 | Normal            |      -0.152445   |              59 | Normal           |       -0.067732 |             54 | Normal            |        -0.10133  |              40 | FILE_CREATE        | COLLECTION        | explorer.exe   | jsmith     | PC-001  |                 0 | False             |
|         32 | Normal            |      -0.121357   |              42 | Normal           |       -0.064762 |             51 | Normal            |        -0.127173 |              63 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | rkumar     | PC-003  |                 0 | False             |
|         33 | Normal            |      -0.101791   |              32 | Normal           |       -0.06397  |             49 | Normal            |        -0.104117 |              47 | PROCESS_CREATE     | EXECUTION         | outlook.exe    | svc_backup | SRV-01  |                 0 | False             |
|         34 | Normal            |      -0.13867    |              51 | Normal           |       -0.060332 |             42 | Normal            |        -0.093631 |              36 | PROCESS_CREATE     | EXECUTION         | teams.exe      | amartin    | PC-002  |                 0 | False             |
|         35 | Normal            |      -0.131012   |              45 | Normal           |       -0.063557 |             48 | Normal            |        -0.10504  |              48 | PROCESS_CREATE     | EXECUTION         | teams.exe      | rkumar     | PC-003  |                 0 | False             |
|         36 | Normal            |      -0.152445   |              60 | Normal           |       -0.072027 |             60 | Normal            |        -0.11063  |              53 | FILE_CREATE        | COLLECTION        | explorer.exe   | jsmith     | PC-001  |                 0 | False             |
|         37 | Anomaly           |       0.0464672  |               1 | Anomaly          |        0.036292 |              1 | Anomaly           |         0.070887 |               1 | CONNECTION_BLOCKED | EXFILTRATION      | UNKNOWN        | UNKNOWN    | UNKNOWN |                 3 | True              |
|         38 | Normal            |      -0.152445   |              61 | Normal           |       -0.071295 |             59 | Normal            |        -0.11063  |              54 | FILE_CREATE        | COLLECTION        | explorer.exe   | jsmith     | PC-001  |                 0 | False             |
|         39 | Normal            |      -0.13867    |              52 | Normal           |       -0.060332 |             43 | Normal            |        -0.093631 |              37 | PROCESS_CREATE     | EXECUTION         | teams.exe      | amartin    | PC-002  |                 0 | False             |
|         40 | Normal            |      -0.116183   |              38 | Normal           |       -0.077112 |             61 | Normal            |        -0.103001 |              46 | PROCESS_CREATE     | EXECUTION         | chrome.exe     | svc_backup | SRV-01  |                 0 | False             |
|         41 | Normal            |      -0.131169   |              46 | Normal           |       -0.057461 |             40 | Normal            |        -0.102641 |              42 | FILE_CREATE        | COLLECTION        | explorer.exe   | rkumar     | PC-003  |                 0 | False             |
|         42 | Normal            |      -0.0947869  |              26 | Normal           |       -0.062364 |             46 | Normal            |        -0.078482 |              25 | LOGIN              | INITIAL_ACCESS    | UNKNOWN        | jsmith     | PC-001  |                 0 | False             |
|         43 | Normal            |      -0.088909   |              17 | Normal           |       -0.051911 |             35 | Normal            |        -0.086428 |              29 | FILE_CREATE        | COLLECTION        | explorer.exe   | svc_backup | SRV-01  |                 0 | False             |
|         44 | Normal            |      -0.0449744  |              13 | Anomaly          |        0.002739 |              7 | Anomaly           |         0.021644 |               5 | POWERSHELL_EXEC    | EXECUTION         | powershell.exe | jsmith     | PC-001  |                 2 | False             |
|         45 | Normal            |      -0.131169   |              47 | Normal           |       -0.051223 |             33 | Normal            |        -0.102641 |              43 | FILE_CREATE        | COLLECTION        | explorer.exe   | rkumar     | PC-003  |                 0 | False             |
|         46 | Anomaly           |       0.0373194  |               2 | Normal           |       -0.018816 |             12 | Anomaly           |         0.045746 |               2 | CREDENTIAL_DUMP    | CREDENTIAL_ACCESS | powershell.exe | jsmith     | PC-001  |                 2 | False             |
|         47 | Normal            |      -0.00677359 |               8 | Normal           |       -0.013385 |             11 | Normal            |        -0.043583 |              15 | POWERSHELL_EXEC    | EXECUTION         | powershell.exe | svc_backup | SRV-01  |                 0 | False             |
|         48 | Normal            |      -0.088909   |              18 | Normal           |       -0.052679 |             36 | Normal            |        -0.086428 |              30 | FILE_CREATE        | COLLECTION        | explorer.exe   | svc_backup | SRV-01  |                 0 | False             |
|         49 | Normal            |      -0.029029   |              12 | Normal           |       -0.006286 |              9 | Normal            |        -0.010754 |              11 | VPN_LOGIN          | INITIAL_ACCESS    | UNKNOWN        | jsmith     | UNKNOWN |                 0 | False             |
|         50 | Anomaly           |       0.0179164  |               5 | Anomaly          |        0.007556 |              5 | Anomaly           |         0.00097  |               7 | ARCHIVE_CREATED    | COLLECTION        | powershell.exe | svc_backup | SRV-01  |                 3 | True              |
|         51 | Anomaly           |       0.030672   |               3 | Anomaly          |        0.009436 |              2 | Anomaly           |         0.031407 |               4 | DB_ACCESS          | COLLECTION        | UNKNOWN        | UNKNOWN    | UNKNOWN |                 3 | True              |
|         52 | Normal            |      -0.13867    |              53 | Normal           |       -0.060332 |             44 | Normal            |        -0.093631 |              38 | PROCESS_CREATE     | EXECUTION         | teams.exe      | amartin    | PC-002  |                 0 | False             |
|         53 | Anomaly           |       0.0240286  |               4 | Anomaly          |        0.009297 |              3 | Normal            |        -0.00939  |              10 | ARCHIVE_CREATED    | COLLECTION        | 7z.exe         | jsmith     | PC-001  |                 2 | False             |
|         54 | Anomaly           |       0.00451573 |               7 | Anomaly          |        0.004403 |              6 | Anomaly           |         0.035    |               3 | EXTERNAL_UPLOAD    | EXFILTRATION      | UNKNOWN        | UNKNOWN    | UNKNOWN |                 3 | True              |
|         55 | Normal            |      -0.131169   |              48 | Normal           |       -0.030572 |             16 | Normal            |        -0.102641 |              44 | FILE_CREATE        | COLLECTION        | explorer.exe   | rkumar     | PC-003  |                 0 | False             |
|         56 | Normal            |      -0.088909   |              19 | Normal           |       -0.043489 |             23 | Normal            |        -0.086428 |              31 | FILE_CREATE        | COLLECTION        | explorer.exe   | svc_backup | SRV-01  |                 0 | False             |
|         57 | Normal            |      -0.152445   |              62 | Normal           |       -0.048897 |             28 | Normal            |        -0.087252 |              33 | FILE_CREATE        | COLLECTION        | explorer.exe   | amartin    | PC-002  |                 0 | False             |
|         58 | Normal            |      -0.131169   |              49 | Normal           |       -0.04254  |             22 | Normal            |        -0.102641 |              45 | FILE_CREATE        | COLLECTION        | explorer.exe   | rkumar     | PC-003  |                 0 | False             |
|         59 | Normal            |      -0.152445   |              63 | Normal           |       -0.048897 |             29 | Normal            |        -0.087252 |              34 | FILE_CREATE        | COLLECTION        | explorer.exe   | amartin    | PC-002  |                 0 | False             |
|         60 | Normal            |      -0.088909   |              20 | Normal           |       -0.049722 |             30 | Normal            |        -0.086428 |              32 | FILE_CREATE        | COLLECTION        | explorer.exe   | svc_backup | SRV-01  |                 0 | False             |
|         61 | Normal            |      -0.152445   |              64 | Normal           |       -0.052706 |             37 | Normal            |        -0.059434 |              16 | FILE_CREATE        | COLLECTION        | explorer.exe   | amartin    | PC-002  |                 0 | False             |
|         62 | Anomaly           |       0.00765415 |               6 | Anomaly          |        0.008036 |              4 | Normal            |        -0.003849 |               9 | VPN_AUTH_FAILED    | INITIAL_ACCESS    | UNKNOWN        | rkumar     | UNKNOWN |                 2 | False             |
|         63 | Normal            |      -0.152445   |              65 | Normal           |       -0.052706 |             38 | Normal            |        -0.059434 |              17 | FILE_CREATE        | COLLECTION        | explorer.exe   | amartin    | PC-002  |                 0 | False             |
|         64 | Normal            |      -0.00695894 |               9 | Normal           |       -0.007048 |             10 | Normal            |        -0.001455 |               8 | VPN_LOGIN          | INITIAL_ACCESS    | UNKNOWN        | rkumar     | UNKNOWN |                 0 | False             |

## 3. Ground-Truth Evaluation

The following results measure detection coverage among seven known attack-chain events. The remaining 58 events are unlabelled, not confirmed benign.

| model               |   known_attacks |   detected |   missed |   coverage_percent |
|:--------------------|----------------:|-----------:|---------:|-------------------:|
| Original 6-feature  |               7 |          4 |        3 |              57.14 |
| Updated 11-feature  |               7 |          4 |        3 |              57.14 |
| Advanced 15-feature |               7 |          4 |        3 |              57.14 |

## 4. Model Stability Comparison

|   event_id | event_type         |   11_feature_stability |   15_feature_stability |   stability_change |
|-----------:|:-------------------|-----------------------:|-----------------------:|-------------------:|
|         37 | CONNECTION_BLOCKED |               100      |               100      |             0      |
|         44 | POWERSHELL_EXEC    |                 0      |                66.6667 |            66.6667 |
|         46 | CREDENTIAL_DUMP    |               100      |               100      |             0      |
|         51 | DB_ACCESS          |               100      |               100      |             0      |
|         53 | ARCHIVE_CREATED    |               100      |                33.3333 |           -66.6667 |
|         54 | EXTERNAL_UPLOAD    |                66.6667 |               100      |            33.3333 |

## 5. Important Findings

- All three models detected 7 anomalies each.
- Four events were detected by all three models.
- Four events were detected by exactly two models.
- One event was detected by exactly one model.
- Fifty-six events were not detected as anomalies by any model.
- Event 44 (POWERSHELL_EXEC) was detected by the 11-feature and 15-feature models.
- Event 46 (CREDENTIAL_DUMP) was detected by the 6-feature and 15-feature models.
- Event 53 (ARCHIVE_CREATED) was detected by the 6-feature and 11-feature models.
- All three models achieved the same known-attack detection coverage: 4 out of 7 events (57.14%).

## 6. Model Selection

The 11-feature model is retained as the baseline model. The 15-feature model remains an experimental candidate because it does not improve overall known-attack coverage. The three models identify different events despite producing the same total anomaly count.

## 7. Limitations

- The dataset contains only 65 events.
- Isolation Forest is an unsupervised anomaly-detection algorithm.
- Anomalies are unusual events, not confirmed attacks.
- The 58 unlabelled events cannot be treated as known negatives.
- Results should be validated using a larger labelled dataset.

## 8. Conclusion

The ML integration adds anomaly detection, feature engineering, ground-truth evaluation, stability testing, and three-model comparison to the forensic timeline project. The 11-feature model remains the baseline, while the 15-feature model provides additional forensic indicators for further experimentation.