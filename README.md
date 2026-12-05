# Digital Forensic Timeline Reconstruction

An explainable digital forensic investigation system that combines a **seven-stage rule-based forensic pipeline** with **experimental unsupervised machine learning** for anomaly detection.

Based on *An Explainable Framework for Digital Forensic Timeline Reconstruction Using Heterogeneous System Logs*, the project analyzes three log sources:

- Windows / Sysmon
- Firewall / Network
- VPN / Auth

**Technology Stack:** Python 3.10+, pandas, NetworkX, SQLite, Streamlit, matplotlib, scikit-learn.

No external APIs or Docker are required.

## System Architecture

### Rule-Based Forensic Pipeline

```text
Log Collection
      |
Log Normalization
      |
Event Extraction
      |
Entity Resolution
      |
Cross-Source Event Graph
      |
Timeline Reconstruction
      |
Investigation Report
```

### Machine Learning Integration

```text
Forensic Pipeline
      |
Extracted Forensic Events
      |
Feature Engineering
      |
Data Preprocessing
      |
Isolation Forest Models
      |
Anomaly Detection
      |
Model Comparison and Evaluation
      |
ML Analysis Dashboard and Final Report
```

## Run the Project

Install dependencies:

```bash
pip install -r requirements.txt
```

Generate sample logs:

```bash
python -m forensic.sample_data
```

Run the forensic pipeline:

```bash
python -m forensic.pipeline
```

Evaluate the forensic reconstruction:

```bash
python -m forensic.evaluate
```

Run tests:

```bash
python -m pytest -q
```

Start the Streamlit application:

```bash
streamlit run app.py
```

The dashboard includes:

- Upload
- Timeline
- Graph
- Investigation Report
- Machine Learning Analysis

## Project Structure

| Path | Purpose |
|---|---|
| `forensic/config.py` | Rule tables, weights, thresholds and templates |
| `forensic/collection.py` | Log collection and source detection |
| `forensic/normalization.py` | Converts logs into a canonical schema |
| `forensic/extraction.py` | Rule-based forensic event extraction |
| `forensic/entity_resolution.py` | Entity identification and linking |
| `forensic/graph_builder.py` | Cross-source forensic event graph |
| `forensic/timeline.py` | Timeline reconstruction and missing-event detection |
| `forensic/report.py` | Investigation report and Attack Confidence Index |
| `forensic/pipeline.py` | End-to-end pipeline orchestration |
| `forensic/storage.py` | SQLite persistence |
| `forensic/sample_data.py` | Synthetic forensic sample generation |
| `forensic/evaluate.py` | Forensic reconstruction evaluation |
| `ml/features.py` | Original 11-feature model feature engineering |
| `ml/anomaly_model.py` | Primary 11-feature Isolation Forest |
| `ml/advanced_features.py` | Advanced 15-feature engineering |
| `ml/advanced_anomaly_model.py` | Advanced Isolation Forest |
| `ml/compare_models.py` | Original 6-feature vs updated 11-feature comparison |
| `ml/compare_all_models.py` | Three-model comparison |
| `ml/feature_ablation.py` | Feature ablation experiment |
| `ml/evaluate_model.py` | Contamination and model stability evaluation |
| `ml/prepare_ground_truth.py` | Ground-truth dataset preparation |
| `ml/evaluate_ground_truth.py` | Known attack event evaluation |
| `ml/compare_stability.py` | 11-feature vs 15-feature stability comparison |
| `ml/final_ml_report.py` | Final consolidated ML report generation |
| `app.py`, `pages/` | Streamlit application and dashboard pages |
| `ui/` | Shared dashboard components and plots |
| `tests/` | Automated tests |
| `outputs/` | ML evaluation results, comparisons and reports |

## Seven-Stage Forensic Pipeline

### 1. Log Collection

Collects Windows/Sysmon, Firewall/Network and VPN/Auth logs from files or uploads. Original records are not modified.

### 2. Log Normalization

Converts different log formats into a common canonical schema. Timestamp formats are normalized into UTC.

### 3. Event Extraction

Uses explainable rule-based logic to identify forensic events such as:

- LOGIN
- LOGIN_FAILED
- POWERSHELL_EXEC
- CREDENTIAL_DUMP
- PRIVILEGE_ESCALATION
- ARCHIVE_CREATED
- DB_ACCESS
- EXTERNAL_UPLOAD
- CONNECTION_BLOCKED
- VPN_LOGIN

Each extracted event contains the rule that triggered it.

### 4. Entity Resolution

Connects identifiers such as hosts, IP addresses, sessions and devices using co-occurrence, VPN session and user-bridge relationships.

### 5. Cross-Source Event Graph

Builds a NetworkX directed graph connecting related forensic events based on entity relationships and temporal proximity.

### 6. Timeline Reconstruction

Uses event relationships and transition weights to reconstruct suspicious activity chains. It also identifies potential missing stages in an attack sequence.

### 7. Investigation Report

Calculates an Attack Confidence Index (ACI) using source diversity, temporal coherence, entity confidence and attack-pattern matching.

The report includes evidence, recommendations and supporting event information.

## Machine Learning - Anomaly Detection

The project integrates an experimental unsupervised machine learning module using **Isolation Forest**.

The purpose is to identify unusual forensic event patterns that may deserve further investigation.

### Machine Learning Models

Three model configurations are implemented and compared.

| Model | Features | Purpose |
|---|---:|---|
| Original model | 6 | Initial Isolation Forest baseline |
| Updated model | 11 | Enhanced feature representation |
| Advanced model | 15 | Experimental engineered feature representation |

The **updated 11-feature model** is used as the primary model in the Streamlit ML Analysis dashboard.

### 11-Feature Model

The primary model uses these features:

1. Source
2. Event type
3. Investigation stage
4. Process
5. User
6. Host
7. Command line
8. File path
9. Destination port
10. Entity confidence
11. Hour of event

Categorical features are processed using `OneHotEncoder`, and numerical features are scaled using `StandardScaler`.

### Advanced 15-Feature Model

The advanced model uses:

**Categorical features:**
- Source
- Event type
- Investigation stage
- Process
- User
- Host

**Numerical and engineered features:**
- Destination port
- Entity confidence
- Hour of event
- Encoded command indicator
- Hidden window indicator
- Command-line presence
- File-path presence
- LSASS target indicator
- Memory-access indicator

The advanced model uses engineered indicators instead of directly including the raw command-line and file-path fields.

### Isolation Forest Configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Learning type | Unsupervised |
| Number of estimators | 100 |
| Contamination | 0.10 |
| Random state | 42 |

The contamination value is an experimental assumption used to control the expected proportion of anomalies identified by the model. It is not a measured attack rate.

## Machine Learning Experimental Results

The bundled synthetic dataset contains **65 forensic events**.

### Primary Model Results

| Metric | Result |
|---|---:|
| Total events | 65 |
| Normal events | 58 |
| Detected anomalies | 7 |
| Anomaly rate | 10.77% |

### Three-Model Comparison

At contamination 0.10:

| Model | Detected anomalies |
|---|---:|
| Original 6-feature | 7 |
| Updated 11-feature | 7 |
| Advanced 15-feature | 7 |

The models do not necessarily identify the same events.

The comparison found:

- 4 events detected by all three models.
- 4 events detected by exactly two models.
- 1 event detected by exactly one model.
- 56 events not detected by any model.

Model agreement does not prove that an event represents a cyberattack.

### Ground-Truth Evaluation

The synthetic dataset contains seven known attack-chain events.

| Model | Detected known events | Missed known events | Detection coverage |
|---|---:|---:|---:|
| Original 6-feature | 4 | 3 | 57.14% |
| Updated 11-feature | 4 | 3 | 57.14% |
| Advanced 15-feature | 4 | 3 | 57.14% |

Detection coverage is calculated as:

```text
Detection Coverage =
(Detected Known Attack Events / Total Known Attack Events) * 100
```

The remaining 58 events are unlabelled, not confirmed benign events. Therefore, they must not be treated as known negative examples.

### Model Stability Evaluation

The models were tested at three contamination settings:

- 0.05
- 0.10
- 0.15

The experiments compare anomaly decisions across settings to understand how consistently each event is detected.

The 11-feature and 15-feature models show different stability patterns. The advanced model is an experimental alternative, not automatically a more accurate model.

### Feature Ablation

Feature ablation experiments were performed by removing selected features and observing changes in anomaly detection.

The experiments examine the influence of command-line and file-path information on the model's anomaly decisions.

Removing features can cause different events to be flagged because Isolation Forest is an unsupervised algorithm. A change in anomaly decisions does not, by itself, demonstrate improved accuracy.

## Streamlit Machine Learning Dashboard

The Machine Learning Analysis page provides:

- Primary 11-feature model information.
- Anomaly detection summary.
- Normal and anomalous event distribution.
- Ranked anomaly chart and table.
- CSV download of primary model results.
- Three-model anomaly comparison.
- Model agreement analysis.
- Important event comparison.
- Contamination comparison.
- Event detection stability.
- 11-feature vs 15-feature stability comparison.
- Model evaluation limitations.

## Generated Outputs

Machine learning experiments generate the following files in `outputs/`:

| File | Description |
|---|---|
| `ml_evaluation_results.csv` | Primary model results |
| `ml_model_comparison.csv` | Original 6-feature vs updated 11-feature comparison |
| `ml_all_models_comparison.csv` | Comparison of all three models |
| `ml_feature_ablation.csv` | Feature ablation results |
| `ml_ground_truth_dataset.csv` | Ground-truth dataset |
| `ml_ground_truth_evaluation.csv` | Ground-truth evaluation |
| `ml_stability_summary.csv` | 11-feature stability summary |
| `ml_stability_event_details.csv` | 11-feature event stability details |
| `ml_advanced_evaluation_results.csv` | Advanced model results |
| `ml_advanced_stability_summary.csv` | Advanced model stability summary |
| `ml_advanced_stability_event_details.csv` | Advanced model event stability details |
| `ml_stability_model_comparison.csv` | 11-feature vs 15-feature stability comparison |
| `final_ml_report.md` | Consolidated final ML report |
| `ml_enhanced_report.md` | Earlier enhanced ML report |

### Running ML Experiments

Run the three-model comparison:

```bash
python -m ml.compare_all_models
```

Run the contamination stability experiment:

```bash
python -m ml.evaluate_model
```

Prepare the ground-truth dataset:

```bash
python -m ml.prepare_ground_truth
```

Evaluate the models against known attack events:

```bash
python -m ml.evaluate_ground_truth
```

Compare model stability:

```bash
python -m ml.compare_stability
```

Generate the final ML report:

```bash
python -m ml.final_ml_report
```

## Sample Data

The `data/samples/` directory contains synthetic logs from the three supported sources.

The scenario includes a known attack chain on host `PC-001`, associated with user `jsmith`, along with benign and unrelated activity.

The seven known attack events are listed in:

```text
data/samples/ground_truth.json
```

The forensic pipeline does not use this ground-truth file to reconstruct its timeline. It is used separately for evaluation.

## Limitations

- The bundled dataset is synthetic and relatively small.
- Isolation Forest identifies unusual patterns, not confirmed cyberattacks.
- The contamination parameter is an experimental assumption.
- The ground-truth dataset labels only seven known attack-chain events.
- The remaining 58 events are unlabelled and cannot be assumed benign.
- Accuracy, precision, recall and F1-score cannot be reliably calculated for the complete dataset without sufficiently labelled positive and negative examples.
- Model agreement and stability do not establish detection correctness.
- The 15-feature model is experimental and is not proven to outperform the 11-feature baseline.
- Feature engineering and model performance require further validation using larger, representative forensic datasets.

## Conclusion

This project combines explainable rule-based digital forensic timeline reconstruction with experimental unsupervised machine learning.

The rule-based pipeline extracts and correlates events across heterogeneous log sources, reconstructs suspicious activity chains and generates investigation reports.

The machine learning module adds anomaly detection using three Isolation Forest configurations, feature engineering, ground-truth evaluation, model comparison and stability experiments.

The updated 11-feature model serves as the primary dashboard model, while the advanced 15-feature model provides an experimental comparison.

Together, these components provide a foundation for investigating unusual forensic activity while retaining explainability and acknowledging the limitations of unsupervised anomaly detection.
