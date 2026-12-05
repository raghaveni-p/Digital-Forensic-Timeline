
from pathlib import Path

import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.features import build_features
from ml.anomaly_model import train_anomaly_model
from ml.advanced_anomaly_model import train_advanced_model


def train_original_six_feature_model(features):

    categorical_columns = [
        "source",
        "event_type",
        "stage",
        "process",
    ]

    numeric_columns = [
        "dst_port",
        "entity_confidence",
    ]

    training_data = features[
        categorical_columns + numeric_columns
    ]

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "categorical",
                OneHotEncoder(handle_unknown="ignore"),
                categorical_columns,
            ),
            (
                "numeric",
                StandardScaler(),
                numeric_columns,
            ),
        ]
    )

    X = preprocessor.fit_transform(training_data)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.10,
        random_state=42,
    )

    predictions = model.fit_predict(X)

    results = features[["event_id"]].copy()

    results["ml_result"] = predictions

    results["ml_result"] = results["ml_result"].map(
        {
            1: "Normal",
            -1: "Anomaly",
        }
    )

    results["anomaly_score"] = -model.decision_function(X)

    results["anomaly_rank"] = (
        results["anomaly_score"]
        .rank(ascending=False, method="first")
        .astype(int)
    )

    return results


def compare_all_models():

    print("\nTHREE-MODEL COMPARISON")
    print("======================")

    features = build_features()

    # Model 1: Original 6-feature model
    print("\nRunning original 6-feature model...")

    original_results = train_original_six_feature_model(
        features
    )

    # Model 2: Updated 11-feature model
    print("Running updated 11-feature model...")

    updated_results, _, _ = train_anomaly_model()

    # Model 3: Advanced 15-feature model
    print("Running advanced 15-feature model...")

    advanced_results, _, _ = train_advanced_model()

    # Prepare original model results
    original = original_results[
        ["event_id", "ml_result", "anomaly_score", "anomaly_rank"]
    ].rename(
        columns={
            "ml_result": "original_result",
            "anomaly_score": "original_score",
            "anomaly_rank": "original_rank",
        }
    )

    # Prepare updated model results
    updated = updated_results[
        ["event_id", "ml_result", "anomaly_score", "anomaly_rank"]
    ].rename(
        columns={
            "ml_result": "updated_result",
            "anomaly_score": "updated_score",
            "anomaly_rank": "updated_rank",
        }
    )

    # Prepare advanced model results
    advanced = advanced_results[
        ["event_id", "ml_result", "anomaly_score", "anomaly_rank"]
    ].rename(
        columns={
            "ml_result": "advanced_result",
            "anomaly_score": "advanced_score",
            "anomaly_rank": "advanced_rank",
        }
    )

    # Merge all three models using event_id
    comparison = (
        original
        .merge(updated, on="event_id")
        .merge(advanced, on="event_id")
    )

    # Add forensic event details
    event_details = features[
        ["event_id", "event_type", "stage", "process", "user", "host"]
    ]

    comparison = comparison.merge(
        event_details,
        on="event_id",
        how="left",
    )

    # Count how many models detect each event
    comparison["detection_count"] = (
        (comparison["original_result"] == "Anomaly").astype(int)
        + (comparison["updated_result"] == "Anomaly").astype(int)
        + (comparison["advanced_result"] == "Anomaly").astype(int)
    )

    comparison["detected_by_all"] = (
        comparison["detection_count"] == 3
    )

    # Anomaly counts
    print("\nANOMALY COUNTS")
    print("==============")

    print(
        "Original 6-feature model:",
        (comparison["original_result"] == "Anomaly").sum()
    )

    print(
        "Updated 11-feature model:",
        (comparison["updated_result"] == "Anomaly").sum()
    )

    print(
        "Advanced 15-feature model:",
        (comparison["advanced_result"] == "Anomaly").sum()
    )

    # Events detected by all three models
    print("\nDETECTED BY ALL THREE MODELS")
    print("============================")

    common = comparison[
        comparison["detected_by_all"]
    ]

    print(
        common[
            ["event_id", "event_type", "stage"]
        ].to_string(index=False)
    )

    # Model agreement
    print("\nMODEL AGREEMENT")
    print("===============")

    print("Detected by all three:", len(common))

    print(
        "Detected by exactly two:",
        (comparison["detection_count"] == 2).sum()
    )

    print(
        "Detected by exactly one:",
        (comparison["detection_count"] == 1).sum()
    )

    print(
        "Not detected by any:",
        (comparison["detection_count"] == 0).sum()
    )

    # Important forensic events
    print("\nIMPORTANT FORENSIC EVENTS")
    print("=========================")

    important_events = comparison[
        comparison["event_type"].isin(
            [
                "CREDENTIAL_DUMP",
                "POWERSHELL_EXEC",
                "DB_ACCESS",
                "ARCHIVE_CREATED",
                "EXTERNAL_UPLOAD",
            ]
        )
    ]

    print(
        important_events[
            [
                "event_id",
                "event_type",
                "original_result",
                "updated_result",
                "advanced_result",
                "detection_count",
            ]
        ].to_string(index=False)
    )

    # Save comparison
    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "ml_all_models_comparison.csv"

    comparison.to_csv(
        output_file,
        index=False,
    )

    print("\nCOMPARISON SAVED")
    print("================")
    print(output_file)


if __name__ == "__main__":
    compare_all_models()
