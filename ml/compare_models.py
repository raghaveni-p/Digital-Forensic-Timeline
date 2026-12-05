
from pathlib import Path

import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.features import build_features


def run_model(features, categorical_columns, numeric_columns):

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

    scores = -model.decision_function(X)

    results = features[["event_id", "event_type", "stage"]].copy()

    results["prediction"] = predictions
    results["anomaly_score"] = scores

    results["anomaly_rank"] = (
        results["anomaly_score"]
        .rank(ascending=False, method="first")
        .astype(int)
    )

    return results


def compare_models():

    features = build_features()

    # Original six-feature model
    original_categorical = [
        "source",
        "event_type",
        "stage",
        "process",
    ]

    original_numeric = [
        "dst_port",
        "entity_confidence",
    ]

    # Updated eleven-feature model
    updated_categorical = [
        "source",
        "event_type",
        "stage",
        "process",
        "user",
        "host",
        "command_line",
        "file_path",
    ]

    updated_numeric = [
        "dst_port",
        "entity_confidence",
        "hour",
    ]

    print("\nRUNNING ORIGINAL 6-FEATURE MODEL")

    original = run_model(
        features,
        original_categorical,
        original_numeric,
    )

    print("\nRUNNING UPDATED 11-FEATURE MODEL")

    updated = run_model(
        features,
        updated_categorical,
        updated_numeric,
    )

    # Identify detected anomalies
    original_ids = set(
        original.loc[
            original["prediction"] == -1,
            "event_id",
        ]
    )

    updated_ids = set(
        updated.loc[
            updated["prediction"] == -1,
            "event_id",
        ]
    )

    common_ids = original_ids.intersection(updated_ids)

    original_only = original_ids - updated_ids

    updated_only = updated_ids - original_ids

    # Display comparison
    print("\nMODEL COMPARISON")
    print("================")

    print("Total events:", len(features))

    print("Original model anomalies:", len(original_ids))

    print("Updated model anomalies:", len(updated_ids))

    print("Common anomalies:", len(common_ids))

    print("Original-only anomalies:", len(original_only))

    print("Updated-only anomalies:", len(updated_only))

    print("\nANOMALIES DETECTED BY BOTH MODELS")

    print(
        sorted(common_ids)
    )

    print("\nONLY DETECTED BY ORIGINAL MODEL")

    print(
        sorted(original_only)
    )

    print("\nONLY DETECTED BY UPDATED MODEL")

    print(
        sorted(updated_only)
    )

    # Merge model results using event_id
    comparison = original.merge(
        updated,
        on=["event_id", "event_type", "stage"],
        suffixes=("_original", "_updated"),
    )

    comparison["detection_changed"] = (
        comparison["prediction_original"]
        != comparison["prediction_updated"]
    )

    comparison["rank_change"] = (
        comparison["anomaly_rank_updated"]
        - comparison["anomaly_rank_original"]
    )

    comparison["score_change"] = (
        comparison["anomaly_score_updated"]
        - comparison["anomaly_score_original"]
    )

    # Save comparison
    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "ml_model_comparison.csv"

    comparison.to_csv(
        output_file,
        index=False,
    )

    # Show all changed detections
    print("\nCHANGED DETECTIONS")
    print("==================")

    changed = comparison[
        comparison["detection_changed"]
    ]

    if not changed.empty:

        print(
            changed[
                [
                    "event_id",
                    "event_type",
                    "prediction_original",
                    "prediction_updated",
                ]
            ].to_string(index=False)
        )

    else:

        print("No detection changes.")

    # Show updated anomaly rankings
    print("\nUPDATED MODEL ANOMALY RANKING")
    print("=============================")

    updated_anomalies = comparison[
        comparison["prediction_updated"] == -1
    ].sort_values("anomaly_rank_updated")

    print(
        updated_anomalies[
            [
                "event_id",
                "event_type",
                "anomaly_rank_original",
                "anomaly_rank_updated",
                "anomaly_score_original",
                "anomaly_score_updated",
            ]
        ].to_string(index=False)
    )

    print("\nCOMPARISON FILE SAVED")

    print(output_file)


if __name__ == "__main__":

    compare_models()
