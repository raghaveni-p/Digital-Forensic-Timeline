
from pathlib import Path

import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.features import build_features


def run_model(features, categorical_columns, numeric_columns):

    training_columns = categorical_columns + numeric_columns

    X_data = features[training_columns]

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

    X = preprocessor.fit_transform(X_data)

    model = IsolationForest(
        n_estimators=100,
        contamination=0.10,
        random_state=42,
    )

    predictions = model.fit_predict(X)

    scores = -model.decision_function(X)

    results = features[
        ["event_id", "event_type", "stage"]
    ].copy()

    results["prediction"] = predictions

    results["ml_result"] = results["prediction"].map(
        {
            1: "Normal",
            -1: "Anomaly",
        }
    )

    results["anomaly_score"] = scores

    results["anomaly_rank"] = (
        results["anomaly_score"]
        .rank(ascending=False, method="first")
        .astype(int)
    )

    return results


def feature_ablation():

    features = build_features()

    categorical_columns = [
        "source",
        "event_type",
        "stage",
        "process",
        "user",
        "host",
        "command_line",
        "file_path",
    ]

    numeric_columns = [
        "dst_port",
        "entity_confidence",
        "hour",
    ]

    experiments = {
        "All 11 features": (
            categorical_columns.copy(),
            numeric_columns.copy(),
        ),

        "Without command_line": (
            [
                col for col in categorical_columns
                if col != "command_line"
            ],
            numeric_columns.copy(),
        ),

        "Without file_path": (
            [
                col for col in categorical_columns
                if col != "file_path"
            ],
            numeric_columns.copy(),
        ),

        "Without both": (
            [
                col for col in categorical_columns
                if col not in ["command_line", "file_path"]
            ],
            numeric_columns.copy(),
        ),
    }

    all_results = []

    print("\nFEATURE ABLATION EXPERIMENT")
    print("===========================")

    for experiment_name, columns in experiments.items():

        categorical, numeric = columns

        results = run_model(
            features,
            categorical,
            numeric,
        )

        results["experiment"] = experiment_name

        all_results.append(results)

        anomalies = results[
            results["prediction"] == -1
        ]

        print(f"\n{experiment_name}")
        print("-" * len(experiment_name))

        print("Features:", len(categorical) + len(numeric))
        print("Anomalies:", len(anomalies))

        print("Detected event IDs:")

        print(
            sorted(anomalies["event_id"].tolist())
        )

        # Inspect the two changed events
        selected = results[
            results["event_id"].isin([44, 46])
        ]

        print("\nEvent 44 and Event 46:")

        print(
            selected[
                [
                    "event_id",
                    "event_type",
                    "ml_result",
                    "anomaly_score",
                ]
            ].to_string(index=False)
        )

    # Save all experiment results
    combined = pd.concat(
        all_results,
        ignore_index=True,
    )

    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "ml_feature_ablation.csv"

    combined.to_csv(
        output_file,
        index=False,
    )

    print("\nAblation results saved to:")
    print(output_file)


if __name__ == "__main__":

    feature_ablation()
