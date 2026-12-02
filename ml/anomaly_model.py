
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.features import build_features


def train_anomaly_model():
    # Prepare the feature dataset
    features = build_features()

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

    # Convert categorical values into numeric features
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

    X = preprocessor.fit_transform(features)

    # Train Isolation Forest
    model = IsolationForest(
        n_estimators=100,
        contamination=0.10,
        random_state=42,
    )

    predictions = model.fit_predict(X)

    # -1 means anomaly, 1 means normal
    results = features.copy()
    results["ml_prediction"] = predictions
    results["ml_result"] = results["ml_prediction"].map(
        {
            1: "Normal",
            -1: "Anomaly",
        }
    )

    return results, model, preprocessor


if __name__ == "__main__":
    results, model, preprocessor = train_anomaly_model()

    print("\nISOLATION FOREST RESULTS")
    print("-----------------------")

    print("\nPrediction counts:")
    print(results["ml_result"].value_counts())

    print("\nDetected anomalies:")
    anomalies = results[results["ml_result"] == "Anomaly"]
    print(anomalies.to_string(index=False))
