
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.features import build_features


def train_anomaly_model(contamination=0.10):

    # Prepare feature dataset
    features = build_features()

    # Event ID is metadata, not an ML training feature
    training_features = features.drop(
        columns=["event_id"]
    )

    # Categorical features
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

    # Numeric features
    numeric_columns = [
        "dst_port",
        "entity_confidence",
        "hour",
    ]

    # Preprocessing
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

    X = preprocessor.fit_transform(training_features)

    # Train Isolation Forest
    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )

    predictions = model.fit_predict(X)

    # Calculate anomaly scores
    # Higher score = more unusual event
    anomaly_scores = -model.decision_function(X)

    # Prepare results
    results = features.copy()

    results["ml_prediction"] = predictions

    results["ml_result"] = results["ml_prediction"].map(
        {
            1: "Normal",
            -1: "Anomaly",
        }
    )

    results["anomaly_score"] = anomaly_scores.round(6)

    # Rank events by unusualness
    results["anomaly_rank"] = (
        results["anomaly_score"]
        .rank(ascending=False, method="first")
        .astype(int)
    )

    return results, model, preprocessor


if __name__ == "__main__":

    results, model, preprocessor = train_anomaly_model()

    print("\nISOLATION FOREST RESULTS")
    print("=======================")

    print("\nTraining features:", 11)

    print("\nPrediction counts:")

    print(results["ml_result"].value_counts())

    print("\nDetected anomalies ranked by unusualness:")

    anomalies = results[
        results["ml_result"] == "Anomaly"
    ].sort_values(
        by="anomaly_score",
        ascending=False,
    )

    print(
        anomalies[
            [
                "event_id",
                "event_type",
                "stage",
                "process",
                "user",
                "host",
                "hour",
                "anomaly_score",
                "anomaly_rank",
            ]
        ].to_string(index=False)
    )
