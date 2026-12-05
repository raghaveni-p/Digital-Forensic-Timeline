
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import IsolationForest

from ml.advanced_features import build_advanced_features


def train_advanced_model(contamination=0.10):

    # Load advanced feature dataset
    features = build_advanced_features()

    # Separate metadata from training features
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
    ]

    # Numeric features
    numeric_columns = [
        "dst_port",
        "entity_confidence",
        "hour",
        "has_encoded_command",
        "has_hidden_window",
        "has_command_line",
        "has_file_path",
        "has_lsass_target",
        "has_memory_access",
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

    results["anomaly_rank"] = (
        results["anomaly_score"]
        .rank(ascending=False, method="first")
        .astype(int)
    )

    return results, model, preprocessor


if __name__ == "__main__":

    results, model, preprocessor = train_advanced_model()

    print("\nADVANCED ISOLATION FOREST RESULTS")
    print("=================================")

    print("\nTraining features:", 15)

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
                "has_encoded_command",
                "has_hidden_window",
                "has_lsass_target",
                "has_memory_access",
                "anomaly_score",
                "anomaly_rank",
            ]
        ].to_string(index=False)
    )

    print("\nEvents 44 and 46:")

    print(
        results[
            results["event_id"].isin([44, 46])
        ][
            [
                "event_id",
                "event_type",
                "ml_result",
                "has_lsass_target",
                "has_memory_access",
                "anomaly_score",
                "anomaly_rank",
            ]
        ].to_string(index=False)
    )
