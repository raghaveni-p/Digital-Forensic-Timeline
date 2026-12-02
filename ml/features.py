
import pandas as pd

from forensic.pipeline import run_on_samples


def build_features():
    # Run the existing forensic pipeline
    result = run_on_samples()

    # Copy the extracted events
    events = result.events.copy()

    # Select features for machine learning
    feature_columns = [
        "source",
        "event_type",
        "stage",
        "process",
        "dst_port",
        "entity_confidence",
    ]

    features = events[feature_columns].copy()

    # Fill missing categorical values
    categorical_columns = [
        "source",
        "event_type",
        "stage",
        "process",
    ]

    for column in categorical_columns:
        features[column] = features[column].fillna("UNKNOWN")

    # Fill missing numeric values
    features["dst_port"] = features["dst_port"].fillna(0)
    features["entity_confidence"] = (
        features["entity_confidence"].fillna(0)
    )

    return features


if __name__ == "__main__":
    dataset = build_features()

    print("ML FEATURE DATASET")
    print("------------------")
    print("Shape:", dataset.shape)
    print("\nFirst 10 rows:")
    print(dataset.head(10).to_string(index=False))

    print("\nMissing values:")
    print(dataset.isnull().sum())
