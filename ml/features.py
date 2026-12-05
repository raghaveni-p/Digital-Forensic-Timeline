
import pandas as pd

from forensic.pipeline import run_on_samples


def build_features():

    result = run_on_samples()
    events = result.events.copy()

    # Extract hour from timestamp
    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
    )

    events["hour"] = events["timestamp"].dt.hour

    # Event ID is metadata, not a training feature
    feature_columns = [
        "event_id",
        "source",
        "event_type",
        "stage",
        "process",
        "dst_port",
        "entity_confidence",
        "user",
        "host",
        "command_line",
        "file_path",
        "hour",
    ]

    features = events[feature_columns].copy()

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

    for column in categorical_columns:
        features[column] = (
            features[column]
            .fillna("UNKNOWN")
            .astype(str)
        )

    # Numeric features
    numeric_columns = [
        "dst_port",
        "entity_confidence",
        "hour",
    ]

    for column in numeric_columns:
        features[column] = pd.to_numeric(
            features[column],
            errors="coerce",
        ).fillna(0)

    return features


if __name__ == "__main__":

    dataset = build_features()

    print("\nUPDATED ML FEATURE DATASET")
    print("==========================")

    print("Shape:", dataset.shape)

    print("\nFeature columns:")
    print(dataset.columns.tolist())

    print("\nFirst 10 rows:")
    print(dataset.head(10).to_string(index=False))

    print("\nMissing values:")
    print(dataset.isnull().sum())

    print("\nUnique event IDs:")
    print("Total IDs:", dataset["event_id"].nunique())

    print(
        "Duplicate IDs:",
        dataset["event_id"].duplicated().sum()
    )

    print("\nNumber of training features:")
    print(len(dataset.columns) - 1)
