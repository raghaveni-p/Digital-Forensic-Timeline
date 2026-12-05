
import pandas as pd
from ml.features import build_features
from forensic.pipeline import run_on_samples


def build_advanced_features():
    features = build_features()

    # Retrieve original forensic records.
    result = run_on_samples()
    events = result.events.copy()

    # Preserve existing engineered features.
    advanced = features.copy()

    # Extract command-line indicators.
    command = (
        advanced["command_line"]
        .fillna("UNKNOWN")
        .astype(str)
        .str.lower()
    )

    advanced["has_encoded_command"] = command.str.contains(
        r"(?:^|\s)-enc(?:odedcommand)?(?:\s|$)",
        regex=True
    ).astype(int)

    advanced["has_hidden_window"] = command.str.contains(
        r"(?:^|\s)-w(?:indowstyle)?\s+hidden(?:\s|$)",
        regex=True
    ).astype(int)

    advanced["has_command_line"] = command.ne("unknown").astype(int)

    # Extract file-path availability.
    file_path = (
        advanced["file_path"]
        .fillna("UNKNOWN")
        .astype(str)
    )

    advanced["has_file_path"] = (
        file_path.str.lower().ne("unknown")
    ).astype(int)

    # Extract additional forensic indicators from raw records.
    raw_lookup = events.set_index("event_id")["raw"]

    raw_text = (
        advanced["event_id"]
        .map(raw_lookup)
        .fillna("")
        .astype(str)
        .str.lower()
    )

    advanced["has_lsass_target"] = (
        raw_text.str.contains("lsass.exe", regex=False)
    ).astype(int)

    advanced["has_memory_access"] = (
        raw_text.str.contains("0x1010", regex=False)
    ).astype(int)

    # Remove high-cardinality raw text fields.
    advanced = advanced.drop(
        columns=["command_line", "file_path"]
    )

    return advanced


if __name__ == "__main__":
    features = build_advanced_features()

    print("ADVANCED ML FEATURE DATASET")
    print("===========================")
    print("Shape:", features.shape)
    print("Training features:", len(features.columns) - 1)

    columns = [
        "event_id",
        "event_type",
        "has_encoded_command",
        "has_hidden_window",
        "has_command_line",
        "has_file_path",
        "has_lsass_target",
        "has_memory_access",
    ]

    print("\nFeature checks:")
    print(
        features[
            features["event_id"].isin([44, 46])
        ][columns].to_string(index=False)
    )

    print("\nMissing values:")
    print(features.isnull().sum())
