
from pathlib import Path
import pandas as pd


def compare_stability():

    output_dir = Path("outputs")

    # Load existing stability results
    original = pd.read_csv(
        output_dir / "ml_stability_event_details.csv"
    )

    advanced = pd.read_csv(
        output_dir / "ml_advanced_stability_event_details.csv"
    )

    # Keep required columns
    original = original[
        [
            "event_id",
            "event_type",
            "stability_percentage",
        ]
    ].rename(
        columns={
            "stability_percentage": "11_feature_stability"
        }
    )

    advanced = advanced[
        [
            "event_id",
            "stability_percentage",
        ]
    ].rename(
        columns={
            "stability_percentage": "15_feature_stability"
        }
    )

    # Match using unique event IDs
    comparison = original.merge(
        advanced,
        on="event_id",
        how="outer",
    )

    comparison["stability_change"] = (
        comparison["15_feature_stability"]
        - comparison["11_feature_stability"]
    )

    comparison = comparison.sort_values(
        "event_id"
    )

    # Save comparison
    output_file = (
        output_dir / "ml_stability_model_comparison.csv"
    )

    comparison.to_csv(
        output_file,
        index=False,
    )

    print("\n11-FEATURE VS 15-FEATURE STABILITY")
    print("=================================")

    print(
        comparison.to_string(index=False)
    )

    print("\nIMPORTANT EVENT COMPARISON")
    print("==========================")

    important_ids = [42, 44, 46, 49, 51, 53, 54]

    print(
        comparison[
            comparison["event_id"].isin(important_ids)
        ].to_string(index=False)
    )

    print("\nSaved:", output_file)


if __name__ == "__main__":
    compare_stability()
