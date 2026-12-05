
import json
from pathlib import Path

import pandas as pd

from forensic.pipeline import run_on_samples


def prepare_ground_truth():

    # Load forensic events
    result = run_on_samples()
    events = result.events.copy()

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
    )

    # Load ground truth
    ground_truth_path = Path(
        "data/samples/ground_truth.json"
    )

    ground_truth = json.loads(
        ground_truth_path.read_text()
    )

    # Default: unlabelled
    events["ground_truth_label"] = -1

    # Store matching ground-truth event descriptions
    events["ground_truth_event"] = ""

    tolerance = pd.Timedelta(minutes=1)

    # Match each known attack event
    for expected in ground_truth["attack_chain"]:

        expected_time = pd.Timestamp(
            expected["timestamp"]
        )

        matches = (
            (events["source"] == expected["source"])
            & (events["event_type"] == expected["event_type"])
            & (
                (events["timestamp"] - expected_time).abs()
                <= tolerance
            )
        )

        events.loc[matches, "ground_truth_label"] = 1

        events.loc[
            matches,
            "ground_truth_event"
        ] = expected["event_type"]

    # Save evaluation dataset
    output_path = Path(
        "outputs/ml_ground_truth_dataset.csv"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    events.to_csv(
        output_path,
        index=False,
    )

    print("\nGROUND-TRUTH DATASET")
    print("===================")

    print("Total events:", len(events))

    print(
        "\nLabel distribution:"
    )

    print(
        events["ground_truth_label"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    print("\nVerified attack events:")

    print(
        events[
            events["ground_truth_label"] == 1
        ][
            [
                "event_id",
                "event_type",
                "ground_truth_label",
            ]
        ].to_string(index=False)
    )

    print("\nSaved to:", output_path)


if __name__ == "__main__":
    prepare_ground_truth()
