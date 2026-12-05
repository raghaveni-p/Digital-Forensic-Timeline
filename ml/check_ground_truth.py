import json
from pathlib import Path

import pandas as pd

from forensic.pipeline import run_on_samples


def check_ground_truth():
    ground_truth_path = Path("data/samples/ground_truth.json")

    ground_truth = json.loads(
        ground_truth_path.read_text(encoding="utf-8")
    )

    result = run_on_samples()
    events = result.events.copy()

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
    )

    print("\nGROUND TRUTH EVENT MATCHING")
    print("=" * 70)

    for index, expected in enumerate(
        ground_truth["attack_chain"], start=1
    ):
        expected_time = pd.Timestamp(expected["timestamp"])

        matches = events[
            (events["source"] == expected["source"])
            & (events["event_type"] == expected["event_type"])
            & (
                (events["timestamp"] - expected_time).abs()
                <= pd.Timedelta(minutes=1)
            )
        ]

        event_ids = (
            matches["event_id"].tolist()
            if not matches.empty
            else "NOT FOUND"
        )

        print(
            f"{index}. {expected['event_type']} "
            f"| Event IDs: {event_ids}"
        )

    print("\nMatching check completed.")


if __name__ == "__main__":
    check_ground_truth()
