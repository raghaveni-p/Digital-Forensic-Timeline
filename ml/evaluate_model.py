
from pathlib import Path

import pandas as pd

from ml.advanced_anomaly_model import train_advanced_model


def evaluate_model():

    contamination_values = [0.05, 0.10, 0.15]

    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    summary_rows = []
    event_results = None
    detected_event_sets = {}

    print("\nADVANCED 15-FEATURE MODEL STABILITY TEST")
    print("========================================")

    # Test three contamination settings
    for contamination in contamination_values:

        print(f"\nTesting contamination: {contamination}")

        results, model, preprocessor = train_advanced_model(
            contamination=contamination
        )

        results = results.reset_index(drop=True)

        total_events = len(results)

        anomalies = results[
            results["ml_prediction"] == -1
        ].copy()

        anomaly_count = len(anomalies)
        normal_count = total_events - anomaly_count

        anomaly_percentage = (
            anomaly_count / total_events * 100
            if total_events else 0
        )

        print("Total events:", total_events)
        print("Normal events:", normal_count)
        print("Anomalies:", anomaly_count)
        print(f"Anomaly percentage: {anomaly_percentage:.2f}%")

        # Track unique event IDs
        detected_event_sets[contamination] = set(
            anomalies["event_id"]
        )

        # Prepare event-level comparison
        if event_results is None:

            event_results = results[
                [
                    "event_id",
                    "event_type",
                    "stage",
                    "process",
                    "has_lsass_target",
                    "has_memory_access",
                ]
            ].copy()

        event_results[
            f"anomaly_{contamination:.2f}"
        ] = results["ml_prediction"].eq(-1).values

        # Save results at baseline contamination
        if contamination == 0.10:

            results.to_csv(
                output_dir / "ml_advanced_evaluation_results.csv",
                index=False,
            )

        # Prepare summary
        detected_names = [
            (
                f"ID {row.event_id}: "
                f"{row.event_type} "
                f"({row.stage}, {row.process})"
            )
            for row in anomalies.itertuples()
        ]

        summary_rows.append(
            {
                "contamination": contamination,
                "total_events": total_events,
                "normal_events": normal_count,
                "anomalies": anomaly_count,
                "anomaly_percentage": round(
                    anomaly_percentage, 2
                ),
                "detected_events": "; ".join(detected_names),
            }
        )

    # Calculate event detection stability
    detection_columns = [
        f"anomaly_{value:.2f}"
        for value in contamination_values
    ]

    event_results["detection_count"] = (
        event_results[detection_columns].sum(axis=1)
    )

    event_results["stability_percentage"] = (
        event_results["detection_count"]
        / len(contamination_values)
        * 100
    )

    # Save experiment results separately
    summary = pd.DataFrame(summary_rows)

    summary_file = (
        output_dir / "ml_advanced_stability_summary.csv"
    )

    event_file = (
        output_dir / "ml_advanced_stability_event_details.csv"
    )

    summary.to_csv(summary_file, index=False)
    event_results.to_csv(event_file, index=False)

    # Display contamination comparison
    print("\nCONTAMINATION COMPARISON")
    print("========================")

    print(
        summary[
            [
                "contamination",
                "total_events",
                "normal_events",
                "anomalies",
                "anomaly_percentage",
            ]
        ].to_string(index=False)
    )

    # Display event stability
    print("\nEVENT DETECTION STABILITY")
    print("========================")

    print(
        event_results[
            [
                "event_id",
                "event_type",
                "stage",
                "process",
                "has_lsass_target",
                "has_memory_access",
                "detection_count",
                "stability_percentage",
            ]
        ]
        .sort_values(
            ["detection_count", "event_id"],
            ascending=[False, True],
        )
        .to_string(index=False)
    )

    # Compare with baseline contamination
    baseline = detected_event_sets[0.10]

    print("\nOVERLAP WITH BASELINE (0.10)")
    print("============================")

    for contamination in contamination_values:

        detected = detected_event_sets[contamination]

        overlap = len(baseline.intersection(detected))

        print(
            f"Contamination {contamination:.2f}: "
            f"{overlap} of {len(baseline)} baseline anomalies "
            f"also detected"
        )

    # Evaluation limitations
    print("\nEVALUATION LIMITATION")
    print("=====================")

    print(
        "This experiment evaluates the stability of the "
        "15-feature Isolation Forest model."
    )

    print(
        "It compares anomaly detection across different "
        "contamination settings using unique event IDs."
    )

    print(
        "It does not measure predictive accuracy because "
        "complete event-level ground-truth labels are unavailable."
    )

    # Generated files
    print("\nFILES SAVED")
    print("===========")

    print(
        "Baseline results:",
        output_dir / "ml_advanced_evaluation_results.csv"
    )

    print("Stability summary:", summary_file)
    print("Event details:", event_file)


if __name__ == "__main__":

    evaluate_model()
