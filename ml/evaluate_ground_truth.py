
import pandas as pd

from ml.anomaly_model import train_anomaly_model
from ml.advanced_anomaly_model import train_advanced_model
from ml.compare_all_models import train_original_six_feature_model


def get_detected_ids(results):

    return set(
        results.loc[
            results["ml_result"] == "Anomaly",
            "event_id"
        ].astype(int)
    )


def evaluate_ground_truth():

    # Load the verified ground-truth dataset
    dataset = pd.read_csv(
        "outputs/ml_ground_truth_dataset.csv"
    )

    known_attacks = set(
        dataset.loc[
            dataset["ground_truth_label"] == 1,
            "event_id"
        ].astype(int)
    )

    # Use the actual feature dataset for model training
    from ml.features import build_features

    features = build_features()

    print("\nRunning three ML models...")

    original_results = train_original_six_feature_model(
        features
    )

    updated_results, _, _ = train_anomaly_model()

    advanced_results, _, _ = train_advanced_model()

    models = {
        "Original 6-feature": original_results,
        "Updated 11-feature": updated_results,
        "Advanced 15-feature": advanced_results,
    }

    print("\nKNOWN-ATTACK DETECTION COVERAGE")
    print("=" * 55)

    summary = []

    for name, results in models.items():

        detected = get_detected_ids(results)

        matched = known_attacks.intersection(
            detected
        )

        missed = known_attacks - detected

        coverage = (
            len(matched) / len(known_attacks) * 100
        )

        print(f"\n{name}")

        print("Known attacks detected:", len(matched))
        print("Known attacks missed:", len(missed))
        print(f"Detection coverage: {coverage:.2f}%")

        print("Detected attack IDs:", sorted(matched))
        print("Missed attack IDs:", sorted(missed))

        summary.append({
            "model": name,
            "known_attacks": len(known_attacks),
            "detected": len(matched),
            "missed": len(missed),
            "coverage_percent": round(coverage, 2),
        })

    summary_df = pd.DataFrame(summary)

    output_path = "outputs/ml_ground_truth_evaluation.csv"

    summary_df.to_csv(
        output_path,
        index=False,
    )

    print("\nEVALUATION SUMMARY")
    print("==================")

    print(summary_df.to_string(index=False))

    print("\nSaved to:", output_path)


if __name__ == "__main__":
    evaluate_ground_truth()
