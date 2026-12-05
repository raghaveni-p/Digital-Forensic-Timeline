
from pathlib import Path
import pandas as pd


def generate_final_report():

    output_dir = Path("outputs")

    # Load three-model comparison results
    model_comparison = pd.read_csv(
        output_dir / "ml_all_models_comparison.csv"
    )

    # Load ground-truth evaluation
    ground_truth = pd.read_csv(
        output_dir / "ml_ground_truth_evaluation.csv"
    )

    # Load stability comparison
    stability = pd.read_csv(
        output_dir / "ml_stability_model_comparison.csv"
    )

    report = []

    report.append("# Digital Forensic Timeline - Final ML Report")
    report.append("")

    report.append("## 1. Project Overview")
    report.append(
        "This report compares the original 6-feature, updated "
        "11-feature, and experimental 15-feature Isolation Forest models."
    )
    report.append("")
    report.append("Dataset: 65 forensic events")
    report.append("Algorithm: Isolation Forest")
    report.append("Contamination: 0.10")
    report.append("Estimators: 100")
    report.append("")

    report.append("## 2. Three-Model Comparison")
    report.append("")
    report.append(
        "The following table compares anomaly detection results "
        "from all three models for each forensic event."
    )
    report.append("")
    report.append(model_comparison.to_markdown(index=False))
    report.append("")

    report.append("## 3. Ground-Truth Evaluation")
    report.append("")
    report.append(
        "The following results measure detection coverage among "
        "seven known attack-chain events. The remaining 58 events "
        "are unlabelled, not confirmed benign."
    )
    report.append("")
    report.append(ground_truth.to_markdown(index=False))
    report.append("")

    report.append("## 4. Model Stability Comparison")
    report.append("")
    report.append(
        stability[
            stability["event_id"].isin([37, 44, 46, 51, 53, 54])
        ].to_markdown(index=False)
    )
    report.append("")

    report.append("## 5. Important Findings")
    report.append("")
    report.append(
        "- All three models detected 7 anomalies each."
    )
    report.append(
        "- Four events were detected by all three models."
    )
    report.append(
        "- Four events were detected by exactly two models."
    )
    report.append(
        "- One event was detected by exactly one model."
    )
    report.append(
        "- Fifty-six events were not detected as anomalies by any model."
    )
    report.append(
        "- Event 44 (POWERSHELL_EXEC) was detected by the "
        "11-feature and 15-feature models."
    )
    report.append(
        "- Event 46 (CREDENTIAL_DUMP) was detected by the "
        "6-feature and 15-feature models."
    )
    report.append(
        "- Event 53 (ARCHIVE_CREATED) was detected by the "
        "6-feature and 11-feature models."
    )
    report.append(
        "- All three models achieved the same known-attack "
        "detection coverage: 4 out of 7 events (57.14%)."
    )
    report.append("")

    report.append("## 6. Model Selection")
    report.append("")
    report.append(
        "The 11-feature model is retained as the baseline model. "
        "The 15-feature model remains an experimental candidate "
        "because it does not improve overall known-attack coverage. "
        "The three models identify different events despite producing "
        "the same total anomaly count."
    )
    report.append("")

    report.append("## 7. Limitations")
    report.append("")
    report.append("- The dataset contains only 65 events.")
    report.append(
        "- Isolation Forest is an unsupervised anomaly-detection algorithm."
    )
    report.append(
        "- Anomalies are unusual events, not confirmed attacks."
    )
    report.append(
        "- The 58 unlabelled events cannot be treated as known negatives."
    )
    report.append(
        "- Results should be validated using a larger labelled dataset."
    )
    report.append("")

    report.append("## 8. Conclusion")
    report.append("")
    report.append(
        "The ML integration adds anomaly detection, feature engineering, "
        "ground-truth evaluation, stability testing, and three-model "
        "comparison to the forensic timeline project. The 11-feature "
        "model remains the baseline, while the 15-feature model provides "
        "additional forensic indicators for further experimentation."
    )

    report_path = output_dir / "final_ml_report.md"

    report_path.write_text(
        "\n".join(report),
        encoding="utf-8"
    )

    print("\nFINAL ML REPORT GENERATED")
    print("=========================")
    print("Saved:", report_path)


if __name__ == "__main__":
    generate_final_report()
