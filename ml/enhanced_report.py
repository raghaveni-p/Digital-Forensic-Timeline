
from pathlib import Path

from forensic.pipeline import run_on_samples
from forensic.report import report_to_markdown
from ml.anomaly_model import train_anomaly_model


def generate_enhanced_report():
    # Run the original forensic pipeline
    pipeline_result = run_on_samples()

    # Run the ML anomaly detector
    ml_results, _, _ = train_anomaly_model()

    # Get the original investigation report
    report = pipeline_result.best_report

    if report is None:
        print("No investigation report was generated.")
        return

    # Convert original report to Markdown
    markdown = report_to_markdown(report)

    # Select ML-detected anomalies
    anomalies = ml_results[
        ml_results["ml_result"] == "Anomaly"
    ]

    # Add ML findings
    markdown += "\n\n## Machine Learning Anomaly Detection\n\n"
    markdown += "Algorithm: Isolation Forest\n\n"
    markdown += f"Total events analyzed: {len(ml_results)}\n\n"
    markdown += f"Anomalies detected: {len(anomalies)}\n\n"

    markdown += "| Source | Event | Stage | Process | ML Result |\n"
    markdown += "|---|---|---|---|---|\n"

    for _, row in anomalies.iterrows():
        markdown += (
            f"| {row['source']} "
            f"| {row['event_type']} "
            f"| {row['stage']} "
            f"| {row['process']} "
            f"| {row['ml_result']} |\n"
        )

    markdown += (
        "\n**Interpretation:** ML anomalies indicate unusual feature "
        "patterns. They are not confirmed attacks and require "
        "investigation.\n"
    )

    # Save the enhanced report
    output_dir = Path("outputs")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "ml_enhanced_report.md"
    output_file.write_text(markdown, encoding="utf-8")

    print("Enhanced investigation report generated!")
    print("Location:", output_file.resolve())
    print("ML anomalies:", len(anomalies))


if __name__ == "__main__":
    generate_enhanced_report()
