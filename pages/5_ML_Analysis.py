
"""Machine Learning Analysis - Digital Forensic Timeline."""

from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.anomaly_model import train_anomaly_model


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="ML Analysis",
    page_icon="🧠",
    layout="wide",
)

st.title("Machine Learning Analysis")

st.markdown(
    """
    ### Intelligent Forensic Event Detection

    Analyze forensic events using Isolation Forest,
    an unsupervised machine learning algorithm.
    """
)

st.divider()


# --------------------------------------------------
# MODEL INFORMATION
# --------------------------------------------------

st.subheader("Primary Model Information")

col1, col2, col3 = st.columns(3)

col1.info("**Algorithm**\n\nIsolation Forest")
col2.info("**Learning Type**\n\nUnsupervised Learning")
col3.info("**Features**\n\n11 forensic event features")

st.markdown(
    """
    **Features used:**
    - Source
    - Event type
    - Investigation stage
    - Process
    - User
    - Host
    - Command line
    - File path
    - Destination port
    - Entity confidence
    - Hour of event

    **Preprocessing:** OneHotEncoder and StandardScaler.

    **Contamination setting:** 0.10 (experimental assumption).

    **Primary model:** Updated 11-feature Isolation Forest.
    """
)

st.divider()


# --------------------------------------------------
# RUN MACHINE LEARNING
# --------------------------------------------------

st.subheader("Anomaly Detection")

if st.button(
    "Run Machine Learning Analysis",
    type="primary",
    use_container_width=True,
):

    with st.spinner("Training the 11-feature Isolation Forest model..."):

        results, model, preprocessor = train_anomaly_model()

        output_dir = ROOT / "outputs"
        output_dir.mkdir(exist_ok=True)

        output_file = output_dir / "ml_evaluation_results.csv"

        results.to_csv(output_file, index=False)

        st.session_state["ml_results"] = results

    st.success("Machine learning analysis completed!")


# --------------------------------------------------
# DISPLAY PRIMARY MODEL RESULTS
# --------------------------------------------------

results = st.session_state.get("ml_results")

if results is None:

    st.info(
        "Click 'Run Machine Learning Analysis' to start "
        "the anomaly detection process."
    )

else:

    total = len(results)

    anomalies = results[
        results["ml_result"] == "Anomaly"
    ].copy()

    normal = total - len(anomalies)

    percentage = (
        len(anomalies) / total * 100
        if total > 0
        else 0
    )

    # --------------------------------------------------
    # DETECTION SUMMARY
    # --------------------------------------------------

    st.subheader("Detection Summary")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Events", total)
    c2.metric("Normal Events", normal)
    c3.metric("Anomalies", len(anomalies))
    c4.metric("Anomaly Rate", f"{percentage:.2f}%")

    st.divider()

    # --------------------------------------------------
    # ANOMALY DISTRIBUTION
    # --------------------------------------------------

    st.subheader("Anomaly Distribution")

    chart_data = pd.DataFrame(
        {
            "Result": ["Normal", "Anomaly"],
            "Count": [normal, len(anomalies)],
        }
    )

    fig = px.pie(
        chart_data,
        names="Result",
        values="Count",
        title="Normal vs Anomalous Events",
        hole=0.45,
    )

    st.plotly_chart(fig, use_container_width=True)

    st.divider()

    # --------------------------------------------------
    # ANOMALY RANKING
    # --------------------------------------------------

    st.subheader("Anomaly Ranking")

    st.write(
        "Events are ranked by their anomaly scores. "
        "Rank 1 represents the most unusual detected event."
    )

    if not anomalies.empty:

        if {"anomaly_score", "anomaly_rank"}.issubset(
            anomalies.columns
        ):

            ranked_anomalies = anomalies.sort_values(
                "anomaly_rank"
            )

            ranking_chart = px.bar(
                ranked_anomalies,
                x="anomaly_score",
                y="event_type",
                color="anomaly_score",
                orientation="h",
                text="anomaly_rank",
                hover_data=[
                    column
                    for column in ["stage", "process", "dst_port"]
                    if column in ranked_anomalies.columns
                ],
                title="Detected Anomalies Ranked by Unusualness",
                labels={
                    "anomaly_score": "Anomaly Score",
                    "event_type": "Event Type",
                    "anomaly_rank": "Rank",
                },
            )

            ranking_chart.update_layout(
                yaxis={"categoryorder": "total ascending"}
            )

            st.plotly_chart(
                ranking_chart,
                use_container_width=True,
            )

            st.caption(
                "Higher anomaly scores indicate more unusual "
                "events according to this model. They are not "
                "attack probabilities."
            )

        else:

            st.warning(
                "Anomaly score or ranking columns are missing."
            )

    else:

        st.info("No anomalies detected.")

    st.divider()

    # --------------------------------------------------
    # DETECTED ANOMALIES TABLE
    # --------------------------------------------------

    st.subheader("Detected Anomalies")

    if not anomalies.empty:

        display_columns = [
            "event_id",
            "anomaly_rank",
            "event_type",
            "stage",
            "process",
            "dst_port",
            "anomaly_score",
            "ml_result",
        ]

        available_columns = [
            column
            for column in display_columns
            if column in anomalies.columns
        ]

        if "anomaly_rank" in anomalies.columns:
            anomalies = anomalies.sort_values("anomaly_rank")

        st.dataframe(
            anomalies[available_columns],
            use_container_width=True,
            hide_index=True,
        )

        csv_data = anomalies.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="Download Anomaly Results CSV",
            data=csv_data,
            file_name="detected_anomalies.csv",
            mime="text/csv",
        )

    else:

        st.info("No anomalies detected.")

    st.divider()


# --------------------------------------------------
# THREE-MODEL COMPARISON
# --------------------------------------------------

st.subheader("Three-Model Comparison")

comparison_file = ROOT / "outputs" / "ml_all_models_comparison.csv"

if comparison_file.exists():

    comparison = pd.read_csv(comparison_file)

    required_columns = {
        "event_id",
        "original_result",
        "updated_result",
        "advanced_result",
        "detection_count",
        "event_type",
    }

    if required_columns.issubset(comparison.columns):

        original_count = (
            comparison["original_result"] == "Anomaly"
        ).sum()

        updated_count = (
            comparison["updated_result"] == "Anomaly"
        ).sum()

        advanced_count = (
            comparison["advanced_result"] == "Anomaly"
        ).sum()

        all_three = (comparison["detection_count"] == 3).sum()
        exactly_two = (comparison["detection_count"] == 2).sum()
        exactly_one = (comparison["detection_count"] == 1).sum()
        none = (comparison["detection_count"] == 0).sum()

        st.markdown("#### Anomaly Counts by Model")

        c1, c2, c3 = st.columns(3)

        c1.metric("Original 6-feature", int(original_count))
        c2.metric("Updated 11-feature", int(updated_count))
        c3.metric("Advanced 15-feature", int(advanced_count))

        agreement_data = pd.DataFrame(
            {
                "Agreement": [
                    "All three models",
                    "Exactly two models",
                    "Exactly one model",
                    "No model",
                ],
                "Events": [
                    all_three,
                    exactly_two,
                    exactly_one,
                    none,
                ],
            }
        )

        st.markdown("#### Model Agreement")

        st.dataframe(
            agreement_data,
            use_container_width=True,
            hide_index=True,
        )

        st.markdown("#### Important Event Comparison")

        important_ids = [44, 46, 47, 50, 51, 53, 54]

        important_events = comparison[
            comparison["event_id"].isin(important_ids)
        ]

        st.dataframe(
            important_events,
            use_container_width=True,
            hide_index=True,
        )

        with st.expander("View complete three-model comparison"):

            st.dataframe(
                comparison,
                use_container_width=True,
                hide_index=True,
            )

        st.caption(
            "The three models produce different anomaly decisions. "
            "Model agreement does not prove that an event is an attack."
        )

    else:

        st.warning(
            "The three-model comparison file is missing required columns."
        )

else:

    st.info(
        "Three-model comparison is unavailable. "
        "Run 'python -m ml.compare_all_models' in the terminal."
    )

st.divider()


# --------------------------------------------------
# MODEL STABILITY ANALYSIS
# --------------------------------------------------

st.subheader("Model Stability Analysis")

st.write(
    "Compare anomaly detection across contamination settings "
    "and examine stability differences between the 11-feature "
    "and 15-feature models."
)

output_dir = ROOT / "outputs"

summary_file = output_dir / "ml_stability_summary.csv"
event_file = output_dir / "ml_stability_event_details.csv"
model_stability_file = output_dir / "ml_stability_model_comparison.csv"


# --------------------------------------------------
# CONTAMINATION STABILITY
# --------------------------------------------------

if summary_file.exists() and event_file.exists():

    stability_summary = pd.read_csv(summary_file)
    stability_events = pd.read_csv(event_file)

    required_summary_columns = {
        "contamination",
        "total_events",
        "normal_events",
        "anomalies",
        "anomaly_percentage",
    }

    required_event_columns = {
        "event_type",
        "process",
        "detection_count",
        "stability_percentage",
    }

    if (
        required_summary_columns.issubset(stability_summary.columns)
        and required_event_columns.issubset(stability_events.columns)
    ):

        st.markdown("#### Contamination Comparison")

        stability_chart = px.bar(
            stability_summary,
            x="contamination",
            y="anomalies",
            text="anomalies",
            title="Anomalies Detected at Different Contamination Settings",
            labels={
                "contamination": "Contamination Setting",
                "anomalies": "Detected Anomalies",
            },
        )

        st.plotly_chart(
            stability_chart,
            use_container_width=True,
        )

        st.dataframe(
            stability_summary[
                [
                    "contamination",
                    "total_events",
                    "normal_events",
                    "anomalies",
                    "anomaly_percentage",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )

        st.markdown("#### Event Detection Stability")

        detected_events = stability_events[
            stability_events["detection_count"] > 0
        ].copy()

        if not detected_events.empty:

            detected_events["event_description"] = (
                detected_events["event_type"].astype(str)
                + " - "
                + detected_events["process"].astype(str)
            )

            event_chart = px.bar(
                detected_events.sort_values(
                    "detection_count",
                    ascending=True,
                ),
                x="detection_count",
                y="event_description",
                orientation="h",
                color="stability_percentage",
                title="Consistency of Anomaly Detection",
                labels={
                    "detection_count": "Experiments Detected",
                    "event_description": "Forensic Event",
                    "stability_percentage": "Stability (%)",
                },
            )

            st.plotly_chart(
                event_chart,
                use_container_width=True,
            )

            st.markdown("#### Consistently Detected Events")

            stable_events = detected_events[
                detected_events["detection_count"] == 3
            ]

            if not stable_events.empty:

                stable_columns = [
                    "event_type",
                    "process",
                    "detection_count",
                    "stability_percentage",
                ]

                st.dataframe(
                    stable_events[stable_columns],
                    use_container_width=True,
                    hide_index=True,
                )

            else:

                st.info(
                    "No events were detected in all three experiments."
                )

            with st.expander("View all event stability results"):

                st.dataframe(
                    detected_events.drop(
                        columns=["event_description"]
                    ),
                    use_container_width=True,
                    hide_index=True,
                )

        else:

            st.info("No events were detected in the stability experiments.")

    else:

        st.warning(
            "The contamination stability CSV files are missing "
            "required columns."
        )

else:

    st.info(
        "Contamination stability results are unavailable. "
        "Run 'python -m ml.evaluate_model' in the terminal."
    )


# --------------------------------------------------
# 11-FEATURE VS 15-FEATURE STABILITY
# --------------------------------------------------

st.markdown("#### 11-Feature vs 15-Feature Stability")

if model_stability_file.exists():

    model_stability = pd.read_csv(model_stability_file)

    required_columns = {
        "event_id",
        "event_type",
        "11_feature_stability",
        "15_feature_stability",
        "stability_change",
    }

    if required_columns.issubset(model_stability.columns):

        st.dataframe(
            model_stability,
            use_container_width=True,
            hide_index=True,
        )

        stability_comparison_chart = px.bar(
            model_stability,
            x="event_type",
            y=[
                "11_feature_stability",
                "15_feature_stability",
            ],
            barmode="group",
            title="Stability Comparison Between 11 and 15 Features",
            labels={
                "value": "Stability (%)",
                "event_type": "Event Type",
                "variable": "Model",
            },
        )

        st.plotly_chart(
            stability_comparison_chart,
            use_container_width=True,
        )

    else:

        st.warning(
            "The model stability comparison file has unexpected columns."
        )

else:

    st.info(
        "11-feature vs 15-feature stability results are unavailable."
    )

st.divider()


# --------------------------------------------------
# MODEL EVALUATION
# --------------------------------------------------

st.subheader("Model Evaluation")

if results is not None:

    distribution = (
        results["ml_result"]
        .value_counts()
        .rename_axis("Prediction")
        .reset_index(name="Count")
    )

    st.dataframe(
        distribution,
        use_container_width=True,
        hide_index=True,
    )

    st.warning(
        """
        **Evaluation limitation:** Event-level ground-truth
        labels are not available for all records. Therefore,
        accuracy, precision, recall and F1-score cannot yet
        be reliably calculated across the complete dataset.

        Anomalies represent unusual patterns, not confirmed
        cyberattacks. Further forensic investigation is required.
        """
    )

    st.success(
        f"Primary model results saved at: "
        f"{ROOT / 'outputs' / 'ml_evaluation_results.csv'}"
    )

else:

    st.info(
        "Run the primary 11-feature model to view its evaluation results."
    )
