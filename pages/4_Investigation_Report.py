
"""Page 4 - Investigation Report.

Includes:
- Explainable ACI and deterministic investigation findings.
- Evidence sources, missing events, recommendations and timeline.
- Individual chain report exports.
- Complete GenAI investigation report with ML and RAG evidence.
"""

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ui.common import (
    TIER_COLORS,
    chain_selector,
    events_table,
    page_setup,
    require_result,
    sidebar_settings,
    style_risk,
)
from forensic.config import ACI_TIERS
from forensic.report import report_to_markdown
from rag.report_generator import generate_complete_report


# =========================================================
# PAGE SETUP
# =========================================================

page_setup("Investigation report")
sidebar_settings()

res = require_result()

if res is None:
    st.stop()


# =========================================================
# RESET OLD GENAI REPORT WHEN PIPELINE CHANGES
# =========================================================

current_run_id = str(
    getattr(res, "run_id", None)
    or getattr(res, "run_name", "current")
)

stored_run_id = st.session_state.get(
    "complete_genai_report_run_id"
)

if stored_run_id != current_run_id:
    st.session_state.pop("complete_genai_report", None)
    st.session_state.pop("complete_genai_report_path", None)
    st.session_state["complete_genai_report_run_id"] = current_run_id


# =========================================================
# SELECT INVESTIGATION CHAIN
# =========================================================

chain_id = chain_selector(res, key="report_chain")

rep = res.report(chain_id)
a = rep["aci"]


# =========================================================
# DETERMINISTIC REPORT - ACI HEADLINE
# =========================================================

st.title("Investigation Report")

left, right = st.columns([1, 2])

with left:
    st.markdown(
        f"""
        <div style="
            padding:18px;
            border-radius:12px;
            background:{TIER_COLORS[a['tier']]};
            color:black;
        ">
            <div style="font-size:14px">
                Attack Confidence Index
            </div>

            <div style="font-size:44px;font-weight:700">
                {a['aci']}%
            </div>

            <div style="font-size:20px;font-weight:600">
                {a['tier']}
            </div>

            <div style="font-size:13px">
                {a['response']}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.progress(
        min(max(float(a["aci"]) / 100, 0.0), 1.0)
    )

    st.caption(
        " | ".join(
            f"{tier}: {lower}%+"
            for lower, tier, _ in reversed(ACI_TIERS)
        )
    )


with right:
    st.markdown(
        "**ACI(P) = w1 S_src + w2 T_coh + w3 R_ent + w4 M_pat** (Eq. 2)"
    )

    comp = pd.DataFrame(
        {
            "component": list(a["components"]),
            "value": list(a["components"].values()),
            "weight": [
                a["weights"][key]
                for key in a["components"]
            ],
            "contribution (%)": [
                a["contributions"][key]
                for key in a["components"]
            ],
            "how it was computed": [
                a["explanation"][key]
                for key in a["components"]
            ],
        }
    )

    st.dataframe(
        comp,
        use_container_width=True,
        hide_index=True,
    )

    st.caption(
        f"Sum of contributions = "
        f"{sum(a['contributions'].values()):.1f}%. "
        f"Chain suspicion h(P) = {rep['h_score']} (Eq. 1) "
        f"over {rep['length']} events; "
        f"window {rep['window']['start']} -> "
        f"{rep['window']['end']} UTC."
    )


# =========================================================
# EVIDENCE AND RECOMMENDATIONS
# =========================================================

st.divider()

c1, c2 = st.columns(2)

with c1:
    st.subheader("Evidence sources")

    for evidence in rep["evidence_sources"]:
        st.markdown(
            f"- **{evidence['label']}** - "
            f"{evidence['events']} event(s), "
            f"normalized record ids {evidence['record_ids']}"
        )

    st.subheader("Potential missing events")

    if rep["missing_events"]:
        for missing in rep["missing_events"]:
            st.warning(
                f"**{missing['stage']}** "
                f"(confidence {missing['confidence'] * 100:.0f}%) "
                f"expected between {missing['expected_after']} "
                f"and {missing['expected_before']} UTC. "
                f"{missing['reason']}"
            )
    else:
        st.write(
            "None - every intermediate stage of the matched "
            "template is present."
        )


with c2:
    st.subheader("Recommendations")

    for recommendation in rep["recommendations"]:
        st.markdown(f"- {recommendation}")

    st.subheader("Template match")

    template = rep["template"]

    st.markdown(
        f"**{template['template']}** - "
        f"{template['matched_count']}/{len(template['stages'])} "
        f"stages, order score {template['order_score']}"
    )

    names = res.events.set_index("event_id")["event_type"]

    template_rows = []

    for stage in template["stages"]:
        matched_event = template["matched"].get(stage)

        if matched_event is not None:
            matched_by = (
                f"#{matched_event} {names[matched_event]}"
            )
        else:
            matched_by = "-"

        template_rows.append(
            {
                "stage": stage,
                "matched by": matched_by,
            }
        )

    st.dataframe(
        pd.DataFrame(template_rows),
        use_container_width=True,
        hide_index=True,
    )


# =========================================================
# RECONSTRUCTED ATTACK TIMELINE
# =========================================================

st.subheader("Reconstructed attack timeline")

st.dataframe(
    style_risk(
        events_table(
            res.chain_events(chain_id)
        )
    ),
    use_container_width=True,
    hide_index=True,
)


# =========================================================
# INDIVIDUAL CHAIN REPORT EXPORT
# =========================================================

st.subheader("Download individual chain report")

markdown_report = report_to_markdown(rep)

d1, d2 = st.columns(2)

d1.download_button(
    "Download report (Markdown)",
    markdown_report,
    file_name=f"report_{chain_id}.md",
    mime="text/markdown",
    use_container_width=True,
)

d2.download_button(
    "Download report (JSON)",
    json.dumps(rep, indent=2, default=str),
    file_name=f"report_{chain_id}.json",
    mime="application/json",
    use_container_width=True,
)


# =========================================================
# ALL CANDIDATE CHAINS
# =========================================================

st.divider()

st.subheader("All candidate chains")

all_chain_rows = []

for report in res.reports:
    all_chain_rows.append(
        {
            "chain": report["chain_id"],
            "ACI %": report["aci"]["aci"],
            "tier": report["aci"]["tier"],
            "h(P)": report["h_score"],
            "events": report["length"],
            "entities": ", ".join(report["entities"]),
            "users": ", ".join(report["users"]),
            "template": report["template"]["template"],
            "missing stages": (
                ", ".join(
                    missing["stage"]
                    for missing in report["missing_events"]
                )
                or "-"
            ),
            "window": (
                f"{report['window']['start'][11:]} - "
                f"{report['window']['end'][11:]}"
            ),
        }
    )

st.dataframe(
    pd.DataFrame(all_chain_rows),
    use_container_width=True,
    hide_index=True,
)


# =========================================================
# COMPLETE GENAI INVESTIGATION REPORT
# =========================================================

st.divider()

st.header("Complete GenAI Investigation Report")

st.markdown(
    """
    Generate one consolidated report covering **all investigation chains**.

    It combines deterministic forensic findings, reconstructed timelines,
    entity and graph information, machine-learning results, retrieved RAG
    evidence, and supplementary Ollama interpretation.
    """
)

st.info(
    "The deterministic forensic findings remain authoritative. "
    "GenAI interpretations are supplementary and should be checked "
    "against the underlying evidence."
)


# =========================================================
# GENERATE COMPLETE REPORT
# =========================================================



# =========================================================
# GENERATE COMPLETE REPORT
# =========================================================

generate_clicked = st.button(
    "Generate Complete GenAI Report",
    type="primary",
    use_container_width=True,
)

if generate_clicked:
    try:
        with st.spinner("Generating complete investigation report..."):

            complete_report = generate_complete_report(res=res)

            output_directory = (
                Path(__file__).resolve().parents[1] / "outputs"
            )
            output_directory.mkdir(parents=True, exist_ok=True)

            output_file = (
                output_directory / "complete_genai_investigation_report.md"
            )

            # First try Markdown returned by the generator.
            complete_markdown = ""

            if isinstance(complete_report, dict):
                complete_markdown = (
                    complete_report.get("markdown")
                    or complete_report.get("report_markdown")
                    or complete_report.get("content")
                    or ""
                )

            # If no Markdown was returned, read the generated file.
            if not complete_markdown.strip() and output_file.exists():
                complete_markdown = output_file.read_text(
                    encoding="utf-8"
                )

            if not complete_markdown.strip():
                raise ValueError(
                    "No report content was returned or saved."
                )

            # Ensure the report is saved.
            output_file.write_text(
                complete_markdown,
                encoding="utf-8",
            )

            # Store report and Markdown separately.
            if not isinstance(complete_report, dict):
                complete_report = {}

            complete_report["markdown"] = complete_markdown

            st.session_state["complete_genai_report"] = complete_report
            st.session_state["complete_genai_report_run_id"] = current_run_id
            st.session_state["complete_genai_report_path"] = str(output_file)

        st.success("Complete GenAI investigation report generated successfully.")

    except Exception as error:
        st.error(f"Report generation failed: {error}")



# =========================================================
# DISPLAY GENERATED REPORT
# =========================================================

complete_report = st.session_state.get(
    "complete_genai_report"
)

if complete_report is not None:

    st.divider()
    st.subheader("Generation summary")

    metric1, metric2, metric3, metric4 = st.columns(4)

    metric1.metric(
        "Investigation chains",
        complete_report.get("chain_count", 0),
    )

    metric2.metric(
        "Forensic events",
        complete_report.get("event_count", 0),
    )

    metric3.metric(
        "Entities",
        complete_report.get("entity_count", 0),
    )

    metric4.metric(
        "RAG documents",
        complete_report.get("rag_document_count", 0),
    )

    # -----------------------------------------------------
    # INTERPRETATION STATUS
    # -----------------------------------------------------

    st.subheader("AI interpretation status")

    ai_success = complete_report.get("success", False)
    generation_complete = complete_report.get(
        "generation_complete",
        False,
    )

    if ai_success and generation_complete:
        st.success(
            "Ollama generated supplementary interpretations."
        )
    elif ai_success:
        st.warning(
            "The report was generated, but some AI interpretations "
            "were incomplete."
        )
    else:
        st.info(
            "The report was generated using evidence-grounded "
            "interpretations where AI output was unavailable or "
            "could not be validated."
        )

    st.caption(
        f"Model: {complete_report.get('model', 'Not specified')} | "
        f"AI context: "
        f"{complete_report.get('ai_context_characters', 0)} characters"
    )

    # -----------------------------------------------------
    # ML FILES
    # -----------------------------------------------------

    with st.expander("Machine learning files included"):
        available_ml = complete_report.get(
            "ml_files_available",
            [],
        )

        if available_ml:
            for filename in available_ml:
                st.markdown(f"- {filename}")
        else:
            st.write(
                "No machine-learning output files were detected."
            )

    # -----------------------------------------------------
    # RAG SOURCES
    # -----------------------------------------------------

    with st.expander("RAG evidence sources included"):
        rag_sources = complete_report.get(
            "rag_sources",
            [],
        )

        if rag_sources:
            for source in rag_sources:
                if isinstance(source, dict):
                    source_name = (
                        source.get("id")
                        or source.get("source")
                        or source.get("name")
                        or "Retrieved document"
                    )
                    st.markdown(f"- {source_name}")
                else:
                    st.markdown(f"- {source}")
        else:
            st.write(
                "No RAG documents were retrieved."
            )

    # -----------------------------------------------------
    # DOWNLOAD COMPLETE REPORT
    # -----------------------------------------------------

    st.subheader("Download complete investigation report")

    complete_markdown = complete_report["markdown"]

    st.download_button(
        "Download Complete GenAI Report (Markdown)",
        data=complete_markdown,
        file_name="complete_genai_investigation_report.md",
        mime="text/markdown",
        use_container_width=True,
        key="download_complete_genai_report",
    )

    saved_path = st.session_state.get(
        "complete_genai_report_path"
    )

    if saved_path:
        st.caption(
            f"Saved locally to: {saved_path}"
        )

    # -----------------------------------------------------
    # REPORT PREVIEW
    # -----------------------------------------------------

    with st.expander(
        "Preview complete GenAI investigation report",
        expanded=False,
    ):
        st.markdown(complete_markdown)
