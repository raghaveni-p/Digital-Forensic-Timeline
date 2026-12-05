
"""Digital Forensic Timeline Reconstruction - Streamlit entry point.

Run using: streamlit run app.py
"""

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ui.common import (
    get_result,
    page_setup,
    run_and_store,
    sidebar_settings,
)

from forensic.collection import load_directory
from forensic.config import SOURCE_LABELS
from forensic.pipeline import SAMPLE_DIR


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

page_setup("Digital Forensic Timeline Reconstruction")

settings = sidebar_settings()


# --------------------------------------------------
# PROJECT INTRODUCTION
# --------------------------------------------------

st.markdown(
    """
Rule-based, explainable reconstruction of attack timelines
from three heterogeneous log sources:

**Windows / Sysmon**, **Firewall / Network** and **VPN / Auth**.

| Stage | Module | What it does |
|---|---|---|
| 1 | Log Collection | Reads raw files, detects the source, keeps content untouched |
| 2 | Log Normalization | One canonical schema, all timestamps converted to UTC |
| 3 | Event Extraction | Maps records to forensic event types |
| 4 | Entity Resolution | Links hostname, IPs, VPN sessions and devices |
| 5 | Cross-Source Event Graph | Builds relationships between forensic events |
| 6 | Timeline Reconstruction | Reconstructs possible attack sequences |
| 7 | Investigation Report | Generates evidence, confidence scores and recommendations |

Use the pages on the left:

**Upload -> Timeline -> Graph -> Investigation Report**

Machine Learning Analysis is available as a separate page.
"""
)


# --------------------------------------------------
# RUN FORENSIC PIPELINE
# --------------------------------------------------

col1, col2 = st.columns([1, 2])

with col1:

    if st.button(
        "Run pipeline on bundled sample logs",
        type="primary",
        use_container_width=True,
    ):

        with st.spinner("Running forensic pipeline..."):

            run_and_store(
                load_directory(SAMPLE_DIR),
                settings,
                "sample logs",
            )

        st.success(
            "Pipeline completed successfully. "
            "Open the Timeline, Graph and Report pages."
        )


# --------------------------------------------------
# DISPLAY LATEST FORENSIC RESULTS
# --------------------------------------------------

res = get_result()

with col2:

    if res is None:

        st.info("No forensic run yet.")

    else:

        st.subheader(f"Latest run: {res.run_name}")

        n = res.stats.get("normalized", {})

        c = st.columns(5)

        c[0].metric(
            "Records",
            n.get("total", len(res.normalized)),
        )

        c[1].metric(
            "Events",
            len(res.events),
        )

        c[2].metric(
            "Entities",
            len(res.entities),
        )

        c[3].metric(
            "Graph edges",
            res.stats.get(
                "graph", {}
            ).get(
                "edges",
                res.graph.number_of_edges(),
            ),
        )

        c[4].metric(
            "Chains",
            len(res.chains),
        )

        if res.best_report:

            a = res.best_report["aci"]

            st.markdown(
                f"**Top chain {res.best_report['chain_id']}: "
                f"ACI {a['aci']}% - {a['tier']}** "
                f"({a['response']})"
            )

        srcs = ", ".join(
            f"{SOURCE_LABELS[s]}: {k}"
            for s, k in n.get("per_source", {}).items()
        )

        st.caption(f"Sources - {srcs}")
