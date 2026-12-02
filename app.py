"""Digital Forensic Timeline Reconstruction - Streamlit entry point.

    streamlit run app.py
"""
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ui.common import get_result, page_setup, run_and_store, sidebar_settings  # noqa: E402
from forensic.collection import load_directory                                 # noqa: E402
from forensic.config import SOURCE_LABELS                                      # noqa: E402
from forensic.pipeline import SAMPLE_DIR                                        # noqa: E402

page_setup("Digital Forensic Timeline Reconstruction")
settings = sidebar_settings()

st.markdown(
    """
Rule-based, explainable reconstruction of attack timelines from three heterogeneous log sources:
**Windows / Sysmon**, **Firewall / Network** and **VPN / Auth**.

| Stage | Module | What it does |
|---|---|---|
| 1 | Log Collection | Reads raw files, detects the source, keeps content untouched |
| 2 | Log Normalization | One canonical schema, all timestamps to UTC (AM/PM, epoch, ISO-8601) |
| 3 | Event Extraction | Rules map records to forensic event types (each event keeps its rule id) |
| 4 | Entity Resolution | Links hostname, IPs, VPN session and device into one entity (union-find) |
| 5 | Cross-Source Event Graph | Events are nodes; same-entity / temporal edges carry transition weights alpha |
| 6 | Timeline Reconstruction | Maximum-suspicion chains h(P) = prod(alpha), template matching, missing events |
| 7 | Investigation Report | Attack Confidence Index = w1*S_src + w2*T_coh + w3*R_ent + w4*M_pat, evidence, recommendations |

Use the pages on the left: **Upload** -> **Timeline** -> **Graph** -> **Investigation Report**.
"""
)

col1, col2 = st.columns([1, 2])
with col1:
    if st.button("Run pipeline on bundled sample logs", type="primary", use_container_width=True):
        with st.spinner("Running pipeline..."):
            run_and_store(load_directory(SAMPLE_DIR), settings, "sample logs")
        st.success("Done - open the Timeline / Graph / Report pages.")

res = get_result()
with col2:
    if res is None:
        st.info("No run yet.")
    else:
        st.subheader(f"Latest run: {res.run_name}")
        n = res.stats.get("normalized", {})
        c = st.columns(5)
        c[0].metric("Records", n.get("total", len(res.normalized)))
        c[1].metric("Events", len(res.events))
        c[2].metric("Entities", len(res.entities))
        c[3].metric("Graph edges", res.stats.get("graph", {}).get("edges", res.graph.number_of_edges()))
        c[4].metric("Chains", len(res.chains))
        if res.best_report:
            a = res.best_report["aci"]
            st.markdown(f"**Top chain {res.best_report['chain_id']}: ACI {a['aci']}% - {a['tier']}** ({a['response']})")
        srcs = ", ".join(f"{SOURCE_LABELS[s]}: {k}" for s, k in n.get("per_source", {}).items())
        st.caption(f"Sources - {srcs}")
