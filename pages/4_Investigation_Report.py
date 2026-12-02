"""Page 4 - Investigation Report: explainable ACI, evidence sources, missing events, recommendations, export."""
import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ui.common import TIER_COLORS, chain_selector, events_table, page_setup, require_result, sidebar_settings, style_risk  # noqa: E402
from forensic.config import ACI_TIERS  # noqa: E402
from forensic.report import report_to_markdown  # noqa: E402

page_setup("Investigation report")
sidebar_settings()
res = require_result()
if res is None:
    st.stop()

chain_id = chain_selector(res, key="report_chain")
rep = res.report(chain_id)
a = rep["aci"]

# ---------------------------------------------------------------- headline
left, right = st.columns([1, 2])
with left:
    st.markdown(
        f"<div style='padding:18px;border-radius:12px;background:{TIER_COLORS[a['tier']]};color:black'>"
        f"<div style='font-size:14px'>Attack Confidence Index</div>"
        f"<div style='font-size:44px;font-weight:700'>{a['aci']}%</div>"
        f"<div style='font-size:20px;font-weight:600'>{a['tier']}</div>"
        f"<div style='font-size:13px'>{a['response']}</div></div>", unsafe_allow_html=True)
    st.progress(min(int(a["aci"]), 100))
    st.caption(" | ".join(f"{t}: {lo}%+" for lo, t, _ in reversed(ACI_TIERS)))
with right:
    st.markdown("**ACI(P) = w1 S_src + w2 T_coh + w3 R_ent + w4 M_pat** (Eq. 2)")
    comp = pd.DataFrame({
        "component": list(a["components"]),
        "value": list(a["components"].values()),
        "weight": [a["weights"][k] for k in a["components"]],
        "contribution (%)": [a["contributions"][k] for k in a["components"]],
        "how it was computed": [a["explanation"][k] for k in a["components"]],
    })
    st.dataframe(comp, use_container_width=True, hide_index=True)
    st.caption(f"Sum of contributions = {sum(a['contributions'].values()):.1f}%. "
               f"Chain suspicion h(P) = {rep['h_score']} (Eq. 1) over {rep['length']} events; "
               f"window {rep['window']['start']} -> {rep['window']['end']} UTC.")

# ---------------------------------------------------------------- body
c1, c2 = st.columns(2)
with c1:
    st.subheader("Evidence sources")
    for e in rep["evidence_sources"]:
        st.markdown(f"- **{e['label']}** - {e['events']} event(s), normalized record ids {e['record_ids']}")
    st.subheader("Potential missing events")
    if rep["missing_events"]:
        for m in rep["missing_events"]:
            st.warning(f"**{m['stage']}** (confidence {m['confidence']*100:.0f}%) expected between "
                       f"{m['expected_after']} and {m['expected_before']} UTC. {m['reason']}")
    else:
        st.write("None - every intermediate stage of the matched template is present.")
with c2:
    st.subheader("Recommendations")
    for r in rep["recommendations"]:
        st.markdown(f"- {r}")
    st.subheader("Template match")
    t = rep["template"]
    st.markdown(f"**{t['template']}** - {t['matched_count']}/{len(t['stages'])} stages, order score {t['order_score']}")
    names = res.events.set_index("event_id")["event_type"]
    st.dataframe(pd.DataFrame([{"stage": s, "matched by": (f"#{t['matched'][s]} {names[t['matched'][s]]}" if s in t["matched"] else "-")}
                               for s in t["stages"]]), use_container_width=True, hide_index=True)

st.subheader("Reconstructed attack timeline")
st.dataframe(style_risk(events_table(res.chain_events(chain_id))), use_container_width=True, hide_index=True)

# ---------------------------------------------------------------- export
md = report_to_markdown(rep)
d1, d2 = st.columns(2)
d1.download_button("Download report (Markdown)", md, file_name=f"report_{chain_id}.md", mime="text/markdown", use_container_width=True)
d2.download_button("Download report (JSON)", json.dumps(rep, indent=2, default=str), file_name=f"report_{chain_id}.json",
                   mime="application/json", use_container_width=True)

st.divider()
st.subheader("All candidate chains")
st.dataframe(pd.DataFrame([{"chain": r["chain_id"], "ACI %": r["aci"]["aci"], "tier": r["aci"]["tier"], "h(P)": r["h_score"],
                            "events": r["length"], "entities": ", ".join(r["entities"]), "users": ", ".join(r["users"]),
                            "template": r["template"]["template"], "missing stages": ", ".join(m["stage"] for m in r["missing_events"]) or "-",
                            "window": f"{r['window']['start'][11:]} - {r['window']['end'][11:]}"} for r in res.reports]),
             use_container_width=True, hide_index=True)
