"""Page 2 - Timeline: reconstructed chronology of a candidate chain, transitions and missing events."""
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ui.common import chain_selector, events_table, page_setup, require_result, sidebar_settings, style_risk  # noqa: E402
from ui.plots import timeline_figure  # noqa: E402
from forensic.config import SOURCE_LABELS  # noqa: E402

page_setup("Reconstructed timeline")
sidebar_settings()
res = require_result()
if res is None:
    st.stop()

chain_id = chain_selector(res)
chain, rep = res.chain(chain_id), res.report(chain_id)
df = res.chain_events(chain_id)

c = st.columns(4)
c[0].metric("Attack Confidence Index", f"{rep['aci']['aci']}%", rep["aci"]["tier"])
c[1].metric("Chain suspicion h(P)", rep["h_score"])
c[2].metric("Events in chain", rep["length"])
c[3].metric("Matched template", f"{rep['template']['matched_count']}/{len(rep['template']['stages'])} stages")
st.caption(f"Template: {rep['template']['template']}   |   entities: {', '.join(rep['entities'])}   |   users: {', '.join(rep['users'])}")

# ---------------------------------------------------------------- timeline strip
fig = timeline_figure(df, rep)
st.pyplot(fig, use_container_width=True)
plt.close(fig)

# ---------------------------------------------------------------- table with missing rows inserted
st.subheader("Chronology")
rows = events_table(df).to_dict("records")
for m in rep["missing_events"]:
    rows.append({"step": "?", "time (UTC)": f"between {m['expected_after']} and {m['expected_before']}",
                 "event_type": f"POTENTIAL MISSING: {m['stage']}", "risk": "missing",
                 "source": "-", "entity": "-", "user": "-", "rule": "template gap",
                 "summary": f"{m['reason']} (confidence {m['confidence']*100:.0f}%)"})
table = pd.DataFrame(rows)
table["_t"] = table["time (UTC)"].map(lambda v: v.replace("between ", "").split(" and ")[0] if isinstance(v, str) and v.startswith("between") else v)
table = table.sort_values("_t", kind="stable").drop(columns="_t").reset_index(drop=True)
st.dataframe(style_risk(table), use_container_width=True, hide_index=True)

# ---------------------------------------------------------------- transitions (Eq. 1)
st.subheader("Transitions along the chain (Eq. 1: h(P) = product of alpha)")
tr = []
names = df.set_index("event_id")["event_type"]
for e in chain["edges"]:
    tr.append({"from": names[e["from"]], "to": names[e["to"]], "edge kind": e["kind"],
               "gap (min)": e["gap_min"], "alpha": e["alpha"]})
st.dataframe(pd.DataFrame(tr), use_container_width=True, hide_index=True)
st.caption("alpha comes from config.TRANSITION_WEIGHTS for listed pairs, otherwise from stage order "
           "(forward 0.55 / same 0.35 / backward 0.15). Only edges with alpha >= the minimum transition are followed.")

with st.expander("Raw log lines behind each step"):
    for r in df.to_dict("records"):
        st.code(f"[{r['step']}] {SOURCE_LABELS[r['source']]}  record #{r['record_id']}\n{r['raw']}", language="text")
