"""Page 3 - Graph: the Cross-Source Event Graph drawn as entity lanes over time."""
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ui.common import chain_selector, page_setup, require_result, sidebar_settings  # noqa: E402
from ui.plots import graph_figure  # noqa: E402
from forensic.config import SOURCE_LABELS  # noqa: E402

page_setup("Cross-Source Event Graph")
sidebar_settings()
res = require_result()
if res is None:
    st.stop()

G = res.graph
chain_id = chain_selector(res, key="graph_chain")
chain = res.chain(chain_id)
chain_nodes, chain_edges = set(chain["events"]), {(e["from"], e["to"]) for e in chain["edges"]}

c1, c2, c3 = st.columns(3)
focus = c1.checkbox("Show only entities involved in the selected chain", value=True)
show_edges = c2.multiselect("Edge kinds to draw", ["same_entity", "temporal"], default=["same_entity", "temporal"])
window_only = c3.checkbox("Zoom to the chain's time window (+/- 30 min)", value=True)

fig, drawn = graph_figure(G, chain, focus=focus, show_edges=tuple(show_edges), window_only=window_only)
st.pyplot(fig, use_container_width=True)
plt.close(fig)

nodes = pd.DataFrame([{"event_id": n, **d} for n, d in G.nodes(data=True)])

s = res.stats.get("graph", {})
st.caption(f"Full graph: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges "
           f"({', '.join(f'{k}: {v}' for k, v in s.get('edges_by_kind', {}).items())}). "
           f"Nodes drawn: {drawn}. Edges go forward in time; same-entity edges within "
           f"{res.settings.same_entity_window_min} min, temporal edges (same user, other entity) within "
           f"{res.settings.temporal_window_min} min.")

with st.expander("Edges of the selected chain"):
    st.dataframe(pd.DataFrame([{"from": G.nodes[e["from"]]["event_type"], "to": G.nodes[e["to"]]["event_type"],
                                "kind": e["kind"], "alpha": e["alpha"], "gap (min)": e["gap_min"]}
                               for e in chain["edges"]]), use_container_width=True, hide_index=True)

with st.expander("All graph nodes"):
    nd = nodes[["event_id", "timestamp", "event_type", "risk", "source", "entity_label", "user", "summary"]].copy()
    nd["timestamp"] = nd["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    nd["source"] = nd["source"].map(SOURCE_LABELS)
    st.dataframe(nd, use_container_width=True, hide_index=True, height=300)
