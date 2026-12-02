"""Matplotlib figures used by the Timeline and Graph pages (kept separate so they can be tested)."""
from __future__ import annotations

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import FancyArrowPatch  # noqa: E402

RISK_COLORS = {"benign": "#7aa6d9", "suspicious": "#f2b134", "high": "#e05252"}
CHAIN_COLOR = "#d62728"


def timeline_figure(df: pd.DataFrame, rep: dict):
    """Chain events on a single time axis; potential missing events as dashed red circles."""
    fig, ax = plt.subplots(figsize=(12, 3.2))
    ts = df["timestamp"]
    for _, r in df.iterrows():
        ax.scatter(r["timestamp"], 1, s=160, color=RISK_COLORS[r["risk"]], edgecolor="black", zorder=3)
        ax.annotate(f"{r['step']}. {r['event_type']}\n{r['timestamp'].strftime('%H:%M:%S')}", (r["timestamp"], 1),
                    textcoords="offset points", xytext=(0, 14 if r["step"] % 2 else -34), ha="center", fontsize=7)
    day = ts.iloc[0].strftime("%Y-%m-%d ")
    for m in rep["missing_events"]:
        if m["expected_after"] and m["expected_before"]:
            a, b = pd.Timestamp(day + m["expected_after"]), pd.Timestamp(day + m["expected_before"])
            mid = a + (b - a) / 2
            ax.scatter(mid, 1, s=220, facecolor="none", edgecolor=CHAIN_COLOR, linestyle="--", linewidth=1.5, zorder=4)
            ax.annotate(f"missing? {m['stage']}\n({m['confidence']*100:.0f}%)", (mid, 1), textcoords="offset points",
                        xytext=(0, -50), ha="center", fontsize=7, color=CHAIN_COLOR)
    ax.plot(ts, [1] * len(ts), color="grey", zorder=1)
    ax.set_yticks([])
    ax.set_ylim(0.2, 1.8)
    pad = pd.Timedelta(minutes=3)
    ax.set_xlim(ts.iloc[0] - pad, ts.iloc[-1] + pad)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.set_xlabel("time (UTC)")
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    return fig


def graph_figure(G, chain: dict, focus: bool = True, show_edges=("same_entity", "temporal"), window_only: bool = True):
    """Cross-Source Event Graph as entity lanes over time; the selected chain is highlighted."""
    chain_nodes, chain_edges = set(chain["events"]), {(e["from"], e["to"]) for e in chain["edges"]}
    nodes = pd.DataFrame([{"event_id": n, **d} for n, d in G.nodes(data=True)])
    chain_entities = {G.nodes[n]["entity_id"] for n in chain_nodes}
    if focus:
        nodes = nodes[nodes["entity_id"].isin(chain_entities)]
    if window_only:
        t0 = min(G.nodes[n]["timestamp"] for n in chain_nodes) - pd.Timedelta(minutes=30)
        t1 = max(G.nodes[n]["timestamp"] for n in chain_nodes) + pd.Timedelta(minutes=30)
        nodes = nodes[(nodes["timestamp"] >= t0) & (nodes["timestamp"] <= t1)]
    visible = set(nodes["event_id"])
    lanes = {e: i for i, e in enumerate(sorted(nodes["entity_id"].dropna().unique()))}
    labels = {e: nodes[nodes["entity_id"] == e]["entity_label"].iloc[0] for e in lanes}
    pos = {r["event_id"]: (mdates.date2num(r["timestamp"]), lanes.get(r["entity_id"], -1)) for r in nodes.to_dict("records")}

    fig, ax = plt.subplots(figsize=(13, 1.6 + 1.4 * max(len(lanes), 1)))
    for u, v, d in G.edges(data=True):
        if u not in visible or v not in visible or d["kind"] not in show_edges:
            continue
        on_chain = (u, v) in chain_edges
        ax.add_patch(FancyArrowPatch(pos[u], pos[v], arrowstyle="-|>", mutation_scale=12 if on_chain else 6,
                                     connectionstyle="arc3,rad=0.25", color=CHAIN_COLOR if on_chain else "#bbbbbb",
                                     linewidth=2.2 if on_chain else 0.6, alpha=1.0 if on_chain else 0.5,
                                     zorder=3 if on_chain else 1))
    for r in nodes.to_dict("records"):
        x, y = pos[r["event_id"]]
        in_chain = r["event_id"] in chain_nodes
        ax.scatter(x, y, s=170 if in_chain else 60, color=RISK_COLORS[r["risk"]],
                   edgecolor=CHAIN_COLOR if in_chain else "black", linewidth=2 if in_chain else 0.5, zorder=4)
        if in_chain or r["risk"] != "benign":
            ax.annotate(r["event_type"], (x, y), textcoords="offset points", xytext=(0, 9), ha="center", fontsize=7)
    ax.set_yticks(list(lanes.values()))
    ax.set_yticklabels([f"{e}\n{labels[e]}" for e in lanes], fontsize=8)
    ax.set_ylim(-0.7, max(len(lanes) - 0.3, 0.5))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    ax.set_xlabel("time (UTC)")
    ax.grid(axis="x", alpha=0.3)
    handles = [Line2D([], [], marker="o", linestyle="", color=c, markersize=8, label=f"{k} event") for k, c in RISK_COLORS.items()]
    handles += [Line2D([], [], color=CHAIN_COLOR, linewidth=2, label="selected chain edge"),
                Line2D([], [], color="#bbbbbb", linewidth=1, label="other edge")]
    ax.legend(handles=handles, loc="lower left", fontsize=7, ncol=5, frameon=False, bbox_to_anchor=(0, 1.0))
    fig.tight_layout()
    return fig, len(nodes)
