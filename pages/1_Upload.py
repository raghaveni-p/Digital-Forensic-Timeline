"""Page 1 - Upload: choose sample logs or upload your own, run the pipeline, inspect each stage."""
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ui.common import get_result, page_setup, run_and_store, sidebar_settings, style_risk  # noqa: E402
from forensic.collection import detect_source, load_bytes, load_directory                   # noqa: E402
from forensic.config import SOURCES, SOURCE_LABELS                                          # noqa: E402
from forensic.pipeline import SAMPLE_DIR                                                    # noqa: E402
from forensic.sample_data import generate                                                   # noqa: E402

page_setup("Upload logs")
settings = sidebar_settings()

mode = st.radio("Log source", ["Bundled sample logs", "Upload my own logs"], horizontal=True)
raw_logs = []

if mode == "Bundled sample logs":
    c1, c2 = st.columns([3, 1])
    with c2:
        seed = st.number_input("Regenerate sample with seed", 0, 9999, 7, 1)
        if st.button("Regenerate sample logs"):
            info = generate(int(seed), SAMPLE_DIR)
            st.success(f"Generated {info['windows']} Windows, {info['firewall']} firewall, {info['vpn']} VPN records "
                       f"(attack chain of {info['attack_events']} events).")
    raw_logs = load_directory(SAMPLE_DIR)
    with c1:
        st.write("Files in `data/samples/`:")
        for lg in raw_logs:
            st.markdown(f"- `{lg.name}` -> **{SOURCE_LABELS[lg.source]}** ({lg.line_count} lines)")
else:
    st.markdown(
        "Upload one file per source. Accepted shapes: Windows/Sysmon **CSV** with an `EventID` column; "
        "Firewall lines `<epoch> action=... src=... dst=... dpt=... bytes_out=...`; "
        "VPN lines `<ISO-8601> <gateway> action=connect user=... session=... client_ip=... assigned_ip=...`. "
        "See `data/samples/` for exact examples.")
    files = st.file_uploader("Log files", type=["csv", "log", "txt"], accept_multiple_files=True)
    for f in files or []:
        data = f.getvalue()
        text = data.decode("utf-8", errors="replace")
        guess = detect_source(f.name, text)
        cols = st.columns([2, 2])
        cols[0].write(f"`{f.name}`")
        src = cols[1].selectbox(f"Source for {f.name}", SOURCES, index=SOURCES.index(guess) if guess else 0,
                                format_func=lambda s: SOURCE_LABELS[s], key=f"src_{f.name}")
        raw_logs.append(load_bytes(f.name, data, src))

run_name = st.text_input("Run name", "sample logs" if mode == "Bundled sample logs" else "uploaded logs")
if st.button("Run pipeline", type="primary", disabled=not raw_logs):
    with st.spinner("Collecting -> normalizing -> extracting -> resolving -> graphing -> reconstructing -> reporting"):
        res = run_and_store(raw_logs, settings, run_name)
    st.success(f"Pipeline finished: {len(res.events)} events, {len(res.entities)} entities, {len(res.chains)} candidate chains.")

res = get_result()
if res is None:
    st.stop()

st.divider()
st.subheader(f"Stage-by-stage view of run '{res.run_name}'")
st_ = res.stats
m = st.columns(6)
m[0].metric("1. Collected files", len(st_.get("collected", {})))
m[1].metric("2. Normalized records", st_.get("normalized", {}).get("total", len(res.normalized)))
m[2].metric("3. Forensic events", len(res.events))
m[3].metric("4. Entities / links", f"{len(res.entities)} / {len(res.links)}")
m[4].metric("5. Graph nodes / edges", f"{res.graph.number_of_nodes()} / {res.graph.number_of_edges()}")
m[5].metric("6. Candidate chains", len(res.chains))

with st.expander("2. Normalized records (canonical schema, UTC)"):
    df = res.normalized.copy()
    df["timestamp"] = df["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(df.drop(columns=["raw"]), use_container_width=True, height=300)
    dropped = st_.get("normalized", {}).get("dropped_no_timestamp", 0)
    if dropped:
        st.caption(f"{dropped} record(s) dropped because the timestamp could not be parsed.")

with st.expander("3. Extracted forensic events (with the rule that fired)"):
    ev = res.events.copy()
    ev["timestamp"] = ev["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(style_risk(ev[["event_id", "timestamp", "source", "event_type", "stage", "risk", "rule", "entity_label", "user", "summary"]]),
                 use_container_width=True, height=300)
    st.caption("Counts by type: " + ", ".join(f"{k}: {v}" for k, v in st_.get("events", {}).get("by_type", {}).items()))

with st.expander("4. Resolved entities and identifier links"):
    st.dataframe(res.entities, use_container_width=True)
    st.dataframe(res.links, use_container_width=True, height=250)
