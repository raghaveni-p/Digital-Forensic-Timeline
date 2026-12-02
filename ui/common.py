"""Shared helpers for the Streamlit pages: settings sidebar, result state, formatting."""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from forensic.collection import RawLog                       # noqa: E402
from forensic.config import SOURCE_LABELS, Settings           # noqa: E402
from forensic.pipeline import PipelineResult, run_pipeline    # noqa: E402
from forensic.storage import DEFAULT_DB, load_run, save_run   # noqa: E402

from ui.plots import RISK_COLORS                             # noqa: E402

TIER_COLORS = {"Low": "#9bc53d", "Medium": "#f2b134", "High": "#f28c28", "Critical": "#e05252"}


def page_setup(title: str):
    st.set_page_config(page_title=f"DFTR - {title}", layout="wide", page_icon="🕵️")
    st.title(title)


def get_settings() -> Settings:
    if "settings" not in st.session_state:
        st.session_state["settings"] = Settings()
    return st.session_state["settings"]


def sidebar_settings() -> Settings:
    """Sliders for the tunable knobs.  Changing them marks the result as stale."""
    s = get_settings()
    with st.sidebar:
        st.header("Pipeline settings")
        with st.expander("ACI weights (w1-w4)", expanded=False):
            w_src = st.slider("w1  S_src  source diversity", 0.0, 1.0, float(s.w_src), 0.05)
            w_coh = st.slider("w2  T_coh  temporal coherence", 0.0, 1.0, float(s.w_coh), 0.05)
            w_ent = st.slider("w3  R_ent  entity confidence", 0.0, 1.0, float(s.w_ent), 0.05)
            w_pat = st.slider("w4  M_pat  pattern match", 0.0, 1.0, float(s.w_pat), 0.05)
        with st.expander("Graph and chain search", expanded=False):
            same_w = st.slider("Same-entity edge window (min)", 5, 240, int(s.same_entity_window_min), 5)
            temp_w = st.slider("Temporal-proximity window (min)", 1, 60, int(s.temporal_window_min), 1)
            thr = st.slider("Chain threshold on h(P)", 0.01, 0.5, float(s.chain_threshold), 0.01)
            min_t = st.slider("Minimum transition weight to follow", 0.1, 0.9, float(s.min_transition), 0.05)
            min_len = st.slider("Minimum chain length", 2, 6, int(s.min_chain_length), 1)
        with st.expander("Extraction and normalization", expanded=False):
            upload_mb = st.slider("EXTERNAL_UPLOAD threshold (MB out)", 1, 500, int(s.upload_min_bytes / 1024 / 1024), 1)
            tz = st.number_input("Windows log clock UTC offset (h)", -12.0, 14.0, float(s.windows_tz_offset_hours), 0.5)
        new = Settings(windows_tz_offset_hours=tz, upload_min_bytes=upload_mb * 1024 * 1024,
                       same_entity_window_min=same_w, temporal_window_min=temp_w, chain_threshold=thr,
                       min_transition=min_t, min_chain_length=min_len,
                       w_src=w_src, w_coh=w_coh, w_ent=w_ent, w_pat=w_pat,
                       user_bridge_window_min=s.user_bridge_window_min, max_chain_length=s.max_chain_length,
                       max_chains=s.max_chains, coherence_ideal_gap_min=s.coherence_ideal_gap_min,
                       coherence_max_gap_min=s.coherence_max_gap_min)
        st.session_state["settings"] = new
        res = st.session_state.get("result")
        if res is not None and res.settings.to_dict() != new.to_dict():
            st.warning("Settings changed since the last run.")
            if st.button("Re-run pipeline with current settings", use_container_width=True):
                raw = st.session_state.get("raw_logs")
                if raw:
                    run_and_store(raw, new, res.run_name)
                    st.rerun()
                else:
                    st.info("Raw logs are not in memory; re-run from the Upload page.")
    return new


def run_and_store(raw_logs: list[RawLog], settings: Settings, name: str) -> PipelineResult:
    result = run_pipeline(raw_logs, settings, run_name=name)
    try:
        result.run_id = save_run(result, name, DEFAULT_DB)
    except Exception as exc:                                  # storage is best-effort
        st.warning(f"Result computed but could not be saved to SQLite: {exc}")
    st.session_state["result"] = result
    st.session_state["raw_logs"] = raw_logs
    return result


def get_result() -> PipelineResult | None:
    """Current result from session, else the latest run persisted in SQLite."""
    res = st.session_state.get("result")
    if res is None:
        try:
            res = load_run(None, DEFAULT_DB)
        except Exception:
            res = None
        if res is not None:
            st.session_state["result"] = res
    return res


def require_result() -> PipelineResult | None:
    res = get_result()
    if res is None or not res.chains:
        st.info("No pipeline result yet. Go to **Upload** and run the sample logs or your own logs.")
        if res is not None:
            st.caption(f"Last run '{res.run_name}' produced {len(res.events)} events but no candidate chains.")
        return None
    return res


def chain_selector(res: PipelineResult, key: str = "chain_select") -> str:
    options = [f"{r['chain_id']}  -  ACI {r['aci']['aci']}% ({r['aci']['tier']}), {r['length']} events, "
               f"{', '.join(r['entities']) or 'no entity'}" for r in res.reports]
    choice = st.selectbox("Candidate attack chain (ranked by ACI)", options, key=key)
    return choice.split()[0]


def events_table(df: pd.DataFrame, cols: list[str] | None = None) -> pd.DataFrame:
    cols = cols or ["step", "timestamp", "event_type", "risk", "source", "entity_label", "user", "rule", "summary"]
    cols = [c for c in cols if c in df.columns]
    out = df[cols].copy()
    if "timestamp" in out:
        out["timestamp"] = out["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    if "source" in out:
        out["source"] = out["source"].map(SOURCE_LABELS).fillna(out["source"])
    return out.rename(columns={"timestamp": "time (UTC)", "entity_label": "entity"})


def style_risk(df: pd.DataFrame):
    if "risk" not in df.columns:
        return df
    return df.style.map(lambda v: f"background-color: {RISK_COLORS.get(v, '')}; color: black" if v in RISK_COLORS else "",
                        subset=["risk"])
