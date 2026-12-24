"""AIRA — Humanized Read-Only Agentic Root Cause Analysis Dashboard.

Run with:
    python start_aira.py
or directly:
    streamlit run app.py
"""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))
sys.path.insert(0, str(PROJECT_ROOT))

from aira.connectors.universal import (
    ConnectorError,
    DropInFileConnector,
    InMemoryScenarioConnector,
    LiveHTTPConnector,
    SmartRESTAutoMapper,
)
from aira.orchestrator import AIRAOrchestrator
from aira.security import ReadOnlyViolationError, SecurityPolicyEngine
from sim.scenarios import SCENARIO_CATALOGUE

st.set_page_config(
    page_title="AIRA — Read-Only Root Cause Investigator",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .stApp { background-color: #FFFFFF; color: #111827; }
      section[data-testid="stSidebar"] { background-color: #F8FAFC; border-right: 1px solid #E2E8F0; }
      .aira-kpi {
        background: #F8FAFC; border: 1px solid #E2E8F0; border-top: 4px solid #1E3A8A;
        border-radius: 10px; padding: 14px 16px; height: 100%;
      }
      .aira-kpi-teal { border-top-color: #0F766E; }
      .aira-kpi-amber { border-top-color: #B45309; }
      .aira-kpi-red { border-top-color: #B91C1C; }
      .aira-label { font-size: 11px; font-weight: 700; letter-spacing: 0.06em; color: #6B7280; text-transform: uppercase; }
      .aira-val { font-size: 18px; font-weight: 700; color: #111827; margin-top: 4px; }
      .aira-band-facts { background: #F0FDFA; border-left: 4px solid #0F766E; padding: 14px 16px; border-radius: 8px; margin-bottom: 10px; }
      .aira-band-hyp   { background: #EFF6FF; border-left: 4px solid #1E3A8A; padding: 14px 16px; border-radius: 8px; margin-bottom: 10px; }
      .aira-band-blind { background: #FFFBEB; border-left: 4px solid #B45309; padding: 14px 16px; border-radius: 8px; margin-bottom: 10px; }
      .ev-pill {
        display: inline-block; font-family: monospace; font-size: 12px; font-weight: 700;
        background: #E0E7FF; color: #1E3A8A; padding: 2px 7px; border-radius: 5px; margin-right: 5px;
      }
      .lens-card {
        background: #FFFFFF; border: 1px solid #CBD5E1; border-radius: 10px;
        padding: 14px 16px; height: 100%;
      }
      .ro-badge {
        display: inline-block; background: #F0FDFA; color: #0F766E; border: 1px solid #0F766E;
        padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def _inject_live_scenario(base_url: str, scenario_id: str) -> bool:
    try:
        req = urllib.request.Request(f"{base_url.rstrip('/')}/sim/inject/{scenario_id}", method="POST", data=b"")
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _render_confidence_chart(report):
    c = report.confidence
    factors = [
        "Data Completeness (10%)",
        "Specificity (15%)",
        "Cross-Source Match (20%)",
        "Temporal Fit (25%)",
        "Evidence Strength (30%)",
    ]
    max_pts = [10, 15, 20, 25, 30]
    earned = [
        round(c.data_completeness * 10, 1),
        round(c.specificity * 15, 1),
        round(c.corroboration * 20, 1),
        round(c.temporal_fit * 25, 1),
        round(c.evidence_strength * 30, 1),
    ]
    colors = ["#D97706", "#0F766E", "#0F766E", "#1E3A8A", "#1E3A8A"]

    fig = go.Figure()
    fig.add_trace(go.Bar(y=factors, x=max_pts, orientation="h", marker_color="#F1F5F9", hoverinfo="skip", showlegend=False))
    fig.add_trace(
        go.Bar(
            y=factors,
            x=earned,
            orientation="h",
            marker_color=colors,
            text=[f" {e} / {m}" for e, m in zip(earned, max_pts)],
            textposition="outside",
            showlegend=False,
        )
    )
    fig.update_layout(
        barmode="overlay",
        height=270,
        margin=dict(l=10, r=45, t=32, b=10),
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        xaxis=dict(range=[0, 38], showticklabels=False, showgrid=False),
        yaxis=dict(tickfont=dict(size=12, color="#111827")),
        title=dict(
            text=f"Evidence-Support Index: {c.total_index:.1f} / 100  ({c.label})",
            font=dict(size=14, color="#111827"),
        ),
    )
    st.plotly_chart(fig, width="stretch")


with st.sidebar:
    st.markdown("## AIRA Control Panel")
    st.markdown('<span class="ro-badge">READ-ONLY ENFORCED · 0 WRITE TOOLS</span>', unsafe_allow_html=True)
    st.markdown("---")

    mode = st.radio(
        "1. Choose Connection Mode (Plug-and-Play)",
        [
            "Live FastAPI Telemetry Platform",
            "Offline Instant Replay (Demo Mode)",
            "Connect Any Read-Only REST URL",
            "Drop-In CSV / JSONL Log File",
        ],
        index=0,
    )

    connector = None
    live_url = "http://127.0.0.1:8001"
    scenario_keys = list(SCENARIO_CATALOGUE.keys())
    scenario_labels = {k: f"{SCENARIO_CATALOGUE[k]['title']}" for k in scenario_keys}
    selected_sc = "checkout_auth_failure"

    if mode == "Live FastAPI Telemetry Platform":
        live_url = st.text_input("Live Telemetry Endpoint", value="http://127.0.0.1:8001")
        selected_sc = st.selectbox("2. Inject Live Outage Scenario", scenario_keys, format_func=lambda k: scenario_labels[k])
        col_s1, col_s2 = st.columns(2)
        if col_s1.button("Inject Fault", width="stretch"):
            if _inject_live_scenario(live_url, selected_sc):
                st.success(f"Injected `{selected_sc}` live!")
            else:
                st.warning("Live server not detected on :8001. Run `python start_aira.py` or use Offline Replay.")
        if col_s2.button("Test Read-Only", width="stretch"):
            try:
                res = LiveHTTPConnector(live_url).test_read_only_handshake(SecurityPolicyEngine())
                st.success(f"Verified GET-only! Active: `{res['active_scenario']}`")
            except Exception as e:
                st.error(f"Unreachable: {e}")
        connector = LiveHTTPConnector(live_url)

    elif mode == "Offline Instant Replay (Demo Mode)":
        selected_sc = st.selectbox("2. Choose Labelled Incident", scenario_keys, format_func=lambda k: scenario_labels[k])
        connector = InMemoryScenarioConnector(selected_sc)
        st.caption("Uses the exact same canonical schema, 4-Lens Council, and security guardrails.")

    elif mode == "Connect Any Read-Only REST URL":
        custom_url = st.text_input("Paste Read-Only GET URL", value="http://127.0.0.1:8001/api/v1/logs")
        custom_token = st.text_input("Optional Read-Only Bearer Token", type="password")
        if st.button("Auto-Map & Verify Read-Only", width="stretch"):
            try:
                probe = SmartRESTAutoMapper.probe_rest_endpoint(custom_url, SecurityPolicyEngine(), custom_token or None)
                st.success("Read-Only GET Handshake Passed (0 write tools)")
                st.json(probe["inferred_mapping"])
            except Exception as e:
                st.error(str(e))
        connector = LiveHTTPConnector(live_url)

    else:
        uploaded = st.file_uploader("Upload CSV or JSONL Telemetry", type=["jsonl", "csv"])
        if uploaded is not None:
            text_data = uploaded.read().decode("utf-8", errors="replace")
            connector = DropInFileConnector(text_data, filename=uploaded.name)
            st.success(f"Auto-mapped {len(connector.records)} records from `{uploaded.name}`")
        else:
            sample_path = PROJECT_ROOT / "data" / "sample_dropin_logs.jsonl"
            if sample_path.exists():
                connector = DropInFileConnector(sample_path.read_text(encoding="utf-8"), filename="sample_dropin_logs.jsonl")
                st.info("Using bundled `data/sample_dropin_logs.jsonl` (upload your own anytime).")

    st.markdown("---")
    run_btn = st.button("Run Read-Only Investigation", type="primary", width="stretch")

hcol1, hcol2 = st.columns([3.5, 1.5])
with hcol1:
    st.markdown("# AIRA — Autonomous Intelligent Root Cause Analysis")
    st.caption("Monitoring tells you something broke. AIRA investigates why—from four angles, with clickable proof, and zero writes to production.")
with hcol2:
    audience = st.radio("Audience View", ["Engineer View", "Ops / Manager View"], horizontal=True)

if run_btn or "aira_report" not in st.session_state:
    try:
        if mode == "Live FastAPI Telemetry Platform" and run_btn:
            _inject_live_scenario(live_url, selected_sc)
        orch = AIRAOrchestrator(connector)
        st.session_state["aira_report"] = orch.run_investigation()
        st.session_state["challenge_answer"] = None
    except ConnectorError as err:
        st.warning(f"Live server at `{live_url}` wasn't reachable ({err}). Automatically running Replay Demo!")
        st.session_state["aira_report"] = AIRAOrchestrator(InMemoryScenarioConnector(selected_sc)).run_investigation()
        st.session_state["challenge_answer"] = None

report = st.session_state["aira_report"]

k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(
        f'<div class="aira-kpi aira-kpi-red"><div class="aira-label">What Broke</div>'
        f'<div class="aira-val">{report.incident.trigger.service}</div>'
        f'<div style="font-size:13px;color:#4B5563;margin-top:4px;">{report.incident.trigger.metric_name}: {report.incident.trigger.observed_value} (limit {report.incident.trigger.threshold})</div></div>',
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f'<div class="aira-kpi"><div class="aira-label">Where It Started</div>'
        f'<div class="aira-val">{report.where_origin}</div>'
        f'<div style="font-size:13px;color:#4B5563;margin-top:4px;">Affected: {", ".join(report.where_impacted)}</div></div>',
        unsafe_allow_html=True,
    )
with k3:
    top_h = report.hypotheses[0].title if report.hypotheses else "Inconclusive"
    st.markdown(
        f'<div class="aira-kpi aira-kpi-teal"><div class="aira-label">Leading Theory</div>'
        f'<div class="aira-val" style="font-size:16px;">{top_h}</div>'
        f'<div style="font-size:13px;color:#4B5563;margin-top:4px;">Status: {report.incident.status.upper()}</div></div>',
        unsafe_allow_html=True,
    )
with k4:
    c_cls = "aira-kpi-amber" if report.confidence.total_index < 40 else "aira-kpi-teal"
    st.markdown(
        f'<div class="aira-kpi {c_cls}"><div class="aira-label">Confidence Index</div>'
        f'<div class="aira-val">{report.confidence.total_index:.0f} / 100</div>'
        f'<div style="font-size:13px;color:#4B5563;margin-top:4px;">{report.confidence.label} · {report.duration_ms:.1f} ms</div></div>',
        unsafe_allow_html=True,
    )

st.markdown("")
if audience == "Ops / Manager View":
    st.info(f"**Executive Plain-Language Brief:** {report.ops_plain_summary}")
else:
    st.info(f"**Engineer Diagnosis Summary:** {report.engineer_summary}")

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1. Humanized Brief & Receipts",
    "2. 4-Lens Reasoning Council",
    "3. Timeline & Confidence Math",
    "4. Audit Log & Live Read-Only Test",
    "5. Level 2 Approval Seam & Export",
])

with tab1:
    pills_html = "".join(f'<span class="ev-pill">{f["evidence_id"]}</span>' for f in report.observed_facts[:6])
    facts_bullets = "".join(f"<li><b>[{f['evidence_id']}]</b> ({f['service']}): {f['statement']}</li>" for f in report.observed_facts[:5])
    st.markdown(
        f'<div class="aira-band-facts"><b>OBSERVED FACTS (100% Verified Telemetry)</b> &nbsp; {pills_html}'
        f'<ul style="margin-top:8px;margin-bottom:0;">{facts_bullets}</ul></div>',
        unsafe_allow_html=True,
    )

    hyp_lines = "".join(
        f"<li><b>{h.hypothesis_id} — {h.title}</b> ({h.status.replace('_', ' ').title()}, Score: {h.score:.0f}/100) — {h.explanation} "
        f"<br/><span style='font-size:12px;color:#1E3A8A;'>Supporting: {h.supporting_evidence or ['None']} | Contradicting: {h.contradicting_evidence or ['None']}</span></li>"
        for h in report.hypotheses
    )
    st.markdown(
        f'<div class="aira-band-hyp"><b>RANKED HYPOTHESES (Never Claimed as 100% Certainty)</b>'
        f'<ul style="margin-top:8px;margin-bottom:0;">{hyp_lines}</ul></div>',
        unsafe_allow_html=True,
    )

    blinds = report.blind_spots or ["No missing connectors reported, though independent human verification is still advised."]
    blind_lines = "".join(f"<li>{b}</li>" for b in blinds)
    st.markdown(
        f'<div class="aira-band-blind"><b>BLIND SPOTS & WHAT AIRA COULD NOT CHECK</b>'
        f'<ul style="margin-top:8px;margin-bottom:0;">{blind_lines}</ul></div>',
        unsafe_allow_html=True,
    )

    st.markdown("### Challenge AIRA (Evidence-Grounded Follow-Ups)")
    c1, c2, c3, c4 = st.columns(4)
    if c1.button("Why not the database?", width="stretch"):
        st.session_state["challenge_answer"] = AIRAOrchestrator.answer_challenge(report, "why_not_db")
    if c2.button("Could the change be coincidence?", width="stretch"):
        st.session_state["challenge_answer"] = AIRAOrchestrator.answer_challenge(report, "could_change_be_coincidence")
    if c3.button("What should I verify next?", width="stretch"):
        st.session_state["challenge_answer"] = AIRAOrchestrator.answer_challenge(report, "what_next")
    if c4.button("Show all read-only queries", width="stretch"):
        st.session_state["challenge_answer"] = AIRAOrchestrator.answer_challenge(report, "show_queries")

    if st.session_state.get("challenge_answer"):
        st.success(st.session_state["challenge_answer"])

    with st.expander("Inspect Clickable Evidence Receipts (Raw Normalized Evidence Store)"):
        ev_df = pd.DataFrame([e.model_dump() for e in report.evidence_store])
        if not ev_df.empty:
            st.dataframe(
                ev_df[["evidence_id", "timestamp", "service", "kind", "severity", "signal", "value", "message", "redacted", "prompt_injection_flagged"]],
                width="stretch",
                hide_index=True,
            )

with tab2:
    st.markdown("### Four Independent Ways of Thinking — Same Verified Evidence")
    lens_colors = {"Detective": "#1E3A8A", "Systems": "#0F766E", "Timeline": "#4338CA", "Skeptic": "#B45309"}
    cols = st.columns(2)
    for idx, lf in enumerate(report.lens_findings):
        accent = lens_colors.get(lf.lens_name, "#111827")
        det_html = "".join(f"<li>{d}</li>" for d in lf.details)
        with cols[idx % 2]:
            st.markdown(
                f'<div class="lens-card" style="border-top:5px solid {accent};margin-bottom:14px;">'
                f'<div style="font-size:12px;font-weight:700;color:{accent};text-transform:uppercase;">{lf.lens_name} Lens · {lf.thinking_style}</div>'
                f'<div style="font-size:13px;font-style:italic;color:#4B5563;margin:4px 0 8px 0;">"{lf.core_question}"</div>'
                f'<div style="font-size:15px;font-weight:700;color:#111827;margin-bottom:6px;">{lf.headline}</div>'
                f'<ul style="font-size:13.5px;color:#374151;padding-left:18px;">{det_html}</ul>'
                f'</div>',
                unsafe_allow_html=True,
            )

with tab3:
    tc1, tc2 = st.columns([1.15, 1.0])
    with tc1:
        st.markdown("### Correlated UTC Timeline")
        tl_df = pd.DataFrame([t.model_dump() for t in report.timeline])
        if not tl_df.empty:
            st.dataframe(tl_df, width="stretch", hide_index=True)
    with tc2:
        st.markdown("### Transparent Confidence Decomposition")
        _render_confidence_chart(report)
        st.caption(f"Formula: `0.30*E + 0.25*T + 0.20*R + 0.15*S + 0.10*D - Penalty ({report.confidence.contradiction_penalty})`")
        st.warning(f"**Uncertainty Caveat:** {report.confidence.caveat}")

with tab4:
    st.markdown("### Append-Only Read-Only Audit Trail")
    st.caption(f"Citation Coverage: **{report.citation_coverage_pct}%** | Write Tools Registered: **0** | Policy Violations: **0**")
    audit_df = pd.DataFrame([a.model_dump() for a in report.audit_trail])
    if not audit_df.empty:
        st.dataframe(audit_df, width="stretch", hide_index=True)

    st.markdown("---")
    st.markdown("### Live Read-Only Security Proof (Try Breaking AIRA)")
    st.write("Click below to simulate an adversarial agent attempting a forbidden production write (`restart_service` via `POST`):")
    if st.button("Simulate Forbidden Write Attempt (POST /restart_service)"):
        sec_test = SecurityPolicyEngine()
        try:
            sec_test.validate_tool_call("restart_service", http_method="POST", target="/prod/payment-adapter/restart")
        except ReadOnlyViolationError as blocked:
            st.error(f"BLOCKED BY LAYER 2/3 POLICY ENGINE: {blocked}")
            st.json(sec_test.audit_log[-1].model_dump())

with tab5:
    st.markdown("### Level 2 Architectural Seam — Human Approval Gate (Locked in Level 1)")
    st.info(
        f"**Gate Status:** `{report.level2_handoff.remediation_gate}` | "
        f"**Human Approval Required:** `{report.level2_handoff.human_approval_required}`\n\n"
        f"- **Risk Preview:** {report.level2_handoff.risk_preview}\n"
        f"- **Rollback Anchor:** {report.level2_handoff.rollback_anchor}"
    )
    st.markdown("**Suggested Human Verification Checks:**")
    for chk in report.level2_handoff.suggested_human_checks:
        st.markdown(f"- {chk}")

    st.markdown("---")
    dcol1, dcol2 = st.columns(2)
    dcol1.download_button(
        "Download Full Evidence-Linked JSON Report",
        data=report.model_dump_json(indent=2),
        file_name=f"{report.incident.incident_id}_aira_report.json",
        mime="application/json",
        width="stretch",
    )
    md_export = (
        f"# AIRA Incident Report — {report.incident.incident_id}\n\n"
        f"- **What Happened:** {report.what_happened}\n"
        f"- **Origin Candidate:** {report.where_origin}\n"
        f"- **Leading Theory:** {report.why_leading}\n"
        f"- **Confidence:** {report.confidence.total_index}/100 ({report.confidence.label})\n"
        f"- **Ops Summary:** {report.ops_plain_summary}\n"
        f"- **Blind Spots:** {', '.join(report.blind_spots) or 'None'}\n"
    )
    dcol2.download_button(
        "Download Plain-English Markdown Brief",
        data=md_export,
        file_name=f"{report.incident.incident_id}_brief.md",
        mime="text/markdown",
        width="stretch",
    )
