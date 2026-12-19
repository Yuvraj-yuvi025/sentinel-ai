import time
from pathlib import Path
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.ai_agent import ThreatAgent
from src.config import APP_TITLE, FEATURE_LABELS, SAMPLE_CSV_PATH, SEVERITY_COLORS
from src.database import SentinelDB
from src.ml_engine import AnomalyEngine
from src.simulator import EventSimulator, generate_sample_csv

st.set_page_config(page_title=APP_TITLE, page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
    .stApp { background: radial-gradient(circle at top right, #10203a 0%, #070b14 55%); color: #e5edf8; }
    .soc-header {
        padding: 1rem 1.25rem; border-radius: 12px;
        background: linear-gradient(90deg, rgba(15,23,42,0.95), rgba(30,41,59,0.85));
        border: 1px solid rgba(56,189,248,0.28); margin-bottom: 1rem;
    }
    .soc-banner {
        padding: 0.7rem 1rem; border-radius: 10px;
        background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.45);
        color: #fecaca; margin-bottom: 1rem; font-size: 0.92rem;
    }
    .kpi-card {
        background: rgba(15,23,42,0.86); border: 1px solid rgba(148,163,184,0.2);
        border-radius: 12px; padding: 0.85rem 1rem; min-height: 108px;
    }
    .kpi-label { font-size: 0.72rem; letter-spacing: 0.08em; color: #94a3b8; text-transform: uppercase; }
    .kpi-value { font-size: 1.7rem; font-weight: 700; color: #f8fafc; line-height: 1.15; margin-top: 0.2rem; }
    .kpi-sub { font-size: 0.78rem; color: #64748b; margin-top: 0.2rem; }
    .intel-card {
        background: rgba(15,23,42,0.9); border: 1px solid rgba(56,189,248,0.22);
        border-radius: 12px; padding: 1rem 1.15rem; margin-bottom: 0.85rem;
    }
    .badge { display:inline-block; padding:0.2rem 0.55rem; border-radius:999px; font-size:0.75rem; font-weight:700; color:#fff; }
    div[data-testid="stMetricValue"] { font-size: 1.4rem; }
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def get_services():
    db = SentinelDB()
    engine = AnomalyEngine()
    sim = EventSimulator()
    if not Path(SAMPLE_CSV_PATH).exists():
        generate_sample_csv(SAMPLE_CSV_PATH, rows=120)
    if db.count_events() == 0:
        sample_df = pd.read_csv(SAMPLE_CSV_PATH)
        engine.fit_baseline(sample_df)
        engine.save()
        scored = engine.score_dataframe(sample_df, origin="LOCAL_SAMPLE")
        agent = ThreatAgent()
        db.insert_events([agent.analyze(e, use_gemini=False) for e in scored])
    elif not engine.load():
        df = db.fetch_events_df(limit=400)
        engine.fit_baseline(df if len(df) >= 25 else pd.read_csv(SAMPLE_CSV_PATH))
        engine.save()
    return db, engine, sim

db, engine, sim = get_services()
st.session_state.setdefault("streaming", False)
st.session_state.setdefault("last_sync", time.strftime("%H:%M:%S"))
st.session_state.setdefault("contained_events", set())

with st.sidebar:
    st.markdown("## 🛡️ SENTINEL AI")
    st.caption("Local SOC • Isolation Forest + XAI")
    c1, c2 = st.columns(2)
    if c1.button("▶ Start", use_container_width=True, type="primary"):
        st.session_state.streaming = True
    if c2.button("⏹ Stop", use_container_width=True):
        st.session_state.streaming = False

    refresh_sec = st.slider("Refresh (sec)", 2, 15, 5)
    anom_rate = st.slider("Simulated Anomaly Rate", 0.05, 0.80, 0.25, 0.05)
    if st.button("⚡ Generate 5 Simulated Events", use_container_width=True):
        agent = ThreatAgent(st.session_state.get("gemini_key", ""))
        batch = [sim.generate_event(force_anomaly=(i == 0), anomaly_rate=anom_rate) for i in range(5)]
        scored = engine.score_dataframe(pd.DataFrame(batch), origin="SIMULATED")
        db.insert_events([agent.analyze(e, use_gemini=st.session_state.get("use_gemini", False)) for e in scored])
        st.session_state.last_sync = time.strftime("%H:%M:%S")
        st.rerun()

    st.divider()
    st.markdown("### 🎯 Scenario Simulator")
    scenario = st.selectbox("Scenario", ["brute_force", "data_exfiltration", "privilege_escalation", "port_scan", "geo_anomaly_vpn", "api_abuse"],
                            format_func=lambda s: s.replace("_", " ").title())
    if st.button("🚨 Inject Simulated Alert", use_container_width=True):
        agent = ThreatAgent(st.session_state.get("gemini_key", ""))
        ev = sim.generate_event(scenario=scenario, force_anomaly=True)
        scored = engine.score_dataframe(pd.DataFrame([ev]), origin="SIMULATED")
        db.insert_events([agent.analyze(e, use_gemini=st.session_state.get("use_gemini", False)) for e in scored])
        st.session_state.last_sync = time.strftime("%H:%M:%S")
        st.rerun()

    st.divider()
    st.markdown("### 🧠 AI Engine (Gemini Optional)")
    st.text_input("Gemini API Key", type="password", key="gemini_key", placeholder="Optional (Offline XAI active)")
    st.toggle("Use Gemini on Anomalies", key="use_gemini", value=False)

    st.divider()
    r1, r2 = st.columns(2)
    if r1.button("🔁 Retrain ML", use_container_width=True):
        df_all = db.fetch_events_df(limit=1000)
        if len(df_all) >= 25:
            engine.fit_baseline(df_all)
            engine.save()
            st.toast("Isolation Forest retrained on local SQLite events.", icon="🧠")
    if r2.button("♻️ Reset", use_container_width=True):
        st.session_state.streaming = False
        st.session_state.contained_events.clear()
        db.reset_db()
        sample_df = pd.read_csv(SAMPLE_CSV_PATH)
        engine.fit_baseline(sample_df)
        engine.save()
        agent = ThreatAgent()
        db.insert_events([agent.analyze(e, use_gemini=False) for e in engine.score_dataframe(sample_df, origin="LOCAL_SAMPLE")])
        st.rerun()

if st.session_state.streaming:
    agent = ThreatAgent(st.session_state.get("gemini_key", ""))
    ev = sim.generate_event(anomaly_rate=anom_rate)
    scored = engine.score_dataframe(pd.DataFrame([ev]), origin="SIMULATED")
    db.insert_events([agent.analyze(e, use_gemini=st.session_state.get("use_gemini", False)) for e in scored])
    st.session_state.last_sync = time.strftime("%H:%M:%S")

df = db.fetch_events_df(limit=500)
stats = db.summary_stats()
mode_txt = "LIVE STREAM" if st.session_state.streaming else "STANDBY"

st.markdown(f"""
<div class="soc-header">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
    <div>
      <div style="font-size:1.35rem;font-weight:700;color:#f8fafc;">🛡️ SENTINEL AI — CYBERSECURITY SOC COMMAND</div>
      <div style="font-size:0.84rem;color:#94a3b8;">● {mode_txt} • Isolation Forest + Explainable AI • SQLite • Sync: {st.session_state.last_sync}</div>
    </div>
    <div style="font-size:0.8rem;color:#38bdf8;background:rgba(56,189,248,0.12);padding:0.35rem 0.7rem;border-radius:8px;border:1px solid rgba(56,189,248,0.3);">
      Local-First MVP • Opt-In Cloud AI
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

open_crit = df[(df["threat_level"] == "CRITICAL") & (df["triage_status"].isin(["OPEN", "INVESTIGATING"]))]
if not open_crit.empty:
    top_c = open_crit.iloc[0]
    st.markdown(f"""
    <div class="soc-banner">
      🚨 <b>CRITICAL ANOMALY ({len(open_crit)} OPEN):</b> <code>{top_c['event_uid']}</code> [{top_c['data_origin']}] —
      <b>{top_c['event_type']}</b> ({top_c['username']} @ {top_c['source_ip']}, Score {top_c['anomaly_score']:.1f}/100).
      Suspicious indicator requiring analyst verification.
    </div>
    """, unsafe_allow_html=True)

rate_pct = (stats["anomalies"] / stats["total"] * 100) if stats["total"] else 0.0
kpi_specs = [
    ("TOTAL EVENTS", f"{stats['total']:,}", f"Local {stats['local_events']} | Sim {stats['sim_events']}"),
    ("ANOMALIES", f"{stats['anomalies']:,}", f"{rate_pct:.1f}% flagged"),
    ("CRITICAL", f"{stats['critical']:,}", "Immediate review"),
    ("HIGH ALERTS", f"{stats['high']:,}", "Priority queue"),
    ("FAILED LOGINS", f"{stats['failed_logins']:,}", "Auth failures"),
    ("MEAN SCORE", f"{stats['mean_score']:.1f}", "Scale 0-100"),
]
for col, (lbl, val, sub) in zip(st.columns(6), kpi_specs):
    col.markdown(f'<div class="kpi-card"><div class="kpi-label">{lbl}</div><div class="kpi-value">{val}</div><div class="kpi-sub">{sub}</div></div>', unsafe_allow_html=True)

st.write("")
t1, t2, t3, t4 = st.tabs(["📊 Live SOC Overview", "🔍 Incident Investigation", "🗂️ Threat History", "📁 Local Log Upload"])

with t1:
    if df.empty:
        st.info("No events in SQLite yet.")
    else:
        g1, g2 = st.columns([1.65, 1])
        with g1:
            tl = df.iloc[::-1].reset_index(drop=True)
            tl["idx"] = tl.index
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=tl["idx"], y=tl["anomaly_score"], mode="lines+markers", name="Score",
                                     line=dict(color="#38bdf8", width=2), marker=dict(size=5, color="#60a5fa")))
            anom_tl = tl[tl["is_anomaly"] == 1]
            fig.add_trace(go.Scatter(x=anom_tl["idx"], y=anom_tl["anomaly_score"], mode="markers", name="Anomaly",
                                     marker=dict(size=9, color="#ef4444", line=dict(color="#fff", width=1))))
            fig.add_hline(y=60, line_dash="dash", line_color="#f59e0b", annotation_text="Threshold 60")
            fig.update_layout(title="Isolation Forest Anomaly Score Timeline", template="plotly_dark",
                              paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(15,23,42,0.55)",
                              height=330, margin=dict(l=10, r=10, t=42, b=10))
            st.plotly_chart(fig, use_container_width=True)
        with g2:
            sev_df = df["threat_level"].value_counts().reset_index()
            sev_df.columns = ["threat_level", "count"]
            fig2 = px.pie(sev_df, names="threat_level", values="count", hole=0.58, title="Severity Distribution",
                          color="threat_level", color_discrete_map=SEVERITY_COLORS)
            fig2.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", height=330, margin=dict(l=10, r=10, t=42, b=10))
            st.plotly_chart(fig2, use_container_width=True)

        b1, b2 = st.columns(2)
        with b1:
            ip_df = df[df["failed_attempts"] > 0].groupby("source_ip")["failed_attempts"].sum().nlargest(6).reset_index()
            fig3 = px.bar(ip_df.sort_values("failed_attempts"), x="failed_attempts", y="source_ip", orientation="h",
                          title="Top Source IPs by Failed Logins", color_discrete_sequence=["#ef4444"])
            fig3.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(15,23,42,0.55)", height=280)
            st.plotly_chart(fig3, use_container_width=True)
        with b2:
            cat_df = df.groupby(["event_type", "is_anomaly"]).size().reset_index(name="count")
            cat_df["label"] = cat_df["is_anomaly"].map({0: "Normal", 1: "Anomaly"})
            fig4 = px.bar(cat_df, x="event_type", y="count", color="label", barmode="group",
                          title="Events by Category (Normal vs. Anomaly)",
                          color_discrete_map={"Normal": "#3b82f6", "Anomaly": "#ef4444"})
            fig4.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(15,23,42,0.55)", height=280, xaxis_tickangle=-25)
            st.plotly_chart(fig4, use_container_width=True)

with t2:
    if df.empty:
        st.info("No events available.")
    else:
        f1, f2 = st.columns([1, 2.4])
        sev_pick = f1.selectbox("Filter Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        pool = df if sev_pick == "ALL" else df[df["threat_level"] == sev_pick]
        if pool.empty:
            pool = df
        options = pool["event_uid"].tolist()
        labels = {r["event_uid"]: f"{r['event_uid']} | {r['threat_level']} | {r['event_type']} | {r['anomaly_score']:.1f}" for _, r in pool.iterrows()}
        selected_uid = f2.selectbox("Select Event for XAI & Triage", options, format_func=lambda u: labels.get(u, u))
        ev = db.fetch_event_by_uid(selected_uid)

        badge_color = SEVERITY_COLORS.get(ev["threat_level"], "#64748b")
        contained_badge = " • <span style='color:#34d399;font-weight:700;'>CONTAINED (SIMULATED)</span>" if ev["event_uid"] in st.session_state.contained_events else ""
        st.markdown(f"""
        <div class="intel-card">
          <span class="badge" style="background:{badge_color};">{ev['threat_level']}</span>
          <b style="margin-left:0.5rem;font-size:1.05rem;">{ev['event_type']}</b>
          <span style="color:#94a3b8;margin-left:0.5rem;">• {ev['data_origin']} • Score {ev['anomaly_score']:.1f}/100 • Engine: {ev['ai_engine']}{contained_badge}</span>
          <p style="margin:0.65rem 0 0.4rem 0;color:#e2e8f0;">{ev['ai_explanation']}</p>
          <div style="font-size:0.84rem;color:#38bdf8;">MITRE Reference: {ev['mitre_reference']}</div>
        </div>
        """, unsafe_allow_html=True)

        c_left, c_right = st.columns([1.25, 1])
        with c_left:
            contribs = ev.get("feature_contributions", {})
            cdf = pd.DataFrame([{"Feature": FEATURE_LABELS.get(k, k), "Z-Score": float(v)} for k, v in contribs.items()])
            cdf["abs"] = cdf["Z-Score"].abs()
            cdf = cdf.sort_values("abs", ascending=True).tail(8)
            fig_xai = px.bar(cdf, x="Z-Score", y="Feature", orientation="h", title="Explainable AI: Z-Score Feature Deviations",
                             color="Z-Score", color_continuous_scale="RdBu_r", range_color=[-4, 4])
            fig_xai.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(15,23,42,0.55)", height=320)
            st.plotly_chart(fig_xai, use_container_width=True)
        with c_right:
            st.markdown("#### Recommended Defensive Actions")
            for i, act in enumerate(ev["recommended_actions"], 1):
                st.markdown(f"{i}. {act}")
            st.markdown("#### Analyst Triage & SQLite Persistence")
            statuses = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
            cur_idx = statuses.index(ev["triage_status"]) if ev["triage_status"] in statuses else 0
            new_status = st.selectbox("Status", statuses, index=cur_idx)
            notes = st.text_area("Analyst Notes", value=ev.get("analyst_notes") or "", height=88)
            b_save, b_ai = st.columns(2)
            if b_save.button("💾 Save Triage Decision", use_container_width=True, type="primary"):
                db.update_triage(ev["event_uid"], new_status, notes)
                st.toast("Saved triage decision to SQLite.", icon="💾")
                st.rerun()
            if b_ai.button("🤖 Re-Analyze with AI Agent", use_container_width=True):
                agent = ThreatAgent(st.session_state.get("gemini_key", ""))
                updated = agent.analyze(ev, use_gemini=st.session_state.get("use_gemini", False))
                db.update_ai_analysis(ev["event_uid"], updated["threat_level"], updated["ai_explanation"], updated["recommended_actions"], updated["ai_engine"])
                st.rerun()

            st.divider()
            st.markdown("#### 🛡️ SOAR Response & Reporting (Simulated)")
            contained = st.session_state.contained_events
            rc1, rc2 = st.columns(2)

            with rc1:
                if ev["event_uid"] in contained:
                    st.success(f"Host `{ev['dest_host']}` isolated & session for `{ev['username']}` revoked (Simulated).")
                else:
                    if st.button("🔒 Simulate Containment (Isolate Host)", use_container_width=True):
                        contained.add(ev["event_uid"])
                        st.toast(
                            f"Simulated containment executed: isolated {ev['dest_host']} & revoked token for {ev['username']}",
                            icon="🛡️",
                        )
                        st.rerun()

            with rc2:
                status_note = "CONTAINED (Simulated)" if ev["event_uid"] in contained else ev["triage_status"]
                actions_md = "\n".join(f"{i}. {a}" for i, a in enumerate(ev["recommended_actions"], 1))
                report_md = (
                    f"# SENTINEL AI Incident Report — {ev['event_uid']}\n"
                    f"- **Severity:** {ev['threat_level']} (Anomaly Score: {ev['anomaly_score']:.1f}/100)\n"
                    f"- **Data Origin / Status:** {ev['data_origin']} | {status_note}\n"
                    f"- **Activity:** `{ev['event_type']}` by `{ev['username']}` ({ev['source_ip']} -> {ev['dest_host']})\n"
                    f"- **MITRE ATT&CK Reference:** {ev['mitre_reference']}\n"
                    f"- **AI Engine:** {ev['ai_engine']}\n\n"
                    f"## AI Assessment\n{ev['ai_explanation']}\n\n"
                    f"## Recommended Defensive Actions\n{actions_md}\n\n"
                    f"## Analyst Notes\n{ev.get('analyst_notes') or 'None recorded.'}\n"
                )
                st.download_button(
                    "📄 Download Incident Report (.md)",
                    data=report_md,
                    file_name=f"{ev['event_uid']}_incident_report.md",
                    mime="text/markdown",
                    use_container_width=True,
                )

with t3:
    c_f1, c_f2, c_f3 = st.columns(3)
    f_orig = c_f1.selectbox("Origin", ["ALL", "LOCAL_SAMPLE", "LOCAL_LOG", "SIMULATED"])
    f_sev = c_f2.selectbox("Severity ", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    f_q = c_f3.text_input("Search user / IP / host", placeholder="e.g. admin_secops or 203.0.113")
    view_df = df.copy()
    if f_orig != "ALL":
        view_df = view_df[view_df["data_origin"] == f_orig]
    if f_sev != "ALL":
        view_df = view_df[view_df["threat_level"] == f_sev]
    if f_q.strip():
        q = f_q.strip().lower()
        view_df = view_df[view_df.apply(lambda r: q in f"{r['username']} {r['source_ip']} {r['dest_host']} {r['event_type']}".lower(), axis=1)]
    cols = ["timestamp", "event_uid", "data_origin", "event_type", "username", "source_ip", "dest_host", "anomaly_score", "threat_level", "triage_status"]
    st.dataframe(view_df[cols], use_container_width=True, hide_index=True, height=430)
    st.download_button("⬇️ Export Filtered CSV", view_df[cols].to_csv(index=False).encode("utf-8"), "sentinel_ai_events.csv", "text/csv")

with t4:
    st.markdown("Upload a local security log CSV to score with Isolation Forest, attach XAI explanations, and persist into SQLite.")
    uploaded = st.file_uploader("Choose CSV file", type=["csv"])
    with open(SAMPLE_CSV_PATH, "rb") as f:
        st.download_button("📄 Download Sample CSV Template", f.read(), "sample_security_logs.csv", "text/csv")
    if uploaded is not None:
        up_df = pd.read_csv(uploaded)
        st.dataframe(up_df.head(10), use_container_width=True, hide_index=True)
        if st.button("🚀 Score & Ingest Uploaded Logs", type="primary"):
            agent = ThreatAgent(st.session_state.get("gemini_key", ""))
            scored = engine.score_dataframe(up_df, origin="LOCAL_LOG")
            enriched = [agent.analyze(e, use_gemini=st.session_state.get("use_gemini", False)) for e in scored]
            db.insert_events(enriched)
            st.success(f"Ingested and scored {len(enriched)} events from {uploaded.name} into SQLite.")
            st.rerun()

if st.session_state.streaming:
    time.sleep(refresh_sec)
    st.rerun()