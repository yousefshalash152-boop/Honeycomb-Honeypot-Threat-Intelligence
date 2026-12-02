"""Honeycomb SOC Dashboard (Stage 4) - Member 2 (Data Pipeline & Storage)

Professional Cybersecurity SOC Dashboard:
1. Overview (Attack Metrics & KPIs)
2. Attacker IP Details (Safe Plain-Text Command Inspection)
3. Campaigns & Correlation (C1-C3 Multi-source Attack Tracking)
"""
import json
import os
import sqlite3
import sys

import pandas as pd
import streamlit as st

# Configure Page
st.set_page_config(
    page_title="Honeycomb SOC Dashboard",
    page_icon="🍯",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Paths
APP_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(APP_DIR, ".."))
# Same database `python -m honeycomb run` writes to (override with HONEYCOMB_DB).
DEFAULT_DB_PATH = os.environ.get("HONEYCOMB_DB",
                                 os.path.join(PROJECT_ROOT, "data", "honeycomb.db"))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
SAMPLE_LOG_PATH = os.path.join(PROJECT_ROOT, "tests", "sample.jsonl")

# Helper: Database Connection
def get_db_connection(db_path=DEFAULT_DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

# Helper: Check if DB exists and has events
def is_db_ready(db_path=DEFAULT_DB_PATH):
    if not os.path.exists(db_path):
        return False
    try:
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='events'")
        table_exists = cur.fetchone() is not None
        if not table_exists:
            conn.close()
            return False
        cur.execute("SELECT count(*) FROM events")
        cnt = cur.fetchone()[0]
        conn.close()
        return cnt > 0
    except Exception:
        return False

# Helper: Seed DB with sample and scenario data
def seed_sample_data(db_path=DEFAULT_DB_PATH):
    import glob
    from honeycomb.src.storage.loader import load_file
    from honeycomb.src.campaigns_db import build_campaigns
    
    res = load_file(db_path, SAMPLE_LOG_PATH)
    scenarios = glob.glob(os.path.join(PROJECT_ROOT, "tests", "fixtures", "scenarios", "*.jsonl"))
    for s in scenarios:
        load_file(db_path, s)
        
    conn = get_db_connection(db_path)
    build_campaigns(conn)
    conn.close()
    return res

# Helper: scores + decisions (same scoring as the CLI, no API calls)
def _db_stamp(db_path=DEFAULT_DB_PATH):
    try:
        return os.path.getmtime(db_path)
    except OSError:
        return 0


@st.cache_data(show_spinner=False)
def load_scores(db_path, stamp):
    from honeycomb.src.pipeline import score_database
    os.chdir(PROJECT_ROOT)  # config/scoring.yaml is read relative to the repo
    return score_database(db_path, enrich=False)


def load_decisions(conn):
    try:
        return pd.read_sql_query(
            'SELECT decided_at AS "When (UTC)", ip AS "IP", action AS "Action", '
            'approved_by AS "Approved by", reason AS "Reason", score AS "Score", '
            'block_result AS "Block result" FROM decisions ORDER BY decided_at DESC', conn)
    except Exception:
        return pd.DataFrame()


# ==============================================================================
# SIDEBAR
# ==============================================================================
with st.sidebar:
    st.markdown("## 🍯 **Honeycomb SOC**")
    st.caption("Threat Intelligence & Honeypot Monitoring")
    st.markdown("---")

    page = st.radio(
        "Navigation",
        [
            "📊 Overview",
            "🎯 Attacker IP Details",
            "🌐 Campaigns & Correlation",
        ],
        index=0,
    )

    st.markdown("---")
    st.markdown("### ⚙️ Database Status")
    db_ready = is_db_ready()

    if db_ready:
        st.success("🟢 Connected & Healthy")
        conn = get_db_connection()
        total_ev = conn.execute("SELECT count(*) FROM events").fetchone()[0]
        total_ips = conn.execute("SELECT count(DISTINCT src_ip) FROM events").fetchone()[0]
        conn.close()
        st.metric("Total Events", f"{total_ev:,}")
        st.metric("Unique Attacker IPs", f"{total_ips:,}")
    else:
        st.warning("🟡 Database Not Initialized")
        if st.button("📥 Load Sample & Scenario Data"):
            with st.spinner("Ingesting logs and extracting correlations..."):
                res = seed_sample_data()
                st.success(f"Loaded {res['inserted']} events successfully!")
                st.rerun()

    if st.button("🔄 Refresh data"):
        load_scores.clear()
        st.rerun()
    st.caption(f"DB: {DEFAULT_DB_PATH}")

# Ensure DB has data before rendering pages
if not is_db_ready():
    st.info("👋 Welcome to Honeycomb SOC Dashboard!\n\nPlease click **'Load Sample & Scenario Data'** in the sidebar to populate the database.")
    st.stop()

# ==============================================================================
# PAGE 1: OVERVIEW
# ==============================================================================
if page == "📊 Overview":
    st.title("📊 Honeypot Attack Overview & KPIs")
    st.markdown("Real-time telemetry and metrics captured from Cowrie Honeypot traps.")

    conn = get_db_connection()

    # KPI Metrics Row
    total_events = conn.execute("SELECT count(*) FROM events").fetchone()[0]
    unique_ips = conn.execute("SELECT count(DISTINCT src_ip) FROM events").fetchone()[0]
    total_sessions = conn.execute("SELECT count(*) FROM sessions").fetchone()[0]
    failed_logins = conn.execute("SELECT count(*) FROM events WHERE event_type = 'cowrie.login.failed'").fetchone()[0]
    success_logins = conn.execute("SELECT count(*) FROM events WHERE event_type = 'cowrie.login.success'").fetchone()[0]

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("🎯 Total Ingested Events", f"{total_events:,}")
    with col2:
        st.metric("🌐 Unique Attacker IPs", f"{unique_ips:,}")
    with col3:
        st.metric("🚪 Attacker Sessions", f"{total_sessions:,}")
    with col4:
        st.metric("🔑 Auth Attempts", f"{failed_logins} Failed / {success_logins} Success")

    st.markdown("---")

    # Risk ranking: the system's recommendation for every IP
    st.subheader("🚨 Risk Ranking (Score out of 100)")
    st.caption("Score from config/scoring.yaml. 70+ = block candidate (needs analyst approval), 40-69 = monitor.")
    scores = load_scores(DEFAULT_DB_PATH, _db_stamp())
    dec = load_decisions(conn)
    last_block = {}
    if not dec.empty:
        for _, d in dec.iloc[::-1].iterrows():
            last_block[d["IP"]] = f'{d["Action"]} ({d["Block result"]})'
    df_risk = pd.DataFrame([{
        "IP": r["ip"], "Score": r["score"], "Recommendation": r["action"],
        "Reasons": "; ".join(f'+{e["points"]} {e["reason"]}' for e in r["evidence"]),
        "Analyst decision": last_block.get(r["ip"], "-"),
    } for r in scores[:15]])
    st.dataframe(df_risk, use_container_width=True, hide_index=True)
    if not dec.empty:
        st.markdown("**Analyst decisions (approve log):**")
        st.dataframe(dec, use_container_width=True, hide_index=True)

    st.markdown("---")

    # Charts Row
    c_left, c_right = st.columns([1, 1])

    with c_left:
        st.subheader("🔥 Top 10 Attacking IP Addresses")
        df_top_ips = pd.read_sql_query("""
            SELECT src_ip as "IP Address", count(*) as "Event Count"
            FROM events
            GROUP BY src_ip
            ORDER BY "Event Count" DESC
            LIMIT 10
        """, conn)
        st.bar_chart(df_top_ips.set_index("IP Address"))

    with c_right:
        st.subheader("📈 Event Types Distribution")
        df_types = pd.read_sql_query("""
            SELECT event_type as "Event Type", count(*) as "Occurrences"
            FROM events
            GROUP BY event_type
            ORDER BY "Occurrences" DESC
        """, conn)
        st.dataframe(df_types, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.subheader("🕵️ Targeted Credentials (Brute Force Analysis)")
    col_u, col_p = st.columns(2)
    with col_u:
        st.markdown("**Top Targeted Usernames:**")
        df_users = pd.read_sql_query("""
            SELECT username as "Username", count(*) as "Attempts"
            FROM events
            WHERE username IS NOT NULL AND username != ''
            GROUP BY username
            ORDER BY "Attempts" DESC
            LIMIT 5
        """, conn)
        st.table(df_users)
    with col_p:
        st.markdown("**Top Targeted Passwords:**")
        df_pw = pd.read_sql_query("""
            SELECT password as "Password", count(*) as "Attempts"
            FROM events
            WHERE password IS NOT NULL AND password != ''
            GROUP BY password
            ORDER BY "Attempts" DESC
            LIMIT 5
        """, conn)
        st.table(df_pw)

    conn.close()

# ==============================================================================
# PAGE 2: ATTACKER IP DETAILS
# ==============================================================================
elif page == "🎯 Attacker IP Details":
    st.title("🎯 Attacker IP Deep Dive & Forensics")
    st.markdown("Detailed forensic investigation of individual attacker IPs and executed payloads.")

    conn = get_db_connection()
    scores = load_scores(DEFAULT_DB_PATH, _db_stamp())
    score_of = {r["ip"]: r for r in scores}
    ips_list = [r["ip"] for r in scores]  # most dangerous first

    selected_ip = st.selectbox("🔍 Select Attacker IP to Investigate:", ips_list)

    if selected_ip:
        # IP Summary
        ip_stats = conn.execute("""
            SELECT 
                MIN(ts_utc) as first_seen,
                MAX(ts_utc) as last_seen,
                COUNT(*) as total_events,
                COUNT(DISTINCT session_id) as total_sessions
            FROM events
            WHERE src_ip = ?
        """, (selected_ip,)).fetchone()

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("First Seen (UTC)", ip_stats["first_seen"][:19].replace("T", " ") if ip_stats["first_seen"] else "N/A")
        c2.metric("Last Seen (UTC)", ip_stats["last_seen"][:19].replace("T", " ") if ip_stats["last_seen"] else "N/A")
        c3.metric("Total Events", ip_stats["total_events"])
        c4.metric("Active Sessions", ip_stats["total_sessions"])

        st.markdown("---")

        # Verdict: score, reasons, analyst decision, report
        st.subheader("⚖️ Verdict")
        r = score_of.get(selected_ip)
        if r:
            v1, v2 = st.columns([1, 3])
            v1.metric("Score", f'{r["score"]}/100')
            v1.metric("Recommendation", r["action"])
            with v2:
                st.markdown("**Why (each evidence type counts once):**")
                st.dataframe(pd.DataFrame([{"Points": f'+{e["points"]}', "Evidence": e["reason"]}
                                           for e in r["evidence"]]),
                             use_container_width=True, hide_index=True)
        dec = load_decisions(conn)
        dec_ip = dec[dec["IP"] == selected_ip] if not dec.empty else dec
        if dec_ip.empty:
            st.info("No analyst decision yet. Approve with: "
                    "python -m honeycomb approve <IP> --by NAME --reason TEXT")
        else:
            st.markdown("**Analyst decisions:**")
            st.dataframe(dec_ip, use_container_width=True, hide_index=True)
        from honeycomb.src.report import build_report
        report_md = build_report(DEFAULT_DB_PATH, selected_ip, enrich=False)
        st.download_button("📄 Download incident report (Markdown)", report_md,
                           file_name=f"report_{selected_ip}.md", mime="text/markdown")

        st.markdown("---")

        # Commands Executed (Plain text requirement from plan)
        st.subheader("💻 Executed Shell Commands")
        st.caption("🛡️ Security Policy: Attacker input is rendered strictly as plain text to eliminate XSS risks.")

        commands = conn.execute("""
            SELECT ts_utc, session_id, command
            FROM events
            WHERE src_ip = ? AND command IS NOT NULL AND command != ''
            ORDER BY ts_utc ASC
        """, (selected_ip,)).fetchall()

        if commands:
            for row in commands:
                ts = row["ts_utc"][:19].replace("T", " ")
                sid = row["session_id"] or "Unknown"
                st.markdown(f"**⏰ `{ts}` | Session: `{sid}`**")
                # Plain text display as required by project specification
                st.code(row["command"], language="bash")
        else:
            st.info("No shell commands were executed by this IP (reconnaissance or credential brute force only).")

        st.markdown("---")

        # Credentials tried by this IP
        st.subheader("🔑 Credentials Tried by This Attacker")
        df_creds = pd.read_sql_query("""
            SELECT ts_utc as "Timestamp (UTC)", username as "Username", password as "Password", event_type as "Result"
            FROM events
            WHERE src_ip = ? AND (username IS NOT NULL OR password IS NOT NULL)
            ORDER BY ts_utc ASC
        """, conn, params=(selected_ip,))
        st.dataframe(df_creds, use_container_width=True, hide_index=True)

    conn.close()

# ==============================================================================
# PAGE 3: CAMPAIGNS & CORRELATION
# ==============================================================================
elif page == "🌐 Campaigns & Correlation":
    st.title("🌐 Multi-Source Attack Campaigns & Correlation")
    st.markdown("Correlation engine linking sessions from different IPs based on shared artifacts (C1: File Hash, C2: Download URL, C3: Command Sequence).")

    conn = get_db_connection()

    # Check if campaigns table exists and has rows
    try:
        campaigns_count = conn.execute("SELECT count(*) FROM campaigns").fetchone()[0]
    except Exception:
        campaigns_count = 0

    if campaigns_count == 0:
        st.warning("No campaigns correlated yet in the database.")
        if st.button("⚡ Run Correlation Engine"):
            from honeycomb.src.campaigns_db import build_campaigns
            found = build_campaigns(conn)
            st.success(f"Detected and indexed {found} coordinated campaigns!")
            st.rerun()
    else:
        campaigns = conn.execute("SELECT * FROM campaigns").fetchall()
        st.success(f"Identified **{len(campaigns)}** active multi-session attack campaign(s).")

        for camp in campaigns:
            cid = camp["campaign_id"]
            rule = camp["rule"]
            conf = camp["confidence"]
            evidence = camp["evidence"]
            reason = camp["reason"]

            with st.expander(f"🚩 Campaign ID: `{cid}` — Rule: **{rule}** | Confidence: **{conf.upper()}**", expanded=True):
                st.markdown("**Reason / Description:**")
                st.text(reason)
                st.markdown("**Digital Evidence Artifact:**")
                st.code(evidence)  # may contain attacker text: never render as markdown

                # Show IPs and sessions involved
                df_sessions = pd.read_sql_query("""
                    SELECT session_id as "Session ID", src_ip as "Attacker IP"
                    FROM campaign_sessions
                    WHERE campaign_id = ?
                """, conn, params=(cid,))
                st.markdown("**Correlated Sessions and Originating IPs:**")
                st.dataframe(df_sessions, use_container_width=True, hide_index=True)

    conn.close()
