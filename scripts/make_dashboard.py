#!/usr/bin/env python3
"""Render the SOC dashboard (scripts/dashboard.html) from the live database.

    python scripts/make_dashboard.py                 # -> dashboard_live.html
    python scripts/make_dashboard.py --db data/honeycomb.db --out dashboard_live.html

It scores every IP in the database, ranks them, and injects the numbers into
the dashboard template as `window.DASHBOARD_DATA`, so the same page the demo
panel links to always shows the current state. The control panel (demo_gui.py)
calls this after every action, so pressing a button updates the dashboard.

Nothing here is hard-coded about one attacker: run a second attack from another
IP and it shows up ranked next to the first, with its own score.
"""
import argparse
import collections
import html
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, ROOT)

PAL = {"crit": "#f43f5e", "high": "#fb923c", "med": "#fbbf24", "low": "#34d399",
       "accent": "#38bdf8", "accent2": "#7c5cff"}

EV_DESC = {
    "login_brute_force": "Repeated failed logins",
    "login_success": "Successful login with guessed creds",
    "recon_commands": "System & account enumeration",
    "file_download": "Malicious payload fetched",
    "persistence_attempt": "SSH key / backdoor implant",
    "bad_ip_reputation": "Known-bad IP reputation",
    "malicious_file_hash": "Known-malicious file hash",
    "campaign": "Part of a coordinated campaign",
}


def sev_class(score):
    return "crit" if score >= 90 else "high" if score >= 70 else "med" if score >= 40 else "low"


def _rows(conn, sql, args=()):
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    except sqlite3.OperationalError:
        return []


def build_data(db_path):
    from honeycomb.src.pipeline import score_database
    from honeycomb.src.behavior import detect_behaviors

    scored = sorted(score_database(db_path, enrich=False),
                    key=lambda r: r["score"], reverse=True)
    if not scored:
        return {"empty": True}

    conn = sqlite3.connect(db_path)
    all_events = _rows(conn, "SELECT * FROM events ORDER BY ts_utc, event_id")
    decisions = _rows(conn, "SELECT * FROM decisions ORDER BY decided_at")
    conn.close()

    by_ip = collections.defaultdict(list)
    for e in all_events:
        if e.get("src_ip"):
            by_ip[e["src_ip"]].append(e)
    blocked_ips = {d["ip"] for d in decisions if d.get("block_result") == "blocked"}

    top = scored[0]
    ip = top["ip"]
    score = int(round(top["score"]))
    tev = by_ip.get(ip, [])

    # ---- per-IP behaviors / MITRE for the top attacker ----
    sess = collections.defaultdict(list)
    for e in tev:
        if e.get("session_id"):
            sess[e["session_id"]].append(e)
    hits = []
    for sid, evs in sess.items():
        hits.extend(detect_behaviors(evs, session_id=sid))
    techs = {}
    for h in hits:
        techs[h["technique_id"]] = (h.get("behavior", ""), h.get("tactic", ""))
    mitre = [[t, (b or t).replace("_", " ").title(), (tac or "").title()]
             for t, (b, tac) in sorted(techs.items())]
    behav = [[(b or t).replace("_", " ").title(), t, (tac or "").title()]
             for t, (b, tac) in sorted(techs.items())]

    # ---- evidence ----
    ev = []
    for e in top.get("evidence", []):
        name = e["reason"].split(":")[0].strip()
        ev.append([name, EV_DESC.get(name, ""), int(e["points"])])

    # ---- kill chain from techniques present ----
    present = set(techs)
    def has(prefixes):
        return any(any(t.startswith(p) for p in prefixes) for t in present)
    chain = []
    if has(("T1110", "T1078")):
        chain.append(["Access", "Brute-force + login", "credentials guessed and accepted", PAL["high"]])
    if has(("T1082", "T1083", "T1087", "T1033")):
        chain.append(["Discovery", "Recon commands", "host and account enumeration", PAL["med"]])
    if has(("T1105",)):
        chain.append(["Collection", "Tool transfer", "payload downloaded to the host", PAL["crit"]])
    if has(("T1098", "T1136", "T1543", "T1053")):
        chain.append(["Persistence", "Backdoor implant", "SSH key / account added", PAL["accent2"]])
    verdict = "blocked" if ip in blocked_ips else ("scored " + str(score))
    chain.append(["Response", "Blocked" if ip in blocked_ips else "Scored",
                  ("scored %d -> approved -> dropped" % score) if ip in blocked_ips
                  else ("scored %d -> %s" % (score, "block" if score >= 70 else "monitor")),
                  PAL["low"]])

    # ---- IOCs ----
    creds = next(("%s / %s" % (e.get("username"), e.get("password"))
                  for e in tev if e.get("event_type") == "cowrie.login.success"), None)
    urls = sorted({e["url"] for e in tev if e.get("url")})
    ioc = [["Source IP", ip]]
    if creds:
        ioc.append(["Credentials", creds + "  (accepted)"])
    for u in urls:
        ioc.append(["Payload URL", u])
    if any("authorized_keys" in (e.get("command") or "") for e in tev):
        ioc.append(["Persistence", "~/.ssh/authorized_keys modified"])

    # ---- event log (real rows) ----
    short = {"cowrie.session.connect": "session.connect", "cowrie.login.failed": "login.failed",
             "cowrie.login.success": "login.success", "cowrie.command.input": "command",
             "cowrie.command.failed": "command", "cowrie.session.file_download": "file.download",
             "cowrie.session.closed": "session.closed"}
    logs = []
    for e in tev:
        et = short.get(e.get("event_type"), (e.get("event_type") or "").replace("cowrie.", ""))
        detail = (e.get("command") or e.get("url")
                  or ("%s / %s" % (e.get("username"), e.get("password")) if e.get("username") else ""))
        t = (e.get("ts_utc") or "")[11:19]
        logs.append([t, (e.get("session_id") or "-")[:8], et, detail, ""])
    logs = logs[:40]

    # ---- detections table: one row per ranked IP ----
    tech_of = {}
    for r in scored:
        rev = by_ip.get(r["ip"], [])
        rs = collections.defaultdict(list)
        for e in rev:
            if e.get("session_id"):
                rs[e["session_id"]].append(e)
        th = []
        for sid, evs in rs.items():
            th.extend(detect_behaviors(evs, session_id=sid))
        tech_of[r["ip"]] = sorted({h["technique_id"] for h in th})
    dets = []
    for i, r in enumerate(scored, 1):
        sc = int(round(r["score"]))
        st = "Blocked" if r["ip"] in blocked_ips else ("Monitor" if sc >= 70 else "Allowed")
        label = ("Full kill-chain intrusion" if len(tech_of[r["ip"]]) >= 4
                 else "SSH intrusion attempt" if tech_of[r["ip"]] else "Probe")
        dets.append(["%02d" % i, label, sev_class(sc),
                     " · ".join(tech_of[r["ip"]][:3]) or "-", st, r["ip"]])

    # ---- KPIs + threat chips ----
    buckets = collections.Counter(sev_class(int(round(r["score"]))) for r in scored)
    kpis = [
        {"lab": "Events captured", "val": str(len(all_events)), "sub": "in the database", "col": PAL["accent"]},
        {"lab": "Attacker IPs", "val": str(len(scored)), "sub": (ip if len(scored) == 1 else "ranked by risk"), "col": PAL["accent2"]},
        {"lab": "Detections", "val": str(len(mitre)), "sub": "techniques on top IP", "col": PAL["high"]},
        {"lab": "Blocked IPs", "val": str(len(blocked_ips)), "sub": "reversible · 7 days", "col": PAL["crit"]},
        {"lab": "Top threat score", "val": str(score), "sub": "of 100 · " + ("block" if score >= 70 else "monitor"), "col": PAL["med"]},
    ]
    threat = [["All", len(scored), PAL["accent"]], ["Critical", buckets["crit"], PAL["crit"]],
              ["High", buckets["high"], PAL["high"]], ["Medium", buckets["med"], PAL["med"]],
              ["Low", buckets["low"], PAL["low"]]]
    sev = [["Critical", buckets["crit"], PAL["crit"]], ["High", buckets["high"], PAL["high"]],
           ["Medium", buckets["med"], PAL["med"]], ["Low", buckets["low"], PAL["low"]]]

    rfail = sum(1 for e in tev if e.get("event_type") == "cowrie.login.failed")
    rok = sum(1 for e in tev if e.get("event_type") == "cowrie.login.success")
    rcmd = sum(1 for e in tev if e.get("event_type") in ("cowrie.command.input", "cowrie.command.failed"))
    rdl = sum(1 for e in tev if e.get("event_type") == "cowrie.session.file_download")
    last = next((d for d in reversed(decisions) if d.get("ip") == ip), None)

    # ---- threat-intel reputation (shows the enrichment feature honestly) ----
    rep = ("Flagged malicious · threat intel" if any(e[0] == "bad_ip_reputation" for e in ev)
           else "Internal lab IP · no public record")

    # ---- verdict + decision log (real numbers, so every tab agrees) ----
    is_blocked = ip in blocked_ips
    recommendation = "Block candidate" if score >= 70 else ("Monitor" if score >= 40 else "Logged")
    outcome = ("Blocked · 7-day reversible" if is_blocked
               else "Scored %d · %s" % (score, "awaiting review" if score >= 70 else "observing"))
    # Build a decision log straight from the stored decisions table when it has rows;
    # otherwise synthesize one from the score so the tab is never empty.
    declog = []
    for d in decisions:
        if d.get("ip") and d.get("ip") != ip:
            continue
        when = (d.get("decided_at") or "")[11:19] or "-"
        br = (d.get("block_result") or "").lower()
        if br == "blocked":
            declog.append([when, "Firewall block", "ipset + iptables", "block", "blocked · 7d"])
        elif br in ("unblocked", "removed"):
            declog.append([when, "Rollback (unblock)", "one command", "allow", "unblocked"])
        elif br:
            declog.append([when, "Decision", "pipeline", "allow", br])
    if not declog:
        declog = [["-", "Detected & scored", "pipeline",
                   "block" if score >= 70 else "allow",
                   "%d · %s" % (score, recommendation.lower())]]
        if is_blocked:
            declog += [["-", "Human approval", "analyst review", "block", "approved"],
                       ["-", "Firewall block", "ipset + iptables", "block", "blocked · 7d"]]

    return {
        "ip": ip, "score": score, "events": len(tev),
        "sessions": len({e.get("session_id") for e in tev if e.get("session_id")}),
        "creds": creds or "-",
        "rfail": rfail, "rok": rok, "rcmd": rcmd, "rdl": rdl,
        "recommendation": recommendation, "outcome": outcome, "declog": declog,
        "rep": rep, "total_events": len(all_events), "attackers": len(scored),
        "blocked": is_blocked,
        "gmeta": ("Threshold 70 · <b style='color:var(--fg)'>human-approved</b>"
                  if ip in blocked_ips else "Threshold 70 · awaiting review"),
        "kpis": kpis, "threat": threat, "sev": sev, "dets": dets,
        "chain": chain, "mitre": mitre, "behav": behav, "ev": ev, "ioc": ioc, "logs": logs,
    }


def render(db_path, template):
    data = build_data(db_path)
    if data.get("empty"):           # no data yet: keep the template's reference view
        return template
    blob = json.dumps(data)
    tag = "<script>window.DASHBOARD_DATA=%s;</script>\n" % blob
    return template.replace('<div class="wrap">', tag + '<div class="wrap">', 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.environ.get("HONEYCOMB_DB", "data/honeycomb.db"))
    ap.add_argument("--template", default=os.path.join(HERE, "dashboard.html"))
    ap.add_argument("--out", default="dashboard_live.html")
    a = ap.parse_args()
    os.chdir(ROOT)
    with open(a.template, encoding="utf-8") as f:
        template = f.read()
    out = render(a.db, template)
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(out)
    print("wrote", a.out, "from", a.db)


if __name__ == "__main__":
    main()
