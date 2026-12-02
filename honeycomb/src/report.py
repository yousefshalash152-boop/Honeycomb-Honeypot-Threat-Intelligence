"""Step 10 - incident report for one IP: `python -m honeycomb report <IP>`.

Everything comes from the database (events, sessions, campaigns, decisions,
intel cache) plus the same scoring the pipeline uses, so every line in the
report can be traced back to a stored row. Attacker-controlled text
(usernames, passwords, commands, URLs) is only ever written inside code
spans/blocks, never as live Markdown or HTML.
"""
import json
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone

from honeycomb.src.behavior import RULES, detect_behaviors, ip_brute_force
from honeycomb.src.pipeline import score_database


def _code(text):
    """Inline code span that survives backticks inside attacker text."""
    text = "" if text is None else str(text).replace("\n", " ")
    fence = "``" if "`" in text else "`"
    return f"{fence} {text} {fence}" if fence == "``" else f"`{text}`"


def _rows(conn, sql, args=()):
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    except sqlite3.OperationalError:  # table not created yet
        return []
    finally:
        conn.row_factory = None


def _intel(conn, indicator):
    out = {}
    for r in _rows(conn, "SELECT source, response, queried_at FROM intel_cache "
                         "WHERE indicator = ?", (indicator,)):
        try:
            out[r["source"]] = (json.loads(r["response"]), r["queried_at"])
        except (TypeError, ValueError):
            out[r["source"]] = ({"status": "unknown"}, r["queried_at"])
    return out


def build_report(db_path, ip, enrich=False, now=None):
    """Return the Markdown incident report for one IP (raises KeyError if unseen)."""
    scored = {r["ip"]: r for r in score_database(db_path, enrich=enrich)}
    if ip not in scored:
        raise KeyError(f"{ip} was never seen in this database")
    result = scored[ip]

    conn = sqlite3.connect(db_path)
    try:
        events = _rows(conn, "SELECT * FROM events WHERE src_ip = ? "
                             "ORDER BY ts_utc, event_id", (ip,))
        sessions = defaultdict(list)
        for e in events:
            if e.get("session_id"):
                sessions[e["session_id"]].append(e)
        hits = []
        for sid, evs in sessions.items():
            hits.extend(detect_behaviors(evs, session_id=sid))
        spread = ip_brute_force(sessions).get(ip)
        if spread and not any(h["rule_id"] == "B01" for h in hits):
            group, tech, tactic = RULES["B01"]
            hits.append({"session_id": "(all sessions)", "rule_id": "B01",
                         "behavior": group, "technique_id": tech,
                         "tactic": tactic, "evidence": spread, "event_id": None})
        campaigns = _rows(conn, """
            SELECT c.campaign_id, c.rule, c.confidence, c.reason,
                   COUNT(DISTINCT cs2.src_ip) AS n_ips,
                   COUNT(DISTINCT cs2.session_id) AS n_sessions
            FROM campaigns c
            JOIN campaign_sessions cs  ON cs.campaign_id = c.campaign_id AND cs.src_ip = ?
            JOIN campaign_sessions cs2 ON cs2.campaign_id = c.campaign_id
            GROUP BY c.campaign_id ORDER BY c.campaign_id""", (ip,))
        decisions = _rows(conn, "SELECT * FROM decisions WHERE ip = ? "
                                "ORDER BY decided_at", (ip,))
        ip_intel = _intel(conn, ip)
        hashes = sorted({e["sha256"].strip().lower() for e in events if e.get("sha256")})
        hash_intel = {h: _intel(conn, h) for h in hashes}
    finally:
        conn.close()

    created = now or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    first = events[0]["ts_utc"] if events else "-"
    last = events[-1]["ts_utc"] if events else "-"
    failed = sum(e["event_type"] == "cowrie.login.failed" for e in events)
    success = sum(e["event_type"] == "cowrie.login.success" for e in events)
    commands = [e for e in events if e.get("command")]
    urls = sorted({e["url"] for e in events if e.get("url")})

    L = [f"# Incident report: {ip}", "",
         f"Generated {created} from `{db_path}` by `python -m honeycomb report`.", "",
         "## 1. Verdict", "",
         "| Score | Recommendation | Whitelisted | Human decision |",
         "| --- | --- | --- | --- |"]
    if decisions:
        d = decisions[-1]
        human = f"{d['action']} by {_code(d['approved_by'])} at {d['decided_at']} ({d['block_result']})"
    else:
        human = "none yet (needs `honeycomb approve`)"
    L.append(f"| {result['score']}/100 | {result['action']} | "
             f"{'yes' if result['whitelisted'] else 'no'} | {human} |")
    L += ["", "Score reasons (each type of evidence counts once):", ""]
    L += [f"- +{e['points']} {e['reason']}" for e in result["evidence"]] or ["- no evidence"]

    L += ["", "## 2. Activity summary", "",
          "| First seen (UTC) | Last seen (UTC) | Sessions | Events | Failed logins | Successful logins | Commands |",
          "| --- | --- | --- | --- | --- | --- | --- |",
          f"| {first} | {last} | {len(sessions)} | {len(events)} | {failed} | {success} | {len(commands)} |"]

    L += ["", "## 3. Behaviors and MITRE ATT&CK", ""]
    if hits:
        L += ["| Session | Rule | Behavior | Technique | Tactic | Evidence |",
              "| --- | --- | --- | --- | --- | --- |"]
        for h in sorted(hits, key=lambda h: (h["session_id"], h["rule_id"])):
            L.append(f"| {_code(h['session_id'])} | {h['rule_id']} | {h['behavior']} | "
                     f"{h['technique_id']} | {h['tactic']} | {_code(h['evidence'])} |")
    else:
        L.append("No behavior rule fired.")

    L += ["", "## 4. Indicators and threat intelligence", ""]
    abuse = ip_intel.get("abuseipdb")
    if abuse:
        data, when = abuse
        L.append(f"- AbuseIPDB for {ip}: confidence "
                 f"{data.get('abuse_confidence_score', data.get('abuseConfidenceScore', 'unknown'))}"
                 f" (cached {when})")
    else:
        L.append(f"- AbuseIPDB for {ip}: not queried (run without `--no-enrich`)")
    for u in urls:
        L.append(f"- URL {_code(u)}")
    for h in hashes:
        vt = hash_intel[h].get("virustotal")
        verdict = (f"VirusTotal malicious={vt[0].get('malicious', 'unknown')}"
                   if vt else "VirusTotal: not queried")
        L.append(f"- SHA-256 {_code(h)} - {verdict}")
    if not urls and not hashes:
        L.append("- No URLs or file hashes from this IP.")

    L += ["", "## 5. Suspected campaigns", ""]
    if campaigns:
        for c in campaigns:
            L.append(f"- {_code(c['campaign_id'])} rule {c['rule']}, confidence "
                     f"{c['confidence']}: {c['n_sessions']} sessions from {c['n_ips']} IPs. "
                     f"{c['reason']}")
    else:
        L.append("Not part of any suspected campaign.")

    L += ["", "## 6. Timeline", "",
          "| Time (UTC) | Session | Event | Detail |", "| --- | --- | --- | --- |"]
    for e in events:
        etype = e["event_type"].replace("cowrie.", "")
        detail = (e.get("command") or e.get("url")
                  or (f"{e.get('username')}/{e.get('password')}" if e.get("username") else ""))
        L.append(f"| {e['ts_utc']} | {_code(e.get('session_id') or '-')} | {etype} | "
                 f"{_code(detail) if detail else ''} |")

    L += ["", "## 7. Decision log", ""]
    if decisions:
        L += ["| When (UTC) | Action | Approved by | Reason | Score | Block result |",
              "| --- | --- | --- | --- | --- | --- |"]
        for d in decisions:
            L.append(f"| {d['decided_at']} | {d['action']} | {_code(d['approved_by'])} | "
                     f"{_code(d['reason'])} | {d['score']} | {d['block_result']} |")
    else:
        L.append("No decision recorded yet.")
    L.append("")
    return "\n".join(L)
