import subprocess
import sys
from pathlib import Path

from honeycomb.src.pipeline import run_pipeline

ROOT = Path(__file__).resolve().parents[1]
SCEN = ROOT / "tests" / "fixtures" / "scenarios"


def _all_scenarios(tmp_path):
    log = tmp_path / "all.jsonl"
    log.write_text("".join(f.read_text(encoding="utf-8")
                           for f in sorted(SCEN.glob("S*.jsonl"))), encoding="utf-8")
    return log


def test_pipeline_scores_the_labeled_scenarios(tmp_path):
    results = run_pipeline(str(_all_scenarios(tmp_path)), str(tmp_path / "t.db"),
                           enrich=False, out=lambda *_: None)
    by_ip = {r["ip"]: r for r in results}
    assert by_ip["203.0.113.10"]["score"] == 65    # S1: attack
    assert by_ip["198.51.100.7"]["score"] == 45    # S2: attack
    assert by_ip["198.51.100.200"]["score"] == 0   # S5: scanner, not an attack
    assert by_ip["192.0.2.150"]["score"] == 0      # S6: curious user, not an attack
    assert all(r["action"] != "BLOCK_CANDIDATE" for r in results)


def test_pipeline_twice_gives_the_same_scores(tmp_path):
    log, db = str(_all_scenarios(tmp_path)), str(tmp_path / "t.db")
    first = run_pipeline(log, db, enrich=False, out=lambda *_: None)
    second = run_pipeline(log, db, enrich=False, out=lambda *_: None)
    assert [(r["ip"], r["score"]) for r in first] == [(r["ip"], r["score"]) for r in second]


def test_every_score_comes_with_reasons(tmp_path):
    results = run_pipeline(str(_all_scenarios(tmp_path)), str(tmp_path / "t.db"),
                           enrich=False, out=lambda *_: None)
    for r in results:
        assert r["evidence"] or r["score"] == 0
        assert sum(e["points"] for e in r["evidence"]) == r["score"]


def test_cli_with_input_runs_the_real_steps(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "honeycomb", "run", "--input",
         str(_all_scenarios(tmp_path)), "--db", str(tmp_path / "c.db"), "--no-enrich"],
        capture_output=True, text=True, cwd=ROOT)
    assert result.returncode == 0
    assert "[8] score: 6 IPs" in result.stdout
    assert "[9] decide: use  python -m honeycomb approve" in result.stdout


def test_campaign_members_get_plus_10(tmp_path):
    """Scoring v2: S3 and S4 share a downloaded file, so both get +10."""
    results = run_pipeline(str(_all_scenarios(tmp_path)), str(tmp_path / "t.db"),
                           enrich=False, out=lambda *_: None)
    by_ip = {r["ip"]: r for r in results}
    for ip in ("192.0.2.21", "192.0.2.88"):
        assert by_ip[ip]["score"] == 55
        assert any(e["reason"].startswith("campaign_member") and e["points"] == 10
                   for e in by_ip[ip]["evidence"])
    assert by_ip["198.51.100.7"]["score"] == 45  # S2: no campaign, no bonus


def test_hydra_style_brute_force_scores_per_ip(tmp_path):
    import json as _json
    from honeycomb.src.pipeline import run_pipeline
    lines = []
    for s in range(4):  # 4 connections, 2 wrong passwords each, then a login + recon
        for k in range(2):
            lines.append({"eventid": "cowrie.login.failed", "src_ip": "198.51.100.66",
                          "session": f"hyd{s}", "username": "root", "password": f"p{s}{k}",
                          "timestamp": f"2026-12-02T10:00:{s*10+k:02d}.000000Z"})
    log = tmp_path / "hydra.jsonl"
    log.write_text("\n".join(_json.dumps(l) for l in lines) + "\n")
    res = run_pipeline(str(log), str(tmp_path / "h.db"), enrich=False, out=lambda *_: None)
    r = {x["ip"]: x for x in res}["198.51.100.66"]
    assert any("login_brute_force" in e["reason"] for e in r["evidence"])
