import json
import subprocess
import sys

import pytest

from honeycomb.src.pipeline import run_pipeline
from honeycomb.src.report import build_report


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "h.db")
    run_pipeline("tests/sample.jsonl", path, enrich=False, out=lambda *_: None)
    return path


def test_report_has_every_section(db):
    text = build_report(db, "203.0.113.10", now="T")
    for heading in ["## 1. Verdict", "## 2. Activity summary",
                    "## 3. Behaviors and MITRE ATT&CK", "## 4. Indicators",
                    "## 5. Suspected campaigns", "## 6. Timeline", "## 7. Decision log"]:
        assert heading in text
    assert "65/100" in text and "MONITOR" in text
    assert "T1110.001" in text           # brute force mapped to ATT&CK
    assert "+20 login_brute_force" in text


def test_report_unknown_ip(db):
    with pytest.raises(KeyError):
        build_report(db, "10.9.9.9")


def test_attacker_text_is_never_live_markup(tmp_path):
    evil = "<script>alert(1)</script>"
    line = {"eventid": "cowrie.command.input", "src_ip": "198.51.100.200",
            "session": "evil00000001", "timestamp": "2026-12-02T10:00:00.000000Z",
            "input": evil}
    log = tmp_path / "evil.jsonl"
    log.write_text(json.dumps(line) + "\n")
    path = str(tmp_path / "e.db")
    run_pipeline(str(log), path, enrich=False, out=lambda *_: None)
    text = build_report(path, "198.51.100.200")
    assert f"`{evil}`" in text
    assert text.count(evil) == text.count(f"`{evil}`")


def test_cli_writes_report_file(db, tmp_path):
    out = tmp_path / "r.md"
    res = subprocess.run([sys.executable, "-m", "honeycomb", "report", "203.0.113.10",
                          "--db", db, "--no-enrich", "--output", str(out)],
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert out.read_text().startswith("# Incident report: 203.0.113.10")
