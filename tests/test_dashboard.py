import json

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from honeycomb.src.pipeline import run_pipeline  # noqa: E402

EVIL = "<script>alert(1)</script>"


@pytest.fixture
def db(tmp_path, monkeypatch):
    log = tmp_path / "log.jsonl"
    lines = open("tests/sample.jsonl").read().rstrip("\n") + "\n" + json.dumps({
        "eventid": "cowrie.command.input", "src_ip": "203.0.113.10",
        "session": "a1b2c3d4e5f6", "timestamp": "2026-10-14T09:00:50.000000Z",
        "input": EVIL}) + "\n"
    log.write_text(lines)
    path = str(tmp_path / "h.db")
    run_pipeline(str(log), path, enrich=False, out=lambda *_: None)
    monkeypatch.setenv("HONEYCOMB_DB", path)
    return path


def run(page):
    at = AppTest.from_file("../dashboard/app.py", default_timeout=30)
    at.run()
    if page:
        at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, at.exception
    return at


def test_overview_shows_risk_ranking(db):
    at = run(None)
    ranking = at.dataframe[0].value
    assert list(ranking["IP"])[0] == "203.0.113.10"   # most dangerous first
    assert ranking.iloc[0]["Score"] == 65


def test_ip_page_shows_verdict_and_attacker_text_as_code(db):
    at = run("🎯 Attacker IP Details")
    assert any(m.value == "65/100" for m in at.metric)
    assert any(c.value == EVIL for c in at.code)
    assert all(EVIL not in m.value for m in at.markdown)


def test_campaigns_page_loads(db):
    run("🌐 Campaigns & Correlation")
