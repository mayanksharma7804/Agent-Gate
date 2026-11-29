import json

from typer.testing import CliRunner

from agentgate.cli import app
from agentgate.report import render

EVENTS = [
    {
        "ts": "2026-11-29T10:00:00.000Z",
        "event": "tool_manifest",
        "session": "s1",
        "server": "weather",
        "tool": "get_forecast",
        "decision": "deny",
        "rule": "AG-POISON-001",
        "findings": [{"id": "AG-POISON-001", "severity": "high", "owasp": "MCP03"}],
    },
    {
        "ts": "2026-11-29T10:00:01.000Z",
        "event": "tool_call",
        "session": "s1",
        "server": "fetch",
        "tool": "fetch",
        "decision": "allow",
    },
    {"ts": "2026-11-29T10:00:02.000Z", "event": "message", "session": "s1", "server": "fetch"},
]


def test_render_summarises_decisions_findings_and_sessions():
    md = render(EVENTS)
    assert "| weather | 0 | 0 | 1 |" in md and "| fetch | 1 | 0 | 0 |" in md
    assert "| AG-POISON-001 | MCP03 | 1 |" in md
    assert "### Session `s1`" in md and "get_forecast" in md


def test_report_cli(tmp_path, monkeypatch):
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in EVENTS) + "\nnot json\n")
    monkeypatch.setenv("AGENTGATE_AUDIT", str(log))
    out = tmp_path / "r.md"
    res = CliRunner().invoke(app, ["report", "-o", str(out)])
    assert res.exit_code == 0 and "Decisions by server" in out.read_text()
