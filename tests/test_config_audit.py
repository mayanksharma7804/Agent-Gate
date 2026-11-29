import json

from typer.testing import CliRunner

from agentgate.cli import app
from agentgate.config_audit import audit_file, to_sarif

CONFIG = {
    "mcpServers": {
        "filesystem": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        },
        "github": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github@1.2.0"],
            "env": {"GITHUB_TOKEN": "ghp_" + "a" * 36},
        },
        "safe": {
            "command": "agentgate",
            "args": ["wrap", "--server", "safe", "--", "uvx", "mcp-server-time==0.6.2"],
            "env": {"API_KEY": "${API_KEY}"},
        },
        "remote": {"url": "http://mcp.example.com/mcp"},
    }
}


def rules_for(findings, server):
    return {f.rule for f in findings if f.server == server}


def test_audit_rules(tmp_path):
    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps(CONFIG))
    fs = audit_file(cfg)
    assert {"AG-CFG-002", "AG-CFG-003", "AG-CFG-005"} <= rules_for(fs, "filesystem")
    assert "AG-CFG-001" in rules_for(fs, "github") and "AG-CFG-002" not in rules_for(fs, "github")
    assert rules_for(fs, "safe") == set()
    assert rules_for(fs, "remote") == {"AG-CFG-004"}
    assert "a" * 36 not in json.dumps(to_sarif(fs))  # secret redacted


def test_vscode_servers_key(tmp_path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"servers": {"x": {"command": "npx", "args": ["-y", "pkg"]}}}))
    assert "AG-CFG-002" in rules_for(audit_file(cfg), "x")


def test_cli_sarif(tmp_path):
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps(CONFIG))
    out = tmp_path / "r.sarif"
    res = CliRunner().invoke(app, ["scan-config", str(cfg), "--sarif", str(out)])
    assert res.exit_code == 1  # high findings present
    sarif = json.loads(out.read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


def test_claude_code_project_scoped_servers(tmp_path):
    cfg = tmp_path / ".claude.json"
    cfg.write_text(
        json.dumps(
            {
                "projects": {
                    "/home/me/app": {
                        "mcpServers": {
                            "db": {
                                "command": "npx",
                                "args": ["-y", "some-db-mcp"],
                                "env": {"DB_PASSWORD": "hunter2-very-secret"},
                            }
                        }
                    }
                }
            }
        )
    )
    fs = audit_file(cfg)
    assert {"AG-CFG-001", "AG-CFG-002"} <= {f.rule for f in fs}
    assert all("[/home/me/app]" in f.server for f in fs)
