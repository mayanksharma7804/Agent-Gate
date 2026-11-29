import json

from typer.testing import CliRunner

from agentgate.cli import app
from agentgate.install import is_wrapped, wrap_config

DOC = {
    "mcpServers": {
        "filesystem": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/p"],
        },
        "remote": {"url": "https://mcp.example.com/mcp"},
        "done": {"command": "agentgate", "args": ["wrap", "--server", "done", "--", "uvx", "x"]},
    }
}


def test_wrap_config_only_wraps_unwrapped_stdio_servers():
    new, wrapped = wrap_config(DOC, "claude-desktop")
    assert wrapped == ["filesystem"]
    fs = new["mcpServers"]["filesystem"]
    assert fs["command"] == "agentgate" and fs["args"][:6] == [
        "wrap",
        "--server",
        "filesystem",
        "--client",
        "claude-desktop",
        "--",
    ]
    assert fs["args"][6:] == ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/p"]
    assert new["mcpServers"]["remote"] == DOC["mcpServers"]["remote"]
    assert (
        is_wrapped(new["mcpServers"]["done"])
        and DOC["mcpServers"]["filesystem"]["command"] == "npx"
    )


def test_install_cli_dry_run_then_apply(tmp_path):
    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps(DOC))
    runner = CliRunner()
    dry = runner.invoke(app, ["install", "--client", "claude-desktop", "--config", str(cfg)])
    assert dry.exit_code == 0 and json.loads(cfg.read_text()) == DOC  # unchanged
    res = runner.invoke(
        app, ["install", "--client", "claude-desktop", "--config", str(cfg), "--apply"]
    )
    assert res.exit_code == 0
    assert json.loads(cfg.read_text())["mcpServers"]["filesystem"]["command"] == "agentgate"
    assert json.loads((tmp_path / "claude_desktop_config.json.bak").read_text()) == DOC
    again = runner.invoke(app, ["install", "--client", "claude-desktop", "--config", str(cfg)])
    assert again.exit_code == 0 and "Nothing to do" in again.output
