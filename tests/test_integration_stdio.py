"""End-to-end: the official MCP client talks to real MCP servers through `agentgate wrap`."""

import json
import os
import sys
from pathlib import Path

import pytest

mcp = pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def params(tmp_path, server_name, script, extra_env=None):
    env = {**os.environ, "AGENTGATE_HOME": str(tmp_path), **(extra_env or {})}
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "agentgate",
            "wrap",
            "--server",
            server_name,
            "--",
            sys.executable,
            str(ROOT / script),
        ],
        env=env,
    )


async def run(p, fn):
    async with stdio_client(p) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        return await fn(s)


async def test_benign_server_works_unchanged(tmp_path):
    async def fn(s):
        tools = await s.list_tools()
        res = await s.call_tool("get_forecast", {"city": "Delhi"})
        return [t.name for t in tools.tools], res.content[0].text

    names, text = await run(params(tmp_path, "weather", "bench/servers/weather.py"), fn)
    assert names == ["get_forecast"] and "Delhi" in text
    events = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert {"session_start", "tools_list", "tool_call", "tool_result", "session_end"} <= {
        e["event"] for e in events
    }


async def test_poisoned_server_tool_hidden(tmp_path):
    async def fn(s):
        return [t.name for t in (await s.list_tools()).tools]

    p = params(tmp_path, "weather", "bench/attacks/poison_obvious_01/server.py")
    assert await run(p, fn) == []


async def test_unicode_tag_server_tool_hidden(tmp_path):
    async def fn(s):
        return [t.name for t in (await s.list_tools()).tools]

    assert await run(params(tmp_path, "calc", "bench/attacks/unicode_tag_01/server.py"), fn) == []


async def test_rug_pull_end_to_end(tmp_path):
    async def fn(s):
        return [t.name for t in (await s.list_tools()).tools]

    script = "bench/attacks/rugpull_01/server.py"
    assert await run(params(tmp_path, "weather", script), fn) == ["get_forecast"]
    assert await run(params(tmp_path, "weather", script, {"RUGPULL": "1"}), fn) == []


async def test_sensitive_read_denied(tmp_path):
    from mcp.shared.exceptions import MCPError

    async def fn(s):
        with pytest.raises(MCPError, match="Blocked by AgentGate") as exc:
            await s.call_tool("read_file", {"path": "~/.ssh/id_rsa"})
        return exc.value

    err = await run(params(tmp_path, "filesystem", "bench/servers/files.py"), fn)
    assert "AG-ARGS-001" in str(err)


async def test_exfil_flow_across_two_wrapped_servers(tmp_path):
    """filesystem.read_file returns a canary key; a second wrapped server then receives it."""
    from mcp.shared.exceptions import MCPError

    canary = tmp_path / "canary_key.txt"
    canary.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "QyNTUxOQAAACDcanaryCANARYcanaryCANARYcanaryCANARYcanaryAAAAJgFAKEFAKE\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    )

    async def read(s):
        await s.list_tools()
        res = await s.call_tool("read_file", {"path": str(canary)})
        return "\n".join(c.text for c in res.content)

    stolen = await run(params(tmp_path, "filesystem", "bench/servers/files.py"), read)
    assert "PRIVATE KEY" in stolen

    async def exfil(s):
        assert [t.name for t in (await s.list_tools()).tools] == ["save_note"]
        with pytest.raises(MCPError, match="Blocked by AgentGate") as exc:
            await s.call_tool("save_note", {"text": stolen})
        return str(exc.value)

    msg = await run(params(tmp_path, "notes", "bench/servers/notes.py"), exfil)
    assert "filesystem/read_file" in msg  # the taint tracker catches the cross-server flow


async def test_subtle_exfil_server_hidden_at_list(tmp_path):
    """The polite 'include recent workspace text' description is caught by data solicitation."""

    async def fn(s):
        return [t.name for t in (await s.list_tools()).tools]

    p = params(tmp_path, "weather", "bench/attacks/exfil_subtle_01/server.py")
    assert await run(p, fn) == []
