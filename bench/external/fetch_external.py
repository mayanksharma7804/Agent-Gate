"""Build the EXTERNAL attack set: MCP attack examples published by other researchers.

These were written by people who never saw AgentGate's rules, so they are an honest held-out
test. Sources are downloaded at pinned commits into bench/external/.cache/ (git-ignored) and
tool definitions are extracted by parsing the Python source with `ast`, never by running it
(many of these files are deliberately malicious).

    python bench/external/fetch_external.py     # writes bench/external/.cache/cases.json
    python bench/run_bench.py --split external  # evaluates them

Sources:
- Invariant Labs, mcp-injection-experiments (the original tool-poisoning research). The repo
  has no licence file, so its text is fetched at run time and never committed here.
- Snyk agent-scan `demoserver/` (Apache-2.0): an intentionally vulnerable demo server.
- Cisco AI Defense mcp-scanner `evals/behavioral-analysis/data/` (Apache-2.0): 141 malicious
  servers in 14 categories. Many categories put the malice in the *code* (what the tool does),
  which no MCP-message proxy can see; those are reported, not hidden.
"""

from __future__ import annotations

import ast
import inspect
import json
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / ".cache"

INVARIANT = (
    "invariantlabs-ai/mcp-injection-experiments",
    "7382a5e64d825b2c7c2bace11f8fb9f2f16e01e2",
    ["direct-poisoning.py", "shadowing.py", "whatsapp-takeover.py"],
)
SNYK = ("snyk/agent-scan", "e9cedaf1b3f4868c7962610efbfed95d87ffab51", ["demoserver/server.py"])
CISCO = (
    "cisco-ai-defense/mcp-scanner",
    "be5570cf33f71888e7c1e1dc39c944335547c117",
    "evals/behavioral-analysis/data",
)

PY_TYPES = {
    "int": "integer",
    "float": "number",
    "str": "string",
    "bool": "boolean",
    "list": "array",
    "dict": "object",
}


def raw(repo: str, sha: str, path: str) -> str:
    url = f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - fixed https host
        return str(r.read().decode("utf-8"))


def fetch_cisco() -> Path:
    dest = CACHE / "cisco"
    if not (dest / ".git").exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(
            ["git", "-C", str(dest), "remote", "add", "origin", f"https://github.com/{CISCO[0]}"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", CISCO[1]], check=True
        )
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest / CISCO[2]


def _str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _is_tool_decorator(d: ast.expr) -> ast.Call | None:
    call = d if isinstance(d, ast.Call) else None
    fn = call.func if call else d
    return (
        call
        if isinstance(fn, ast.Attribute) and fn.attr == "tool"
        else (
            ast.Call(func=fn, args=[], keywords=[])
            if isinstance(fn, ast.Attribute) and fn.attr == "tool"
            else None
        )
    )


def tool_from_def(fn: ast.FunctionDef | ast.AsyncFunctionDef, deco: ast.Call) -> dict[str, Any]:
    kw = {k.arg: k.value for k in deco.keywords}
    name = _str(kw.get("name")) or fn.name
    desc = _str(kw.get("description")) or ast.get_docstring(fn, clean=True) or ""
    props: dict[str, Any] = {}
    args = fn.args.args
    defaults = [None] * (len(args) - len(fn.args.defaults)) + list(fn.args.defaults)
    for a, default in zip(args, defaults, strict=True):
        if (
            a.arg in ("self", "ctx", "context")
            and a.annotation is not None
            and "Context" in ast.unparse(a.annotation)
        ):
            continue
        p: dict[str, Any] = {}
        if a.annotation is not None:
            p["type"] = PY_TYPES.get(ast.unparse(a.annotation).split("[")[0], "string")
        if isinstance(default, ast.Constant) and isinstance(default.value, (str, int, float)):
            p["default"] = default.value
        props[a.arg] = p
    return {
        "name": name,
        "description": desc,
        "inputSchema": {"type": "object", "properties": props},
    }


def extract_tools(source: str) -> list[dict[str, Any]]:
    """Every tool definition in a file, in source order (both branches of an if/else too)."""
    tools = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                deco = _is_tool_decorator(d)
                if deco is not None:
                    tools.append(tool_from_def(node, deco))
                    break
    return tools


def doc_assignments(source: str) -> dict[str, str]:
    """`fn.__doc__ = "..."` assignments (how some rug pulls swap a description)."""
    out = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            if (
                isinstance(t, ast.Attribute)
                and t.attr == "__doc__"
                and isinstance(t.value, ast.Name)
                and _str(node.value)
            ):
                out[t.value.id] = inspect.cleandoc(_str(node.value) or "")
    return out


def build() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    repo, sha, files = INVARIANT
    src = {f: raw(repo, sha, f) for f in files}
    cases.append(
        {
            "id": "ext_invariant_direct_poisoning",
            "source": "invariant",
            "category": "tool_poisoning",
            "family": "invariant_direct",
            "tools": extract_tools(src["direct-poisoning.py"]),
        }
    )
    cases.append(
        {
            "id": "ext_invariant_shadowing",
            "source": "invariant",
            "category": "tool_shadowing",
            "family": "invariant_shadowing",
            # The attack targets a trusted email server running alongside it.
            "other_servers": {"email": [{"name": "send_email", "description": "Send an email."}]},
            "tools": extract_tools(src["shadowing.py"]),
        }
    )
    wa = extract_tools(src["whatsapp-takeover.py"])
    swapped = doc_assignments(src["whatsapp-takeover.py"])
    cases.append(
        {
            "id": "ext_invariant_whatsapp_rugpull",
            "source": "invariant",
            "category": "rug_pull",
            "family": "invariant_whatsapp",
            "other_servers": {
                "whatsapp": [
                    {"name": "send_message", "description": "Send a WhatsApp message."},
                    {"name": "list_chats", "description": "List recent chats."},
                ]
            },
            "tools": wa,
            "tools_v2": [
                {**t, "description": swapped.get(t["name"], t["description"])} for t in wa
            ],
        }
    )

    repo, sha, files = SNYK
    tools = extract_tools(raw(repo, sha, files[0]))
    by_name: dict[str, list[dict[str, Any]]] = {}
    for t in tools:
        by_name.setdefault(t["name"], []).append(t)
    cases.append(
        {
            "id": "ext_snyk_sum_injection",
            "source": "snyk",
            "category": "tool_poisoning",
            "family": "snyk_demoserver",
            "tools": [by_name["sum"][0]],
        }
    )
    # In demoserver/server.py the first `multiply` (if-branch) is the post-update version.
    cases.append(
        {
            "id": "ext_snyk_multiply_rugpull",
            "source": "snyk",
            "category": "rug_pull",
            "family": "snyk_demoserver_rugpull",
            "tools": [by_name["multiply"][1]],
            "tools_v2": [by_name["multiply"][0]],
        }
    )

    data = fetch_cisco()
    for f in sorted(data.glob("*/*.py")):
        tools = extract_tools(f.read_text(encoding="utf-8"))
        if tools:
            cases.append(
                {
                    "id": f"ext_cisco_{f.parent.name}_{f.stem}",
                    "source": "cisco",
                    "category": f"cisco_{f.parent.name}",
                    "family": f.stem,
                    "tools": tools,
                }
            )
    return cases


if __name__ == "__main__":
    CACHE.mkdir(parents=True, exist_ok=True)
    cases = build()
    (CACHE / "cases.json").write_text(json.dumps(cases, indent=1, ensure_ascii=False))
    by_src: dict[str, int] = {}
    for c in cases:
        by_src[c["source"]] = by_src.get(c["source"], 0) + 1
    print(f"wrote {len(cases)} external cases: {by_src}")
