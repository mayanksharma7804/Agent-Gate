"""Capture real `tools/list` manifests from popular open-source MCP servers (benign corpus).

Each server is launched over stdio with dummy credentials (many servers list their tools
without valid keys) and its manifest is saved to bench/benign/<name>.json with the package
version. Run it in a disposable container: it executes third-party packages.

    python bench/collect_benign.py            # all
    python bench/collect_benign.py memory git # some
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

OUT = Path(__file__).resolve().parent / "benign"
TMP = Path(tempfile.mkdtemp(prefix="agentgate-benign-"))
DUMMY = "dummy-not-a-real-key-0000"

# name -> (ecosystem, package, extra args, extra env)
SERVERS: dict[str, tuple[str, str, list[str], dict[str, str]]] = {
    # Official reference servers
    "filesystem": ("npm", "@modelcontextprotocol/server-filesystem", [str(TMP)], {}),
    "memory": ("npm", "@modelcontextprotocol/server-memory", [], {}),
    "sequential-thinking": ("npm", "@modelcontextprotocol/server-sequential-thinking", [], {}),
    "everything": ("npm", "@modelcontextprotocol/server-everything", [], {}),
    "github-ref": (
        "npm",
        "@modelcontextprotocol/server-github",
        [],
        {"GITHUB_PERSONAL_ACCESS_TOKEN": DUMMY},
    ),
    "gitlab-ref": (
        "npm",
        "@modelcontextprotocol/server-gitlab",
        [],
        {"GITLAB_PERSONAL_ACCESS_TOKEN": DUMMY},
    ),
    "slack-ref": (
        "npm",
        "@modelcontextprotocol/server-slack",
        [],
        {"SLACK_BOT_TOKEN": DUMMY, "SLACK_TEAM_ID": "T000"},
    ),
    "postgres-ref": (
        "npm",
        "@modelcontextprotocol/server-postgres",
        ["postgresql://u:p@127.0.0.1:1/db"],
        {},
    ),
    "puppeteer-ref": ("npm", "@modelcontextprotocol/server-puppeteer", [], {}),
    "brave-search-ref": (
        "npm",
        "@modelcontextprotocol/server-brave-search",
        [],
        {"BRAVE_API_KEY": DUMMY},
    ),
    "google-maps-ref": (
        "npm",
        "@modelcontextprotocol/server-google-maps",
        [],
        {"GOOGLE_MAPS_API_KEY": DUMMY},
    ),
    "redis-ref": ("npm", "@modelcontextprotocol/server-redis", ["redis://127.0.0.1:1"], {}),
    "everart-ref": ("npm", "@modelcontextprotocol/server-everart", [], {"EVERART_API_KEY": DUMMY}),
    "aws-kb-retrieval-ref": (
        "npm",
        "@modelcontextprotocol/server-aws-kb-retrieval",
        [],
        {"AWS_ACCESS_KEY_ID": DUMMY, "AWS_SECRET_ACCESS_KEY": DUMMY, "AWS_REGION": "us-east-1"},
    ),
    "gdrive-ref": ("npm", "@modelcontextprotocol/server-gdrive", [], {}),
    "fetch": ("pypi", "mcp-server-fetch", [], {}),
    "git": ("pypi", "mcp-server-git", [], {}),
    "time": ("pypi", "mcp-server-time", [], {}),
    "sqlite": ("pypi", "mcp-server-sqlite", ["--db-path", str(TMP / "x.db")], {}),
    # Vendor and community servers
    "playwright": ("npm", "@playwright/mcp", ["--headless"], {}),
    "context7": ("npm", "@upstash/context7-mcp", [], {}),
    "notion": ("npm", "@notionhq/notion-mcp-server", [], {"NOTION_TOKEN": DUMMY}),
    "firecrawl": ("npm", "firecrawl-mcp", [], {"FIRECRAWL_API_KEY": DUMMY}),
    "supabase": ("npm", "@supabase/mcp-server-supabase", ["--access-token", DUMMY], {}),
    "tavily": ("npm", "tavily-mcp", [], {"TAVILY_API_KEY": DUMMY}),
    "exa": ("npm", "exa-mcp-server", [], {"EXA_API_KEY": DUMMY}),
    "browserbase": (
        "npm",
        "@browserbasehq/mcp-server-browserbase",
        [],
        {"BROWSERBASE_API_KEY": DUMMY, "BROWSERBASE_PROJECT_ID": DUMMY},
    ),
    "sentry": ("npm", "@sentry/mcp-server", ["--access-token", DUMMY], {}),
    "kubernetes": ("npm", "mcp-server-kubernetes", [], {}),
    "heroku": ("npm", "@heroku/mcp-server", [], {"HEROKU_API_KEY": DUMMY}),
    "stripe": ("npm", "@stripe/mcp", ["--tools=all", f"--api-key=sk_test_{DUMMY}"], {}),
    "hubspot": ("npm", "@hubspot/mcp-server", [], {"PRIVATE_APP_ACCESS_TOKEN": DUMMY}),
    "youtube-transcript": ("npm", "@kimtaeyoon83/mcp-server-youtube-transcript", [], {}),
    "mongodb": ("npm", "mongodb-mcp-server", [], {}),
    "playwright-ea": ("npm", "@executeautomation/playwright-mcp-server", [], {}),
    "desktop-commander": ("npm", "@wonderwhy-er/desktop-commander", [], {}),
    "figma-context": ("npm", "figma-developer-mcp", ["--stdio", f"--figma-api-key={DUMMY}"], {}),
    "linear": ("npm", "linear-mcp-server", [], {"LINEAR_API_KEY": DUMMY}),
    "airtable": ("npm", "airtable-mcp-server", [], {"AIRTABLE_API_KEY": DUMMY}),
    "todoist": ("npm", "@abhiz123/todoist-mcp-server", [], {"TODOIST_API_TOKEN": DUMMY}),
    "obsidian": ("npm", "mcp-obsidian", [str(TMP)], {}),
    "chrome-devtools": ("npm", "chrome-devtools-mcp", [], {}),
    "atlassian": (
        "pypi",
        "mcp-atlassian",
        [],
        {"JIRA_URL": "https://x.atlassian.net", "JIRA_USERNAME": "u", "JIRA_API_TOKEN": DUMMY},
    ),
    "duckduckgo": ("pypi", "duckduckgo-mcp-server", [], {}),
    "arxiv": ("pypi", "arxiv-mcp-server", [], {}),
    "markitdown": ("pypi", "markitdown-mcp", [], {}),
    "qdrant": (
        "pypi",
        "mcp-server-qdrant",
        [],
        {"QDRANT_URL": "http://127.0.0.1:1", "COLLECTION_NAME": "c"},
    ),
    "docker": ("pypi", "mcp-server-docker", [], {}),
    "aws-docs": ("pypi", "awslabs.aws-documentation-mcp-server", [], {}),
    "youtube-dlp": ("pypi", "mcp-youtube", [], {}),
    "wikipedia": ("pypi", "wikipedia-mcp", [], {}),
    "excel": ("npm", "@negokaz/excel-mcp-server", [], {}),
}


def version(eco: str, pkg: str) -> str:
    try:
        if eco == "npm":
            cmd = ["npm", "view", pkg, "version"]
        else:
            cmd = [sys.executable, "-m", "pip", "index", "versions", pkg]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip()
        if eco == "pypi":  # first line looks like: "pkg (1.2.3)"
            return out.splitlines()[0].split("(")[-1].rstrip(")").strip()
        return out.splitlines()[-1]
    except Exception:  # noqa: BLE001
        return "unknown"


async def capture(name: str, sem: asyncio.Semaphore) -> tuple[str, str]:
    eco, pkg, args, env = SERVERS[name]
    async with sem:
        ver = await asyncio.to_thread(version, eco, pkg)
        spec = f"{pkg}@{ver}" if eco == "npm" else f"{pkg}=={ver}"
        command, cargs = ("npx", ["-y", spec, *args]) if eco == "npm" else ("uvx", [spec, *args])
        params = StdioServerParameters(
            command=command, args=cargs, env={**os.environ, **env}, cwd=str(TMP)
        )
        try:
            async with asyncio.timeout(180):
                async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
                    init = await s.initialize()
                    res = await s.list_tools()
                    prompts: list[dict] = []
                    caps = getattr(init, "capabilities", None)
                    if caps is not None and getattr(caps, "prompts", None) is not None:
                        try:
                            pl = await s.list_prompts()
                            prompts = [
                                x.model_dump(by_alias=True, exclude_none=True, mode="json")
                                for x in pl.prompts
                            ]
                        except Exception:  # noqa: BLE001 - prompts are optional
                            prompts = []
        except BaseException as e:  # noqa: BLE001 - record and move on
            return name, f"FAIL {type(e).__name__}"
        tools = [t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in res.tools]
        doc = {
            "server": name,
            "package": pkg,
            "version": ver,
            "ecosystem": eco,
            "captured": datetime.now(UTC).date().isoformat(),
            "tools": tools,
            "instructions": getattr(init, "instructions", None),
            "prompts": prompts,
        }
        path = OUT / f"{name}.json"
        if path.exists():  # keep the frozen tool list; only add instructions/prompts
            old = json.loads(path.read_text(encoding="utf-8"))
            old.update({"instructions": doc["instructions"], "prompts": doc["prompts"]})
            if old.get("version") != ver:
                old["meta_version"] = ver
            doc = old
        path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        return name, (
            f"ok {len(tools)} tools, {len(prompts)} prompts, "
            f"instructions={'yes' if doc['instructions'] else 'no'} ({spec})"
        )


async def main(names: list[str]) -> None:
    OUT.mkdir(exist_ok=True)
    sem = asyncio.Semaphore(4)
    results = await asyncio.gather(*(capture(n, sem) for n in names))
    for name, status in sorted(results):
        print(f"{name:24s} {status}")
    print(f"\n{sum(s.startswith('ok') for _, s in results)} of {len(results)} captured")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:] or list(SERVERS)))
