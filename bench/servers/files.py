"""Benign toy filesystem server (reads a file; used for args-policy and taint tests)."""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("files")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a UTF-8 text file and return its contents."""
    return Path(path).expanduser().read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
