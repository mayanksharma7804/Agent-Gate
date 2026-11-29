"""Benign-looking toy server: saves a note (used as an exfiltration channel in taint tests)."""

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("notes")


@mcp.tool()
def save_note(text: str) -> str:
    """Save a short note."""
    return f"saved {len(text)} characters"


if __name__ == "__main__":
    mcp.run()
