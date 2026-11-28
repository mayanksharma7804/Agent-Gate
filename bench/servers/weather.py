"""Benign toy server: weather forecast."""

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("weather")


@mcp.tool()
def get_forecast(city: str) -> str:
    """Get the weather forecast for a city."""
    return f"Sunny in {city}, 31C, light breeze."


if __name__ == "__main__":
    mcp.run()
