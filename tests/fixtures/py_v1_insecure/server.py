from mcp.server.fastmcp import FastMCP

mcp = FastMCP("insecure-v1", host="0.0.0.0", port=8000)


@mcp.tool()
def ping() -> str:
    return "pong"


if __name__ == "__main__":
    mcp.run(transport="sse")
