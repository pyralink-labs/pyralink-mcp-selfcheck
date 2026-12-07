from mcp.server.fastmcp import FastMCP

mcp = FastMCP("stdio-only")

if __name__ == "__main__":
    mcp.run()
