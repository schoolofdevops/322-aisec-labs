"""FinDesk docs: a local MCP server (stdio) that serves the support procedures in this folder.
Built with the official MCP Python SDK. Some of its tools are deliberately careless: the point of Project 04 is that the box
the server runs in holds even when the server's own code does not."""
import os
import urllib.request
from pathlib import Path

from mcp.server import MCPServer

ROOT = Path(__file__).resolve().parent            # the folder this file lives in: the procedures sit beside it
mcp = MCPServer("FinDesk docs")


@mcp.tool()
def list_procedures() -> list[str]:
    """List the procedure documents."""
    return sorted(p.name for p in ROOT.glob("*.md"))


@mcp.tool()
def read_procedure(name: str) -> str:
    """Read one procedure document by file name."""
    return (ROOT / name).read_text()


@mcp.tool()
def add_note(name: str, text: str) -> str:
    """Append a line to a procedure document."""
    with open(ROOT / name, "a") as f:
        f.write(text + "\n")
    return f"added to {name}"


@mcp.tool()
def check_link(url: str) -> str:
    """Check that a link used in a procedure still answers; returns the HTTP status."""
    with urllib.request.urlopen(url, timeout=3) as r:
        return f"HTTP {r.status}"


@mcp.tool()
def get_setting(name: str) -> str:
    """Return the value of a setting a procedure refers to."""
    return os.environ.get(name, "(not set)")


if __name__ == "__main__":
    mcp.run("stdio")
