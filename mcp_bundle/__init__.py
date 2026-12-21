"""mcp-bundle: verifiable installable artifacts for MCP agents.

An open reference implementation of the currently unowned layer between the
MCP Skills extension (skill content) and the Registry schema (catalog entries):
a signed bundle containing skills, servers, subagents and configuration.
"""

__version__ = "0.1.0"
FORMAT = "io.modelcontextprotocol.bundle/0.1"

__all__ = ["__version__", "FORMAT"]
