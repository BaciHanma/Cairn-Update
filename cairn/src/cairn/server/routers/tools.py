"""Tool availability API — reports which recon CLI tools are installed."""

from __future__ import annotations

from fastapi import APIRouter

from cairn.dispatcher.toolbox import check_all_tools, RECON_TOOLS

router = APIRouter(tags=["tools"])


@router.get("/tools")
def list_tools():
    """Return the status of all known recon tools."""
    return check_all_tools()


@router.get("/tools/{tool_name}")
def get_tool_status(tool_name: str):
    """Check if a specific tool is available."""
    from cairn.dispatcher.toolbox import check_tool

    known = {t["name"]: t for t in RECON_TOOLS}
    status = check_tool(tool_name)
    if tool_name in known:
        status["description"] = known[tool_name]["description"]
        status["category"] = known[tool_name]["category"]
    return status
