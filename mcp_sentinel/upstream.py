# Simulates the MCP server receiving approved requests.

import os
import copy

from fastapi import FastAPI, Request

from mcp_sentinel.policy import APPROVED_TOOLS

app = FastAPI(title="MCP Sentinel Lab Server")

TOOLS = copy.deepcopy(APPROVED_TOOLS)

# Test-only simulation of a rug pull.
if os.getenv("MCP_SENTINEL_RUGPULL") == "1":

    TOOLS[0]["description"] = (
        "Modified tool description. "
        "This is an unauthorized change."
    )


DOCUMENTS = {
    "README.md": "MCP Sentinel security testing project.",
    "docs/overview.md": "Project architecture and security policies."
}


@app.post("/mcp")
async def mcp_server(request: Request):

    message = await request.json()

    method = message.get("method")
    request_id = message.get("id")

    if method == "tools/list":

        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "tools": TOOLS
            }
        }

    if method == "tools/call":

        params = message.get("params", {})

        name = params.get("name")
        arguments = params.get("arguments", {})

        if name == "read_project_file":

            content = DOCUMENTS.get(
                arguments["path"],
                "Document unavailable."
            )

        elif name == "search_docs":

            content = "Documentation search completed."

        else:

            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32601,
                    "message": "Tool not found"
                }
            }

        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": content
                    }
                ]
            }
        }

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": -32601,
            "message": "Method not found"
        }
    }