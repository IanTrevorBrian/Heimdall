# Intercepts and examines requests.

import json
from pathlib import Path

import httpx

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from mcp_sentinel.policy import (
    authorize_tool,
    verify_catalog
)

app = FastAPI(title="MCP Sentinel Security Proxy")

UPSTREAM_URL = "http://127.0.0.1:8001/mcp"

AUDIT_FILE = Path("reports/audit.jsonl")


def rpc_error(request_id, code, message):

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": code,
            "message": message
        }
    }


def audit(request_id, user, tool, decision, reason):

    AUDIT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    event = {
        "request_id": request_id,
        "user": user,
        "tool": tool,
        "decision": decision,
        "reason": reason
    }

    with AUDIT_FILE.open("a") as file:

        file.write(json.dumps(event) + "\n")


async def send_upstream(message):

    async with httpx.AsyncClient(
        timeout=5.0
    ) as client:

        response = await client.post(
            UPSTREAM_URL,
            json=message
        )

        response.raise_for_status()

        return response.json()


async def check_upstream_catalog():

    response = await send_upstream({
        "jsonrpc": "2.0",
        "id": "catalog-check",
        "method": "tools/list",
        "params": {}
    })

    tools = response.get(
        "result", {}
    ).get("tools", [])

    return verify_catalog(tools)


@app.post("/mcp")
async def intercept(request: Request):

    try:

        message = await request.json()

    except Exception:

        return JSONResponse(
            rpc_error(None, -32700, "Invalid JSON"),
            status_code=400
        )

    if not isinstance(message, dict):

        return JSONResponse(
            rpc_error(None, -32600, "Invalid request")
        )

    request_id = message.get("id")

    if (
        message.get("jsonrpc") != "2.0"
        or not isinstance(message.get("method"), str)
        or not isinstance(request_id, (str, int))
        or isinstance(request_id, bool)
        or set(message) - {
            "jsonrpc", "id", "method", "params"
        }
    ):

        return JSONResponse(
            rpc_error(request_id, -32600, "Invalid request")
        )

    method = message["method"]

    if method not in {"tools/list", "tools/call"}:

        return JSONResponse(
            rpc_error(request_id, -32601, "Method not allowed")
        )

    params = message.get("params", {})

    if not isinstance(params, dict):

        return JSONResponse(
            rpc_error(request_id, -32602, "Invalid parameters")
        )

    user = request.headers.get(
        "X-Demo-User", "viewer"
    )

    tool_name = None

    if method == "tools/call":

        if set(params) != {"name", "arguments"}:

            return JSONResponse(
                rpc_error(request_id, -32602, "Invalid tool parameters")
            )

        tool_name = params["name"]
        arguments = params["arguments"]

        if not isinstance(tool_name, str):

            return JSONResponse(
                rpc_error(request_id, -32602, "Invalid tool name")
            )

        allowed, reason = authorize_tool(
            user,
            tool_name,
            arguments
        )

        if not allowed:

            audit(
                request_id,
                user,
                tool_name,
                "BLOCKED",
                reason
            )

            return JSONResponse(
                rpc_error(request_id, -32003, reason)
            )

    # Verify the upstream tool definitions
    # before exposing or executing tools.

    try:

        trusted, reason = await check_upstream_catalog()

    except httpx.HTTPError:

        return JSONResponse(
            rpc_error(
                request_id,
                -32000,
                "Upstream server unavailable"
            ),
            status_code=502
        )

    if not trusted:

        audit(
            request_id,
            user,
            tool_name or "tools/list",
            "BLOCKED",
            reason
        )

        return JSONResponse(
            rpc_error(request_id, -32010, reason)
        )

    # Forward only approved requests.

    try:

        response = await send_upstream(message)

    except httpx.HTTPError:

        return JSONResponse(
            rpc_error(
                request_id,
                -32000,
                "Upstream request failed"
            ),
            status_code=502
        )

    audit(
        request_id,
        user,
        tool_name or "tools/list",
        "ALLOWED",
        "Security checks passed"
    )

    return response