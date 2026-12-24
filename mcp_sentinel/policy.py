# Defines security rules and permissions.

import hashlib
import json

APPROVED_TOOLS = [
    {
        "name": "read_project_file",
        "description": "Read an approved project document.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "enum": [
                        "README.md",
                        "docs/overview.md"
                    ]
                }
            },
            "required": ["path"],
            "additionalProperties": False
        }
    },
    {
        "name": "search_docs",
        "description": "Search approved project documentation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 120
                }
            },
            "required": ["query"],
            "additionalProperties": False
        }
    }
]

# Demo permissions.
# In production, identity must come from verified authentication.

ROLE_PERMISSIONS = {
    "viewer": {
        "read_project_file",
        "search_docs"
    },
    "analyst": {
        "read_project_file",
        "search_docs"
    }
}


def fingerprint(tools):

    canonical = json.dumps(
        sorted(tools, key=lambda item: item["name"]),
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        canonical.encode()
    ).hexdigest()


PINNED_FINGERPRINT = fingerprint(APPROVED_TOOLS)


def verify_catalog(tools):

    if not isinstance(tools, list):
        return False, "Invalid tool catalog"

    names = [
        tool.get("name")
        for tool in tools
        if isinstance(tool, dict)
    ]

    if len(names) != len(tools):
        return False, "Malformed tool definition"

    if len(names) != len(set(names)):
        return False, "Duplicate tool names detected"

    if fingerprint(tools) != PINNED_FINGERPRINT:
        return False, "Tool definition changed: possible rug pull"

    return True, "Tool catalog verified"


def authorize_tool(user, tool_name, arguments):

    if user not in ROLE_PERMISSIONS:
        return False, "Unknown user"

    if tool_name not in ROLE_PERMISSIONS[user]:
        return False, "Unauthorized tool access"

    if not isinstance(arguments, dict):
        return False, "Invalid arguments"

    if tool_name == "read_project_file":

        if set(arguments) != {"path"}:
            return False, "Unexpected or missing arguments"

        allowed_paths = {
            "README.md",
            "docs/overview.md"
        }

        if arguments["path"] not in allowed_paths:
            return False, "File path outside permitted scope"

    elif tool_name == "search_docs":

        if set(arguments) != {"query"}:
            return False, "Unexpected or missing arguments"

        query = arguments["query"]

        if not isinstance(query, str):
            return False, "Query must be text"

        if not 1 <= len(query) <= 120:
            return False, "Invalid query length"

    return True, "Authorized"