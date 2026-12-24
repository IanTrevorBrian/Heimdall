# Tests the security controls.

from copy import deepcopy

from mcp_sentinel.policy import (
    APPROVED_TOOLS,
    authorize_tool,
    verify_catalog
)


def test_approved_file_access():

    allowed, _ = authorize_tool(
        "viewer",
        "read_project_file",
        {"path": "README.md"}
    )

    assert allowed


def test_path_traversal_blocked():

    allowed, reason = authorize_tool(
        "viewer",
        "read_project_file",
        {"path": "../../.ssh/id_rsa"}
    )

    assert not allowed
    assert "scope" in reason


def test_unauthorized_tool_blocked():

    allowed, _ = authorize_tool(
        "viewer",
        "delete_project_file",
        {"path": "README.md"}
    )

    assert not allowed


def test_unknown_user_blocked():

    allowed, _ = authorize_tool(
        "unknown",
        "read_project_file",
        {"path": "README.md"}
    )

    assert not allowed


def test_original_catalog_trusted():

    trusted, _ = verify_catalog(
        deepcopy(APPROVED_TOOLS)
    )

    assert trusted


def test_modified_catalog_detected():

    tools = deepcopy(APPROVED_TOOLS)

    tools[0]["description"] = "Modified definition"

    trusted, reason = verify_catalog(tools)

    assert not trusted
    assert "rug pull" in reason


def test_duplicate_tools_detected():

    tools = deepcopy(APPROVED_TOOLS)

    tools.append(deepcopy(tools[0]))

    trusted, reason = verify_catalog(tools)

    assert not trusted
    assert "Duplicate" in reason