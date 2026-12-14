from typing import Any


REQUIRED_SCOPES = {
    "read_file": {"filesystem:read"},
    "list_files": {"filesystem:read"},
    "write_file": {"filesystem:write"},
}


def authorize(claims: dict[str, Any], tool: str, requested_scopes: list[str]) -> str | None:
    if tool not in REQUIRED_SCOPES:
        return f"tool is not registered: {tool}"
    if tool not in claims.get("permitted_tools", []):
        return f"passport does not permit tool: {tool}"
    granted_scopes = set(claims.get("data_scopes", []))
    required_scopes = REQUIRED_SCOPES[tool]
    requested = set(requested_scopes)
    if not required_scopes.issubset(granted_scopes):
        return f"passport is missing required scopes: {', '.join(sorted(required_scopes - granted_scopes))}"
    if not requested.issubset(granted_scopes):
        return "request exceeds passport data scopes"
    return None
