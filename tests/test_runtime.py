import pytest
from sqlalchemy import select

from agentledger.db import LedgerEvent

ADMIN = {"X-Admin-Token": "test-admin"}


def test_dashboard_serves_reviewable_demo(runtime):
    response = runtime.get("/")
    assert response.status_code == 200
    assert "AgentLedger" in response.text
    assert "Review full write" in response.text
    assert "Workspace Scout" in response.text
    assert "Approval Writer" in response.text
    favicon = runtime.get("/static/favicon.svg")
    assert favicon.status_code == 200
    assert "<svg" in favicon.text
    assert runtime.get("/health").json()["status"] == "ok"


def issue(runtime, *, tools=None, scopes=None):
    response = runtime.post(
        "/v1/passports",
        headers=ADMIN,
        json={
            "owner": "test-agent",
            "model_version": "model-1",
            "prompt_version": "prompt-1",
            "permitted_tools": tools or ["read_file", "write_file", "list_files"],
            "data_scopes": scopes or ["filesystem:read", "filesystem:write"],
            "sponsor": "human@example.com",
            "expires_in": 900,
        },
    )
    assert response.status_code == 200
    return response.json()["passport"]


def test_write_requires_approval_and_can_be_undone(runtime, tmp_path):
    passport = issue(runtime)
    queued = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "notes.txt", "content": "first version"}},
    )
    assert queued.status_code == 200
    approval_id = queued.json()["approval_id"]
    assert not (tmp_path / "workspace" / "notes.txt").exists()

    approved = runtime.post(
        f"/v1/approvals/{approval_id}/decision",
        headers=ADMIN,
        json={"decision": "approve"},
    )
    assert approved.status_code == 200
    sequence = approved.json()["result"]["event_sequence"]
    assert (tmp_path / "workspace" / "notes.txt").read_text() == "first version"
    assert runtime.get("/v1/ledger/verify", headers=ADMIN).json()["valid"] is True

    undone = runtime.post(f"/v1/actions/{sequence}/undo", headers=ADMIN)
    assert undone.status_code == 200
    assert not (tmp_path / "workspace" / "notes.txt").exists()
    assert runtime.get("/v1/ledger/verify", headers=ADMIN).json()["valid"] is True


def test_approval_review_is_admin_only_and_shows_exact_write_intent(runtime):
    passport = issue(runtime)
    queued = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "review.txt", "content": "review this exact text"}},
    ).json()
    approval_id = queued["approval_id"]

    assert runtime.get(f"/v1/approvals/{approval_id}").status_code == 401
    summary = runtime.get("/v1/approvals", headers=ADMIN).json()[0]
    assert summary["arguments"]["content"] == "[redacted]"
    assert summary["content_bytes"] == len("review this exact text")
    details = runtime.get(f"/v1/approvals/{approval_id}", headers=ADMIN)
    assert details.status_code == 200
    assert details.json()["arguments"]["content"] == "review this exact text"


def test_oversized_write_is_denied_before_approval(runtime, tmp_path):
    passport = issue(runtime)
    response = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "too-large.txt", "content": "x" * 1_000_001}},
    )
    assert response.status_code == 400
    assert not (tmp_path / "workspace" / "too-large.txt").exists()
    assert runtime.get("/v1/approvals", headers=ADMIN).json() == []


def test_undo_restores_previous_file_contents(runtime, tmp_path):
    target = tmp_path / "workspace" / "existing.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("before")
    passport = issue(runtime)
    queued = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "existing.txt", "content": "after"}},
    ).json()
    approved = runtime.post(
        f"/v1/approvals/{queued['approval_id']}/decision",
        headers=ADMIN,
        json={"decision": "approve"},
    ).json()
    sequence = approved["result"]["event_sequence"]
    assert target.read_text() == "after"
    assert runtime.post(f"/v1/actions/{sequence}/undo", headers=ADMIN).status_code == 200
    assert target.read_text() == "before"


def test_policy_denies_unpermitted_tool_and_records_it(runtime):
    passport = issue(runtime, tools=["read_file"], scopes=["filesystem:read"])
    response = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "blocked.txt", "content": "no"}},
    )
    assert response.status_code == 403
    events = runtime.get("/v1/ledger/events", headers=ADMIN).json()
    assert events[-1]["kind"] == "policy_denied"
    assert events[-1]["payload"]["agent_id"]


def test_invalid_passport_is_denied_and_attributed_as_unverified(runtime):
    passport = issue(runtime)
    segments = passport.split(".")
    signature = segments[2]
    segments[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
    response = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {'.'.join(segments)}"},
        json={"name": "list_files", "arguments": {}},
    )
    assert response.status_code == 401
    event = runtime.get("/v1/ledger/events", headers=ADMIN).json()[-1]
    assert event["kind"] == "policy_denied"
    assert event["payload"]["agent_id"] == "unverified"


def test_rejects_workspace_escape_and_logs_policy_denial(runtime):
    passport = issue(runtime)
    response = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "read_file", "arguments": {"path": "../outside.txt"}},
    )
    assert response.status_code == 400
    assert runtime.get("/v1/ledger/events", headers=ADMIN).json()[-1]["kind"] == "policy_denied"


def test_rollback_refuses_to_overwrite_subsequent_changes(runtime, tmp_path):
    passport = issue(runtime)
    queued = runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "write_file", "arguments": {"path": "notes.txt", "content": "approved"}},
    ).json()
    approved = runtime.post(
        f"/v1/approvals/{queued['approval_id']}/decision",
        headers=ADMIN,
        json={"decision": "approve"},
    ).json()
    sequence = approved["result"]["event_sequence"]
    (tmp_path / "workspace" / "notes.txt").write_text("external change")
    response = runtime.post(f"/v1/actions/{sequence}/undo", headers=ADMIN)
    assert response.status_code == 409
    assert (tmp_path / "workspace" / "notes.txt").read_text() == "external change"


def test_hash_chain_detects_payload_tampering(runtime):
    passport = issue(runtime)
    runtime.post(
        "/v1/tools/call",
        headers={"Authorization": f"Bearer {passport}"},
        json={"name": "list_files", "arguments": {}},
    )
    session = runtime.app.state.sessions()
    try:
        event = session.scalar(select(LedgerEvent).where(LedgerEvent.kind == "tool_executed"))
        event.payload = {**event.payload, "tool": "tampered"}
        session.commit()
    finally:
        session.close()
    result = runtime.get("/v1/ledger/verify", headers=ADMIN).json()
    assert result["valid"] is False
    assert "hash mismatch" in result["error"]


def test_mcp_json_rpc_tools_call_uses_same_policy_and_ledger(runtime):
    passport = issue(runtime)
    response = runtime.post(
        "/mcp",
        headers={"Authorization": f"Bearer {passport}", "Content-Type": "application/json"},
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_files", "arguments": {}}},
    )
    assert response.status_code == 200
    assert response.json()["id"] == 7
    assert "result" in response.json()
    assert runtime.get("/v1/ledger/verify", headers=ADMIN).json()["valid"] is True


@pytest.mark.parametrize(
    ("payload", "expected_code"),
    [
        ({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": None}, -32602),
        ({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": []}, -32602),
        (
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "list_files", "arguments": []}},
            -32602,
        ),
        ({"jsonrpc": "1.0", "id": 8, "method": "tools/list"}, -32600),
    ],
)
def test_mcp_json_rpc_rejects_malformed_requests_without_server_error(runtime, payload, expected_code):
    response = runtime.post("/mcp", json=payload)

    assert response.status_code == 200
    assert response.json()["error"]["code"] == expected_code
