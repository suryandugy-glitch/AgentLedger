import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from agentledger.db import Approval, Base, LedgerEvent, LedgerHead
from agentledger.ledger import ZERO_HASH, append_event, verify_chain
from agentledger.policy import REQUIRED_SCOPES, authorize
from agentledger.security import (
    issue_passport,
    load_signing_key,
    new_passport_id,
    public_key_b64,
    verify_passport,
)
from agentledger.storage import Workspace

MAX_FILE_WRITE_BYTES = 1_000_000


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PassportRequest(StrictModel):
    owner: str = Field(min_length=1, max_length=200)
    model_version: str = Field(min_length=1, max_length=200)
    prompt_version: str = Field(min_length=1, max_length=200)
    permitted_tools: list[str] = Field(min_length=1)
    data_scopes: list[str] = Field(min_length=1)
    sponsor: str = Field(min_length=1, max_length=200)
    expires_in: int = Field(default=900, ge=60, le=3600)


class ToolCallRequest(StrictModel):
    name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    requested_scopes: list[str] = Field(default_factory=list)


class ApprovalDecision(StrictModel):
    decision: str = Field(pattern="^(approve|deny)$")


def _request_digest(arguments: dict) -> str:
    encoded = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def create_app(
    database_url: str | None = None,
    workspace_path: str | Path | None = None,
    snapshots_path: str | Path | None = None,
    admin_token: str | None = None,
    signing_key=None,
) -> FastAPI:
    database_url = database_url or os.getenv("AGENTLEDGER_DATABASE_URL", "sqlite:///./agentledger.db")
    workspace_path = Path(workspace_path or os.getenv("AGENTLEDGER_WORKSPACE", "./workspace"))
    snapshots_path = Path(snapshots_path or os.getenv("AGENTLEDGER_SNAPSHOTS", "./data/snapshots"))
    admin_token = admin_token or os.getenv("AGENTLEDGER_ADMIN_TOKEN")
    private_key = signing_key or load_signing_key()
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args, pool_pre_ping=True)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    workspace = Workspace(workspace_path, snapshots_path)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if not admin_token:
            raise RuntimeError("AGENTLEDGER_ADMIN_TOKEN must be set before starting AgentLedger")
        Base.metadata.create_all(engine)
        with sessions() as db:
            if db.get(LedgerHead, 1) is None:
                db.add(LedgerHead(id=1, next_sequence=1, last_hash=ZERO_HASH))
                db.commit()
        yield
        engine.dispose()

    app = FastAPI(
        title="AgentLedger",
        version="0.1.0",
        description="A policy-enforcing, hash-chained, reversible runtime for agent tool calls.",
        lifespan=lifespan,
    )
    app.state.signing_key = private_key
    app.state.workspace = workspace
    app.state.admin_token = admin_token
    app.state.engine = engine
    app.state.sessions = sessions

    def get_db():
        db = sessions()
        try:
            yield db
        finally:
            db.close()

    def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
        if not admin_token or not x_admin_token or not hmac.compare_digest(x_admin_token, admin_token):
            raise HTTPException(status_code=401, detail="valid X-Admin-Token header required")

    def get_claims(authorization: str | None) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise ValueError("bearer passport required")
        return verify_passport(private_key, authorization[7:].strip())

    def execute_tool(db: Session, tool: str, arguments: dict, agent_id: str) -> dict:
        if tool == "write_file":
            relative_path = str(arguments["path"])
            snapshot_id = str(uuid4())
            result = workspace.write(relative_path, str(arguments["content"]), snapshot_id)
            try:
                event = append_event(
                    db,
                    "tool_executed",
                    {
                        "agent_id": agent_id,
                        "tool": tool,
                        "path": relative_path,
                        "input_digest": _request_digest(arguments),
                        "snapshot_id": snapshot_id,
                        "existed_before": result["existed_before"],
                        "previous_digest": result["previous_digest"],
                        "stored_path": result["stored_path"],
                        "after_digest": result["after_digest"],
                    },
                )
            except Exception:
                try:
                    workspace.restore(
                        {
                            "relative_path": relative_path,
                            "existed_before": result["existed_before"],
                            "stored_path": result["stored_path"],
                        }
                    )
                except (OSError, ValueError) as rollback_error:
                    raise RuntimeError("ledger append failed and the file write could not be rolled back") from rollback_error
                raise
            return {"written": True, "path": relative_path, "digest": result["after_digest"], "event_sequence": event.sequence}

        if tool == "read_file":
            path = workspace.resolve(str(arguments["path"]))
            if not path.is_file():
                raise FileNotFoundError("file not found")
            content = path.read_text(encoding="utf-8")
            output = {"path": str(arguments["path"]), "content": content}
        elif tool == "list_files":
            files = sorted(
                path.relative_to(workspace.root).as_posix()
                for path in workspace.root.rglob("*")
                if path.is_file() and ".agentledger-" not in path.name
            )
            output = {"files": files[:500]}
        else:
            raise ValueError(f"unregistered tool: {tool}")

        append_event(
            db,
            "tool_executed",
            {
                "agent_id": agent_id,
                "tool": tool,
                "path": str(arguments.get("path", "")),
                "input_digest": _request_digest(arguments),
                "output_digest": _request_digest(output),
            },
        )
        return output

    def run_tool_call(db: Session, call: ToolCallRequest, authorization: str | None) -> dict:
        try:
            claims = get_claims(authorization)
        except ValueError as exc:
            append_event(
                db,
                "policy_denied",
                {
                    "agent_id": "unverified",
                    "tool": call.name,
                    "reason": str(exc),
                    "input_digest": _request_digest(call.arguments),
                },
            )
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        requested = call.requested_scopes or sorted(REQUIRED_SCOPES.get(call.name, set()))
        reason = authorize(claims, call.name, requested)
        if reason:
            append_event(
                db,
                "policy_denied",
                {
                    "agent_id": claims["sub"],
                    "tool": call.name,
                    "reason": reason,
                    "input_digest": _request_digest(call.arguments),
                },
            )
            raise HTTPException(status_code=403, detail=reason)

        try:
            if call.name in {"read_file", "write_file"}:
                workspace.resolve(str(call.arguments.get("path", "")))
            if call.name == "write_file" and not isinstance(call.arguments.get("content"), str):
                raise ValueError("write_file requires a string content argument")
            if call.name == "write_file" and len(call.arguments["content"].encode("utf-8")) > MAX_FILE_WRITE_BYTES:
                raise ValueError(f"write_file content exceeds {MAX_FILE_WRITE_BYTES} bytes")
        except (ValueError, OSError) as exc:
            append_event(
                db,
                "policy_denied",
                {
                    "agent_id": claims["sub"],
                    "tool": call.name,
                    "reason": str(exc),
                    "input_digest": _request_digest(call.arguments),
                },
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if call.name == "write_file":
            approval_id = str(uuid4())
            approval = Approval(
                approval_id=approval_id,
                agent_id=claims["sub"],
                passport=claims,
                tool=call.name,
                arguments=call.arguments,
                status="pending",
                created_at=datetime.now(timezone.utc),
            )
            db.add(approval)
            append_event(
                db,
                "approval_requested",
                {
                    "approval_id": approval_id,
                    "agent_id": claims["sub"],
                    "tool": call.name,
                    "path": call.arguments["path"],
                    "input_digest": _request_digest(call.arguments),
                },
            )
            return {"status": "approval_required", "approval_id": approval_id}

        try:
            return {"status": "executed", "result": execute_tool(db, call.name, call.arguments, claims["sub"])}
        except (KeyError, ValueError, OSError) as exc:
            append_event(
                db,
                "tool_failed",
                {"agent_id": claims["sub"], "tool": call.name, "reason": str(exc)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "AgentLedger"}

    @app.get("/v1/public-key")
    def get_public_key():
        return {"algorithm": "Ed25519", "public_key": public_key_b64(private_key)}

    @app.post("/v1/passports", dependencies=[Depends(require_admin)])
    def create_passport(body: PassportRequest, db: Session = Depends(get_db)):
        now = int(time.time())
        claims = {
            "iss": "agentledger",
            "sub": new_passport_id(),
            "owner": body.owner,
            "model_version": body.model_version,
            "prompt_version": body.prompt_version,
            "permitted_tools": sorted(set(body.permitted_tools)),
            "data_scopes": sorted(set(body.data_scopes)),
            "sponsor": body.sponsor,
            "iat": now,
            "exp": now + body.expires_in,
            "jti": str(uuid4()),
        }
        token = issue_passport(private_key, claims)
        append_event(
            db,
            "passport_issued",
            {"agent_id": claims["sub"], "owner": body.owner, "sponsor": body.sponsor, "expires_at": claims["exp"]},
        )
        return {"passport": token, "claims": claims}

    @app.post("/v1/tools/call")
    def tool_call(
        body: ToolCallRequest,
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ):
        return run_tool_call(db, body, authorization)

    @app.get("/v1/approvals", dependencies=[Depends(require_admin)])
    def list_approvals(db: Session = Depends(get_db)):
        rows = db.scalars(select(Approval).order_by(Approval.created_at.desc()).limit(100)).all()
        return [
            {
                "approval_id": row.approval_id,
                "agent_id": row.agent_id,
                "tool": row.tool,
                "arguments": {k: ("[redacted]" if k == "content" else v) for k, v in row.arguments.items()},
                "content_bytes": len(row.arguments.get("content", "").encode("utf-8")),
                "status": row.status,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ]

    @app.get("/v1/approvals/{approval_id}", dependencies=[Depends(require_admin)])
    def get_approval(approval_id: str, db: Session = Depends(get_db)):
        approval = db.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(status_code=404, detail="approval not found")
        return {
            "approval_id": approval.approval_id,
            "agent_id": approval.agent_id,
            "tool": approval.tool,
            "arguments": approval.arguments,
            "status": approval.status,
            "created_at": approval.created_at.isoformat(),
            "passport": {
                key: approval.passport.get(key)
                for key in ("owner", "model_version", "prompt_version", "sponsor", "exp")
            },
        }

    @app.post("/v1/approvals/{approval_id}/decision", dependencies=[Depends(require_admin)])
    def decide_approval(
        approval_id: str,
        body: ApprovalDecision,
        db: Session = Depends(get_db),
    ):
        approval = db.get(Approval, approval_id)
        if approval is None:
            raise HTTPException(status_code=404, detail="approval not found")
        if approval.status != "pending":
            raise HTTPException(status_code=409, detail=f"approval is already {approval.status}")
        approval.decided_at = datetime.now(timezone.utc)
        if body.decision == "deny":
            approval.status = "denied"
            append_event(db, "approval_denied", {"approval_id": approval_id, "agent_id": approval.agent_id})
            return {"status": "denied", "approval_id": approval_id}

        try:
            claims = verify_passport(private_key, issue_passport(private_key, approval.passport))
            reason = authorize(claims, approval.tool, sorted(REQUIRED_SCOPES[approval.tool]))
            if reason:
                raise ValueError(reason)
            approval.status = "approved"
            append_event(db, "approval_granted", {"approval_id": approval_id, "agent_id": approval.agent_id})
            result = execute_tool(db, approval.tool, approval.arguments, approval.agent_id)
            approval.result = result
            db.commit()
            return {"status": "executed", "approval_id": approval_id, "result": result}
        except (ValueError, KeyError, OSError) as exc:
            approval.status = "failed"
            append_event(
                db,
                "tool_failed",
                {"approval_id": approval_id, "agent_id": approval.agent_id, "tool": approval.tool, "reason": str(exc)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/actions/{sequence}/undo", dependencies=[Depends(require_admin)])
    def undo_action(sequence: int, db: Session = Depends(get_db)):
        event = db.get(LedgerEvent, sequence)
        if event is None or event.kind != "tool_executed" or event.payload.get("tool") != "write_file":
            raise HTTPException(status_code=404, detail="reversible file-write action not found")
        target = workspace.resolve(event.payload["path"])
        if not target.is_file() or workspace.digest(target.read_bytes()) != event.payload["after_digest"]:
            raise HTTPException(status_code=409, detail="file changed since this action; refusing unsafe rollback")
        try:
            workspace.restore(
                {
                    "relative_path": event.payload["path"],
                    "existed_before": event.payload["existed_before"],
                    "stored_path": event.payload["stored_path"],
                }
            )
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=500, detail=f"rollback failed: {exc}") from exc
        rollback = append_event(
            db,
            "rollback_completed",
            {"agent_id": event.payload["agent_id"], "undoes_sequence": sequence, "path": event.payload["path"]},
        )
        return {"status": "rolled_back", "undoes_sequence": sequence, "event_sequence": rollback.sequence}

    @app.get("/v1/ledger/events", dependencies=[Depends(require_admin)])
    def list_events(limit: int = 100, db: Session = Depends(get_db)):
        if limit < 1 or limit > 500:
            raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
        rows = db.scalars(select(LedgerEvent).order_by(LedgerEvent.sequence.desc()).limit(limit)).all()
        return [
            {
                "sequence": row.sequence,
                "event_id": row.event_id,
                "kind": row.kind,
                "payload": row.payload,
                "previous_hash": row.previous_hash,
                "event_hash": row.event_hash,
                "created_at": row.created_at.isoformat(),
            }
            for row in reversed(rows)
        ]

    @app.get("/v1/ledger/verify", dependencies=[Depends(require_admin)])
    def check_ledger(db: Session = Depends(get_db)):
        valid, count, error = verify_chain(db)
        return {"valid": valid, "events_checked": count, "error": error}

    @app.post("/mcp")
    async def mcp_bridge(
        request: Request,
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ):
        try:
            payload = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="JSON-RPC request body is required") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="JSON-RPC request must be an object")
        method = payload.get("method")
        request_id = payload.get("id")
        if payload.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32600, "message": "invalid request"}}
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [
                        {"name": name, "description": f"AgentLedger guarded {name} operation", "inputSchema": {"type": "object"}}
                        for name in sorted(REQUIRED_SCOPES)
                    ]
                },
            }
        if method == "tools/call":
            params = payload.get("params", {})
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "invalid params"}}
            try:
                call = ToolCallRequest(name=params["name"], arguments=params.get("arguments", {}))
                result = run_tool_call(db, call, authorization)
                return {"jsonrpc": "2.0", "id": request_id, "result": {"content": [{"type": "text", "text": json.dumps(result)}]}}
            except ValidationError:
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "invalid params"}}
            except HTTPException as exc:
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": exc.status_code, "message": exc.detail}}
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}

    static_dir = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    @app.get("/")
    def dashboard():
        return FileResponse(static_dir / "index.html")

    return app


app = create_app()
