# AgentLedger

**A passport, flight recorder, and circuit breaker for AI agents.** AgentLedger puts an identity-checked policy gate between an agent and its tools, records actions in a tamper-evident hash chain, requires a human to approve writes, and can safely reverse a file write.

> **MVP status:** this is a runnable, single-service MVP with signed Ed25519 passports, a scope-enforcing tool proxy, a PostgreSQL-backed hash-chained event ledger, human approvals, reversible workspace file writes, a small dashboard, and a JSON-RPC `tools/call` bridge. It is not a full MCP transport implementation, does not yet integrate LangGraph/CrewAI/OpenAI Agents SDK, and uses an in-process policy engine rather than OPA/Cedar. The file adapter is the only write integration.

## What works today

- **Agent passports:** short-lived signed credentials identify an agent, owner, model and prompt versions, sponsor, permitted tools, scopes, and expiry.
- **Intent firewall:** every proxied call requires a valid passport and is checked against tool and data-scope grants before execution. Denials are recorded.
- **Append-only action ledger:** each event includes its predecessor hash and a SHA-256 hash over canonical event fields. The verifier checks the full chain and its stored head.
- **Human approval:** `write_file` calls are queued; they never execute until an administrator approves them.
- **Reversible writes:** the runtime snapshots prior file contents and only rolls back if the current file still matches the version AgentLedger wrote, preventing clobbering later edits.
- **Dashboard:** issue a demo passport, queue and approve a write, inspect the ledger, verify the chain, and undo a write at `/`.

## Run locally

Requirements: Python 3.11+ (the container uses Python 3.12).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export AGENTLEDGER_ADMIN_TOKEN="replace-with-a-long-random-secret"
export AGENTLEDGER_SIGNING_KEY="$(python -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="))')"
uvicorn agentledger.main:app --reload
```

Open [http://localhost:8000](http://localhost:8000). The default local database is `./agentledger.db` (SQLite); production and Docker Compose use PostgreSQL. Startup fails if `AGENTLEDGER_ADMIN_TOKEN` is unset. The token is sent in the `X-Admin-Token` header. The signing key must be persisted across restarts or previously issued passports will no longer verify; if omitted, a new ephemeral key is generated at startup for local development.

### Docker Compose

```bash
cp .env.example .env
# Replace all placeholder credentials and set a persistent AGENTLEDGER_SIGNING_KEY.
docker compose up --build
```

The Compose stack exposes the app on port 8000 and persists PostgreSQL, workspace, and snapshot data in named volumes.

## API quick start

Issue a passport (keep the returned token secret):

```bash
curl -sS http://localhost:8000/v1/passports \
  -H "X-Admin-Token: $AGENTLEDGER_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "owner":"demo-team",
    "model_version":"model-v1",
    "prompt_version":"prompt-v1",
    "permitted_tools":["read_file","list_files","write_file"],
    "data_scopes":["filesystem:read","filesystem:write"],
    "sponsor":"security@example.com",
    "expires_in":900
  }'
```

Read and list operations execute after policy checks. A file write returns an approval ID and waits for a human:

```bash
curl -sS http://localhost:8000/v1/tools/call \
  -H "Authorization: Bearer $AGENT_PASSPORT" \
  -H "Content-Type: application/json" \
  -d '{"name":"write_file","arguments":{"path":"reports/summary.txt","content":"approved output"}}'

curl -sS http://localhost:8000/v1/approvals \
  -H "X-Admin-Token: $AGENTLEDGER_ADMIN_TOKEN"

curl -sS -X POST http://localhost:8000/v1/approvals/$APPROVAL_ID/decision \
  -H "X-Admin-Token: $AGENTLEDGER_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"decision":"approve"}'
```

The approval response includes the tool-execution event sequence. Roll it back with `POST /v1/actions/{sequence}/undo`. Other useful endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness |
| `GET /v1/public-key` | Passport verification key |
| `POST /v1/passports` | Issue a signed passport (admin) |
| `POST /v1/tools/call` | Invoke a guarded local tool |
| `POST /mcp` | JSON-RPC `tools/list` and `tools/call` bridge |
| `GET /v1/approvals` | List approvals (admin; file content redacted) |
| `GET /v1/approvals/{id}` | Review full pending operation (admin only) |
| `POST /v1/approvals/{id}/decision` | Approve or deny (admin) |
| `GET /v1/ledger/events` | Read recent ledger events (admin) |
| `GET /v1/ledger/verify` | Recompute and verify the entire hash chain (admin) |
| `POST /v1/actions/{sequence}/undo` | Safely reverse a file write (admin) |

Interactive API documentation is at `/docs`.

## Tests

```bash
pytest -q
```

The tests cover signed identity attribution, scope enforcement, workspace path traversal, human approval, rollback and rollback conflict handling, chain tampering detection, and the JSON-RPC bridge.

## Security and deployment notes

- Set unique `AGENTLEDGER_ADMIN_TOKEN` and persistent, randomly generated `AGENTLEDGER_SIGNING_KEY` secrets before deployment. Keep the signing key private; `/v1/public-key` only exposes its public counterpart.
- Put the service behind TLS and an authenticated administrative network. The dashboard does not store the admin token; it stays in the current tab.
- The approval table temporarily stores pending tool arguments because the approved operation must execute later. The dashboard redacts file contents, but database and filesystem access must still be restricted.
- The ledger detects modification of stored event payloads and broken links. A database administrator who can rewrite the entire database and head can recompute the chain; export or anchor ledger heads to an independently controlled store for stronger tamper resistance.
- Rollback snapshots are local files in the configured snapshot directory. Back them up and protect them with the same care as the workspace.
- The MVP does not claim sub-50 ms p95 policy latency or production-grade isolation. Measure under the intended database, workload, and network before using it as a control.

## Next milestones

- Add standard MCP transports and adapters for LangGraph, CrewAI, and the OpenAI Agents SDK.
- Support policy bundles backed by OPA or Cedar and policy-version attribution per decision.
- Add passport revocation, idle/task-completion scope decay, and credential rotation hooks.
- Add sandbox/digital-twin simulation for high-risk actions and more reversible adapters (for example database updates).
- Export and independently anchor ledger checkpoints; benchmark attribution coverage and p95 policy latency with pilot agents.

## Project layout

```text
agentledger/
  db.py          SQLAlchemy ledger, approval, and snapshot models
  ledger.py      Canonical event hashing and chain verification
  main.py        FastAPI proxy, passport issuance, approvals, and dashboard routes
  policy.py      Tool and data-scope authorization
  security.py    Ed25519 passport signing and verification
  storage.py     Confined workspace writes and reversible snapshots
tests/           Runtime, policy, ledger, rollback, and bridge tests
```
