# AgentLedger

**A passport, flight recorder, and circuit breaker for AI agents.** AgentLedger puts an identity-checked policy gate between an agent and its tools, records actions in a tamper-evident hash chain, requires a human to approve writes, and can safely reverse a file write.

## Live demo

[Open AgentLedger](https://agentledger-4oa8.onrender.com)

The dashboard includes two runnable demo bots: **Workspace Scout** can only list and read workspace files, while **Approval Writer** can only request file writes, which remain blocked until a human approves them. These are deterministic demo clients; no external model or API key is required. Enter the admin token from Render's service **Environment** settings to launch bots and manage approvals.

The free Render demo may sleep when idle, so the first request can take about 50 seconds to wake. Its SQLite database and workspace are temporary; do not use the demo for data that must persist.

## Run AgentLedger in one click

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/suryandugy-glitch/AgentLedger)

Render uses the included `render.yaml` blueprint to build the Docker image, create a hosted web service, generate an admin token, and deploy it. The admin token is available in the service's **Environment** settings for admin API requests. Each push to `main` triggers a new Render deployment.

The GitHub Actions workflow runs the test suite and builds the Docker image on pushes to `main` and pull requests.

> **MVP status:** this is a runnable, single-service MVP with signed Ed25519 passports, a scope-enforcing tool proxy, a SQLAlchemy-backed hash-chained event ledger (SQLite by default; PostgreSQL when configured), human approvals, reversible workspace file writes, runnable scoped demo bots, a small dashboard, and a JSON-RPC `tools/call` bridge. It is not a full MCP transport implementation, does not yet integrate LangGraph/CrewAI/OpenAI Agents SDK, and uses an in-process policy engine rather than OPA/Cedar. The file adapter is the only write integration.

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

Open [http://localhost:8000](http://localhost:8000). The default local database is `./agentledger.db` (SQLite). Docker Compose configures PostgreSQL; other deployments can use PostgreSQL by setting `AGENTLEDGER_DATABASE_URL`. Startup fails if `AGENTLEDGER_ADMIN_TOKEN` is unset. The token is sent in the `X-Admin-Token` header. The signing key must be persisted across restarts or previously issued passports will no longer verify; if omitted, a new ephemeral key is generated at startup for local development.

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
- The Render free demo uses ephemeral storage and may sleep when idle. Use persistent database and file storage for anything beyond a disposable demo.
- The MVP does not claim sub-50 ms p95 policy latency or production-grade isolation. Measure under the intended database, workload, and network before using this as a control.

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