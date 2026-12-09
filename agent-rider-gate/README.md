# Deploy and Host Agent Rider Gate with Railway

Agent Rider Gate is a small service your AI agent calls before it acts. It checks the action against a signed spend cap (a Warrant), allows or refuses it, and files a signed, hash-chained receipt that names the rule it was checked against by that rule's source hash. Agents get a hard spending limit, and you get a tamper-evident record of every decision.

## About Hosting Agent Rider Gate

Hosting Agent Rider Gate means running one Node.js service next to a PostgreSQL database. The gate holds three generated secrets: one signs Warrants, one signs receipts, and one admin token mints Warrants. Postgres keeps the spend ledger and every receipt, so it needs a persistent volume. Each check runs in one database transaction with a per-workflow lock, so parallel calls can never spend past a cap. The gate reaches Postgres over Railway's private network, exposes a `/health` readiness endpoint that also checks the database, and needs no outside services, API keys or accounts to run.

## Common Use Cases

- Give an autonomous agent a hard dollar limit before it can buy API credits, cloud resources or goods
- Require a check-and-receipt step before an agent sends money, places an order or calls a paid tool
- Keep an auditable, signed record of every action an agent took or was refused, per workflow
- Hand a sub-agent a time-limited budget that expires on its own

## Dependencies for Agent Rider Gate Hosting

- Node.js 22.18 or later (the service runs TypeScript source directly)
- PostgreSQL 16 with a persistent volume

### Deployment Dependencies

- Source code: https://github.com/Slid-Phi-Labs/RiderVerse/tree/main/agent-rider-gate
- Agent Rider: https://agentrider.fly.dev
- Slid Phi Labs: https://www.slidphilabs.com

### Implementation Details

Mint a Warrant for an agent (admin token from the `GATE_ADMIN_TOKEN` variable):

```bash
curl -X POST https://YOUR-GATE/v1/warrants \
  -H "Authorization: Bearer $GATE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"research-agent","max_cents":2500,"ttl_seconds":86400}'
```

Before each action, the agent asks the gate and only proceeds when `allow` is true:

```bash
curl -X POST https://YOUR-GATE/v1/check \
  -H "Content-Type: application/json" \
  -d '{"warrant": WARRANT_JSON, "workflow_id":"run-42",
       "action":{"name":"buy_api_credits","vendor":"example"},
       "amount_cents":300, "rule_source":"amount_cents <= remaining_cap"}'
```

The reply carries `allow`, `reason`, `remaining_cents`, `rule_source_hash` and a signed `receipt`. Receipts in one workflow chain by hash (`prev_receipt`), refusals included. `POST /v1/receipts/verify` confirms a receipt's signature and that it is on file; `GET /v1/workflows/{id}/receipts` (admin) returns the whole chain.

Variables: `DATABASE_URL` (references the Postgres service), `WARRANT_SIGNING_SECRET`, `RECEIPT_SIGNING_SECRET` and `GATE_ADMIN_TOKEN` (all generated, 64 characters), and optional `WARRANT_MAX_TTL_SECONDS` (longest Warrant lifetime the gate will mint, default 86400).

### Why Deploy Agent Rider Gate on Railway?

Railway is a singular platform to deploy your infrastructure stack. Railway will host your infrastructure so you don't have to deal with configuration, while allowing you to vertically and horizontally scale it.

By deploying Agent Rider Gate on Railway, you are one step closer to supporting a complete full-stack application with minimal burden. Host your servers, databases, AI agents, and more on Railway.

## Run locally

```bash
npm ci
DATABASE_URL=postgres://... WARRANT_SIGNING_SECRET=... RECEIPT_SIGNING_SECRET=... GATE_ADMIN_TOKEN=... npm start
DATABASE_URL=postgres://... npm test   # end-to-end tests against a real Postgres
```

## License

AGPL-3.0-or-later OR the Slid Phi Labs Commercial License. Copyright (c) 2026 Slid Phi Labs, Inc.
