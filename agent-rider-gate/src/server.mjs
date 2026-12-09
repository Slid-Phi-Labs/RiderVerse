// Agent Rider Gate — checks an agent's action before it runs, enforces a
// signed spend cap (Warrant), and files a signed, hash-chained receipt that
// names the rule it was checked against by that rule's source hash.
//
// Copyright (c) 2026 Slid Phi Labs, Inc. AGPL-3.0-or-later OR the Slid Phi Labs
// Commercial License. See ../LICENSE.

import http from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import pg from "pg";
import {
  issueWarrant,
  parseWarrant,
  verifyWarrant,
  issueActionReceipt,
  receiptHash,
  verifyActionReceiptSignature,
  canonicalJson,
} from "./narrow.ts";

const PORT = Number(process.env.PORT || 8080);
const WARRANT_SECRET = need("WARRANT_SIGNING_SECRET");
const RECEIPT_SECRET = need("RECEIPT_SIGNING_SECRET");
const ADMIN_TOKEN = need("GATE_ADMIN_TOKEN");
const ISSUER = process.env.GATE_ISSUER || "agent-rider-gate";
const MAX_TTL = Number(process.env.WARRANT_MAX_TTL_SECONDS || 86400);
const DEFAULT_RULE = "spend-control: amount_cents <= remaining_cap";

function need(name) {
  const v = process.env[name];
  if (!v || v.length < 32) {
    console.error(`[gate] ${name} must be set to at least 32 characters`);
    process.exit(1);
  }
  return v;
}

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  max: Number(process.env.PG_POOL_MAX || 10),
});

const SCHEMA = `
create table if not exists gate_spend (
  warrant_root text primary key,
  agent_id text not null,
  cap_cents bigint not null,
  spent_cents bigint not null default 0,
  updated_at timestamptz not null default now()
);
create table if not exists gate_receipts (
  receipt_hash text primary key,
  workflow_id text not null,
  step integer not null,
  agent_id text not null,
  decision text not null,
  receipt jsonb not null,
  created_at timestamptz not null default now(),
  unique (workflow_id, step)
);
create index if not exists gate_receipts_agent on gate_receipts (agent_id, created_at desc);
`;

const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const now = () => Math.floor(Date.now() / 1000);

function json(res, code, body) {
  const out = JSON.stringify(body);
  res.writeHead(code, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  res.end(out);
}

function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error("body_too_large"), { code: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("invalid_json"), { code: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function isAdmin(req) {
  const h = req.headers.authorization || "";
  const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
  const a = Buffer.from(sha256(tok));
  const b = Buffer.from(sha256(ADMIN_TOKEN));
  return tok.length > 0 && timingSafeEqual(a, b);
}

function warrantRoot(w) {
  return sha256(canonicalJson({ v: 1, kind: "warrant-root", authority: w.authority, issuer: ISSUER }));
}

const isCents = (n) => Number.isInteger(n) && n >= 0 && n <= 1e12;
const cleanId = (s) => typeof s === "string" && /^[A-Za-z0-9._:@-]{1,128}$/.test(s);

// POST /v1/warrants (admin): mint a signed spend cap for one agent.
async function mintWarrant(req, res) {
  if (!isAdmin(req)) return json(res, 401, { error: "unauthorized" });
  const b = await readBody(req);
  if (!cleanId(b.agent_id)) return json(res, 400, { error: "agent_id" });
  if (!isCents(b.max_cents)) return json(res, 400, { error: "max_cents" });
  const ttl = Number.isInteger(b.ttl_seconds) ? b.ttl_seconds : 3600;
  if (ttl < 600 || ttl > MAX_TTL) return json(res, 400, { error: "ttl_seconds", min: 600, max: MAX_TTL });
  const w = issueWarrant({ agent_id: b.agent_id, max_cents: b.max_cents, until: now() + ttl }, WARRANT_SECRET);
  return json(res, 201, { warrant: w, warrant_root: warrantRoot(w) });
}

// POST /v1/check: the agent asks before it acts.
// body: { warrant, workflow_id, action: { name, ... }, amount_cents, rule_source? }
async function check(req, res) {
  const b = await readBody(req);
  const w = parseWarrant(b.warrant);
  if (!w) return json(res, 400, { error: "warrant" });
  if (!cleanId(b.workflow_id)) return json(res, 400, { error: "workflow_id" });
  if (!b.action || typeof b.action !== "object" || typeof b.action.name !== "string" || !b.action.name) {
    return json(res, 400, { error: "action" });
  }
  const amount = b.amount_cents ?? 0;
  if (!isCents(amount)) return json(res, 400, { error: "amount_cents" });
  const ruleSource = typeof b.rule_source === "string" && b.rule_source ? b.rule_source : DEFAULT_RULE;
  const ruleHash = sha256(ruleSource);

  const v = verifyWarrant(w, now(), { secret: WARRANT_SECRET });
  const root = warrantRoot(w);
  const client = await pool.connect();
  try {
    await client.query("begin");
    // Serialize per workflow so steps chain in order.
    await client.query("select pg_advisory_xact_lock(hashtext($1))", [b.workflow_id]);

    let decision = "deny";
    let reason = v.ok ? null : v.error;
    let remaining = 0;
    let agentId = v.ok ? v.body.agent_id : String(w.authority?.agent_id ?? "unknown");

    if (v.ok) {
      const cap = v.body.max_cents;
      await client.query(
        `insert into gate_spend (warrant_root, agent_id, cap_cents) values ($1,$2,$3)
         on conflict (warrant_root) do nothing`,
        [root, agentId, cap],
      );
      const upd = await client.query(
        `update gate_spend set spent_cents = spent_cents + $2, updated_at = now()
         where warrant_root = $1 and spent_cents + $2 <= $3
         returning $3 - spent_cents as remaining`,
        [root, amount, cap],
      );
      if (upd.rowCount === 1) {
        decision = "allow";
        remaining = Number(upd.rows[0].remaining);
      } else {
        reason = "warrant_cap";
        const cur = await client.query("select $2::bigint - spent_cents as remaining from gate_spend where warrant_root = $1", [root, cap]);
        remaining = Number(cur.rows[0]?.remaining ?? 0);
      }
    }

    const prev = await client.query(
      "select receipt from gate_receipts where workflow_id = $1 order by step desc limit 1",
      [b.workflow_id],
    );
    const prevReceipt = prev.rows[0]?.receipt ?? null;
    if (prevReceipt && prevReceipt.agent_id !== agentId) {
      await client.query("rollback");
      return json(res, 409, { error: "workflow_agent_mismatch" });
    }
    const receipt = issueActionReceipt(
      prevReceipt,
      agentId,
      b.workflow_id,
      {
        name: b.action.name,
        params_hash: sha256(canonicalJson(b.action)),
        amount_cents: amount,
        decision,
        reason,
        rule_source_hash: ruleHash,
        warrant_root: root,
        remaining_cents: remaining,
      },
      now(),
      RECEIPT_SECRET,
      ISSUER,
    );
    const h = receiptHash(receipt);
    await client.query(
      `insert into gate_receipts (receipt_hash, workflow_id, step, agent_id, decision, receipt)
       values ($1,$2,$3,$4,$5,$6)`,
      [h, b.workflow_id, receipt.step, agentId, decision, receipt],
    );
    await client.query("commit");
    return json(res, decision === "allow" ? 200 : 403, {
      allow: decision === "allow",
      reason,
      remaining_cents: remaining,
      rule_source_hash: ruleHash,
      receipt_hash: h,
      receipt,
    });
  } catch (e) {
    await client.query("rollback").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

// POST /v1/receipts/verify: anyone holding the secret's operator can confirm a receipt.
async function verifyReceipt(req, res) {
  const b = await readBody(req);
  const r = b.receipt;
  const ok = verifyActionReceiptSignature(r, RECEIPT_SECRET);
  let stored = false;
  if (ok) {
    const q = await pool.query("select 1 from gate_receipts where receipt_hash = $1", [receiptHash(r)]);
    stored = q.rowCount === 1;
  }
  return json(res, 200, { valid: ok, on_file: stored, receipt_hash: ok ? receiptHash(r) : null });
}

// GET /v1/workflows/:id/receipts (admin): the full chain for one workflow.
async function listReceipts(req, res, workflowId) {
  if (!isAdmin(req)) return json(res, 401, { error: "unauthorized" });
  if (!cleanId(workflowId)) return json(res, 400, { error: "workflow_id" });
  const q = await pool.query("select receipt from gate_receipts where workflow_id = $1 order by step", [workflowId]);
  return json(res, 200, { workflow_id: workflowId, receipts: q.rows.map((r) => r.receipt) });
}

async function health(res) {
  try {
    await pool.query("select 1");
    return json(res, 200, { ok: true, service: "agent-rider-gate" });
  } catch {
    return json(res, 503, { ok: false, error: "database_unavailable" });
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const p = url.pathname;
  try {
    if (req.method === "GET" && p === "/health") return await health(res);
    if (req.method === "GET" && p === "/") {
      return json(res, 200, {
        service: "agent-rider-gate",
        endpoints: ["POST /v1/warrants (admin)", "POST /v1/check", "POST /v1/receipts/verify", "GET /v1/workflows/:id/receipts (admin)", "GET /health"],
        docs: "https://github.com/Slid-Phi-Labs/RiderVerse/tree/main/agent-rider-gate",
      });
    }
    if (req.method === "POST" && p === "/v1/warrants") return await mintWarrant(req, res);
    if (req.method === "POST" && p === "/v1/check") return await check(req, res);
    if (req.method === "POST" && p === "/v1/receipts/verify") return await verifyReceipt(req, res);
    const m = p.match(/^\/v1\/workflows\/([^/]+)\/receipts$/);
    if (req.method === "GET" && m) return await listReceipts(req, res, decodeURIComponent(m[1]));
    return json(res, 404, { error: "not_found" });
  } catch (e) {
    const code = e.code === 413 || e.code === 400 ? e.code : 500;
    if (code === 500) console.error("[gate]", e);
    return json(res, code, { error: code === 500 ? "internal" : e.message });
  }
});

async function start() {
  for (let i = 0; i < 30; i++) {
    try {
      await pool.query(SCHEMA);
      break;
    } catch (e) {
      if (i === 29) throw e;
      console.log("[gate] waiting for database...");
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  // Bind dual-stack ("::") so Railway private networking (IPv6) reaches the
  // gate; fall back to IPv4 where the host has no IPv6.
  const listen = (host) => server.listen(PORT, host, () => console.log(`[gate] listening on ${host} port ${PORT}`));
  server.once("error", (e) => {
    if (e.code === "EAFNOSUPPORT") listen("0.0.0.0");
    else throw e;
  });
  listen(process.env.HOST || "::");
}

process.on("SIGTERM", () => server.close(() => pool.end().then(() => process.exit(0))));
start().catch((e) => {
  console.error("[gate] failed to start", e);
  process.exit(1);
});
