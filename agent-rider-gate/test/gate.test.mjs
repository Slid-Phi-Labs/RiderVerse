// End-to-end test: starts the real server against a real Postgres.
// Run: DATABASE_URL=postgres://... npm test
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";

const PORT = 18000 + Math.floor(Math.random() * 1000);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = randomBytes(24).toString("hex");
let proc;

before(async () => {
  if (!process.env.DATABASE_URL) throw new Error("set DATABASE_URL to run the tests");
  proc = spawn(process.execPath, ["src/server.mjs"], {
    env: {
      ...process.env,
      PORT: String(PORT),
      WARRANT_SIGNING_SECRET: randomBytes(32).toString("hex"),
      RECEIPT_SIGNING_SECRET: randomBytes(32).toString("hex"),
      GATE_ADMIN_TOKEN: ADMIN,
    },
    stdio: "inherit",
  });
  for (let i = 0; i < 50; i++) {
    try {
      const r = await fetch(`${BASE}/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("server did not become healthy");
});

after(() => proc?.kill("SIGTERM"));

const post = (path, body, token) =>
  fetch(BASE + path, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  }).then(async (r) => ({ status: r.status, body: await r.json() }));

test("health reports the database", async () => {
  const r = await fetch(`${BASE}/health`);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).ok, true);
});

test("minting a warrant requires the admin token", async () => {
  const r = await post("/v1/warrants", { agent_id: "a1", max_cents: 100 });
  assert.equal(r.status, 401);
});

test("spend cap is enforced and every check files a chained, signed receipt", async () => {
  const wf = `wf-${randomBytes(4).toString("hex")}`;
  const m = await post("/v1/warrants", { agent_id: "agent-7", max_cents: 500, ttl_seconds: 3600 }, ADMIN);
  assert.equal(m.status, 201);
  const warrant = m.body.warrant;

  const a = await post("/v1/check", { warrant, workflow_id: wf, action: { name: "buy_api_credits", vendor: "x" }, amount_cents: 300, rule_source: "amount_cents <= cap" });
  assert.equal(a.status, 200);
  assert.equal(a.body.allow, true);
  assert.equal(a.body.remaining_cents, 200);
  assert.equal(a.body.receipt.step, 0);
  assert.match(a.body.rule_source_hash, /^[0-9a-f]{64}$/);

  const b = await post("/v1/check", { warrant, workflow_id: wf, action: { name: "buy_api_credits" }, amount_cents: 300 });
  assert.equal(b.status, 403);
  assert.equal(b.body.allow, false);
  assert.equal(b.body.reason, "warrant_cap");
  assert.equal(b.body.receipt.step, 1);
  assert.equal(b.body.receipt.prev_receipt, a.body.receipt_hash);

  const c = await post("/v1/check", { warrant, workflow_id: wf, action: { name: "buy_api_credits" }, amount_cents: 200 });
  assert.equal(c.body.allow, true);
  assert.equal(c.body.remaining_cents, 0);

  const v = await post("/v1/receipts/verify", { receipt: a.body.receipt });
  assert.deepEqual([v.body.valid, v.body.on_file], [true, true]);

  const tampered = { ...a.body.receipt, action: { ...a.body.receipt.action, amount_cents: 1 } };
  const t = await post("/v1/receipts/verify", { receipt: tampered });
  assert.equal(t.body.valid, false);

  const list = await fetch(`${BASE}/v1/workflows/${wf}/receipts`, { headers: { authorization: `Bearer ${ADMIN}` } }).then((r) => r.json());
  assert.equal(list.receipts.length, 3);
});

test("a forged warrant is refused, and the refusal is still on record", async () => {
  const m = await post("/v1/warrants", { agent_id: "agent-8", max_cents: 100 }, ADMIN);
  const forged = { ...m.body.warrant, authority: { ...m.body.warrant.authority, max_cents: 999999 } };
  const r = await post("/v1/check", { warrant: forged, workflow_id: `wf-${randomBytes(4).toString("hex")}`, action: { name: "wire" }, amount_cents: 50000 });
  assert.equal(r.status, 403);
  assert.equal(r.body.reason, "warrant_sig_invalid");
  assert.equal(r.body.receipt.action.decision, "deny");
});

test("concurrent checks never overspend the cap", async () => {
  const m = await post("/v1/warrants", { agent_id: "agent-9", max_cents: 1000 }, ADMIN);
  const results = await Promise.all(
    Array.from({ length: 20 }, (_, i) =>
      post("/v1/check", { warrant: m.body.warrant, workflow_id: `par-${i}-${randomBytes(3).toString("hex")}`, action: { name: "call" }, amount_cents: 100 }),
    ),
  );
  assert.equal(results.filter((r) => r.body.allow).length, 10);
});
