/**
 * Narrow warrant — spend may only shrink.
 *
 * Lab-owned. Biscuit's idea (offline attenuation, never widen), our token.
 * Authority names an agent and a cap in integer cents. Each hop must lower
 * max_cents and not extend until. Delegatee presents the full chain; stripping
 * to an earlier hop would impersonate that hop's agent_id, which they are not.
 *
 * Law: cuni/examples/laws/spend-control.cuni — amount <= cap.
 */

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export type WarrantBody = {
  agent_id: string;
  max_cents: number;
  until: number;
  /** M-09 (2026-11-18): hop binding — the agent_id that delegated this
   * hop. Set by attenuate() to the previous holder's agent_id; absent on
   * legacy hops, which still verify (present values only are checked). */
  delegated_by?: string;
};

export type WarrantSignature = {
  alg: "HS256";
  sig: string;
};

export type Warrant = {
  v: 1;
  kind: "spl-narrow";
  authority: WarrantBody;
  hops: WarrantBody[];
  /** W-1 fix (2026-11-17): HMAC-SHA256 over the canonical warrant
   * ({v, kind, authority, hops}), mirroring warrant-crossmint/warrant.py.
   * Absent on unsigned (legacy) warrants. */
  signature?: WarrantSignature;
};

/**
 * Clock-skew bound (M-11 fix, 2026-11-17).
 *
 * Issuer and verifier clocks MUST be synchronized (NTP) to within this
 * bound. Enforcement is fail-closed in one direction only: a warrant is
 * refused once `now + CLOCK_SKEW_LEEWAY_SECONDS >= until` — i.e. 300 s
 * BEFORE its nominal expiry. That bounds the dangerous case (the
 * verifier's clock lagging the issuer's): even a verifier 300 s behind
 * never accepts a warrant past its true expiry. A verifier whose clock
 * runs ahead refuses valid warrants slightly early — an availability
 * cost, never a security hole. Beyond 300 s of skew, valid warrants may
 * be refused early; the fix is NTP, not a bigger leeway.
 */
export const CLOCK_SKEW_LEEWAY_SECONDS = 300;

function intCents(n: unknown): number {
  if (typeof n !== "number" || !Number.isFinite(n) || !Number.isInteger(n) || n < 0) {
    throw new Error("warrant_cents");
  }
  return n;
}

function intUntil(n: unknown): number {
  if (typeof n !== "number" || !Number.isFinite(n) || !Number.isInteger(n) || n <= 0) {
    throw new Error("warrant_until");
  }
  return n;
}

function body(raw: WarrantBody): WarrantBody {
  if (!raw || typeof raw.agent_id !== "string" || !raw.agent_id) {
    throw new Error("warrant_agent");
  }
  const out: WarrantBody = {
    agent_id: raw.agent_id,
    max_cents: intCents(raw.max_cents),
    until: intUntil(raw.until),
  };
  // M-09: preserve a present delegated_by (validated as a string); a
  // non-string value is a malformed warrant, not a missing binding.
  if (raw.delegated_by !== undefined) {
    if (typeof raw.delegated_by !== "string" || !raw.delegated_by) {
      throw new Error("warrant_delegated_by");
    }
    out.delegated_by = raw.delegated_by;
  }
  return out;
}

export function issueWarrant(authority: WarrantBody, secret?: string): Warrant {
  const w: Warrant = { v: 1, kind: "spl-narrow", authority: body(authority), hops: [] };
  return secret !== undefined ? signWarrant(w, secret) : w;
}

function last(w: Warrant): WarrantBody {
  return w.hops.length ? w.hops[w.hops.length - 1] : w.authority;
}

// W-1: HMAC-SHA256 signatures (2026-11-17). Mirror of
// warrant-crossmint/warrant.py — the canonical form must agree byte for
// byte, or a signature made in one language fails in the other.
// ---------------------------------------------------------------------------

/** Canonical JSON: sorted keys, tight separators, no whitespace.
 * Matches Python json.dumps(sort_keys=True, separators=(",", ":"),
 * ensure_ascii=True) for ASCII input. Warrant fields are ASCII-only by
 * the guard in signWarrant, so the two agree byte for byte. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

function unsignedCopy(w: Warrant): Record<string, unknown> {
  return { v: w.v, kind: w.kind, authority: w.authority, hops: w.hops };
}

function checkAscii(w: Warrant): void {
  for (const hop of [w.authority, ...w.hops]) {
    // eslint-disable-next-line no-control-regex
    if (/[^\x00-\x7F]/.test(hop.agent_id)) throw new Error("warrant_agent_non_ascii");
    if (hop.delegated_by !== undefined) {
      // eslint-disable-next-line no-control-regex
      if (/[^\x00-\x7F]/.test(hop.delegated_by)) throw new Error("warrant_agent_non_ascii");
    }
  }
}

/** Attach an HMAC-SHA256 signature over the canonical warrant. The secret
 * is the issuer's warrant-signing secret; it is never stored or logged
 * here. Returns a new warrant; the input is not mutated. */
export function signWarrant(w: Warrant, secret: string): Warrant {
  if (!secret) throw new Error("warrant_signing_secret");
  if (!w || w.kind !== "spl-narrow" || w.v !== 1) throw new Error("warrant_kind");
  body(w.authority);
  w.hops.forEach(body);
  checkAscii(w);
  const sig = createHmac("sha256", secret).update(canonicalJson(unsignedCopy(w)), "utf8").digest("hex");
  return { ...unsignedCopy(w), signature: { alg: "HS256", sig } } as Warrant;
}

/** True only when `w` carries a well-formed HS256 signature that verifies
 * under `secret`. False on any defect — never throws. */
export function verifyWarrantSignature(w: unknown, secret: string): boolean {
  try {
    if (!w || typeof w !== "object") return false;
    const o = w as Record<string, unknown>;
    const sig = o.signature as Record<string, unknown> | undefined;
    if (!sig || sig.alg !== "HS256" || typeof sig.sig !== "string") return false;
    const expect = createHmac("sha256", secret)
      .update(canonicalJson(unsignedCopy(o as unknown as Warrant)), "utf8")
      .digest("hex");
    const a = Buffer.from(expect, "utf8");
    const b = Buffer.from(sig.sig as string, "utf8");
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function attenuate(w: Warrant, next: WarrantBody, secret?: string): Warrant {
  if (!w || w.kind !== "spl-narrow" || w.v !== 1) {
    throw new Error("warrant_kind");
  }
  const hop = body(next);
  const prev = last(w);
  if (hop.max_cents > prev.max_cents) {
    throw new Error("warrant_widen_cents");
  }
  if (hop.until > prev.until) {
    throw new Error("warrant_widen_until");
  }
  // M-09: bind the hop to its delegator. Any caller-supplied delegated_by
  // is overwritten — the binding is the previous holder, by construction,
  // never the delegatee's claim about who delegated to them.
  hop.delegated_by = prev.agent_id;
  const out: Warrant = { ...w, hops: [...w.hops, hop] };
  if (secret !== undefined) return signWarrant(out, secret);
  // No secret: the old signature does not cover the new hop, so it is
  // dropped. The result is an unsigned warrant, which a configured
  // verifier denies as "warrant_unsigned".
  const { signature: _dropped, ...unsigned } = out;
  return unsigned as Warrant;
}

/** One entry of the published warrant root log (see lib/root-log.ts).
 * verifyWarrant takes entries structurally so this module never imports
 * the log class (no import cycle: root-log.ts imports canonicalJson
 * from here). */
export type RootLogEntryInput = {
  seq: number;
  prev: string;
  payload: Record<string, unknown>;
  entry_hash: string;
};

/** Verify a root-log entry chain (hashes, sequence, prev linkage) and
 * check whether a warrant root is revoked in it. Returns "ok",
 * "revoked", or "log_unavailable" (any structural defect fails closed).
 * Pure — no I/O; the caller supplies the entries (e.g. RootLog entries). */
export function checkWarrantRootLog(
  entries: unknown,
  authority: WarrantBody,
  issuer = "agentrider.dev",
): "ok" | "revoked" | "log_unavailable" {
  try {
    if (!Array.isArray(entries)) return "log_unavailable";
    let prev = "GENESIS";
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i] as RootLogEntryInput;
      if (!e || typeof e !== "object") return "log_unavailable";
      if (e.seq !== i) return "log_unavailable";
      if (e.prev !== prev) return "log_unavailable";
      if (!e.payload || typeof e.payload !== "object") return "log_unavailable";
      const expect = createHash("sha256")
        .update(canonicalJson({ seq: e.seq, prev: e.prev, payload: e.payload }), "utf8")
        .digest("hex");
      if (typeof e.entry_hash !== "string" || e.entry_hash !== expect) {
        return "log_unavailable";
      }
      prev = e.entry_hash;
    }
    const root = createHash("sha256")
      .update(
        canonicalJson({
          v: 1,
          kind: "warrant-root",
          authority: body(authority),
          issuer,
        }),
        "utf8",
      )
      .digest("hex");
    for (const e of entries as RootLogEntryInput[]) {
      const p = e.payload as Record<string, unknown>;
      if (p.kind === "warrant-revocation" && p.root === root) return "revoked";
    }
    return "ok";
  } catch {
    return "log_unavailable";
  }
}

export function verifyWarrant(
  w: Warrant,
  nowUnix = Math.floor(Date.now() / 1000),
  opts: { secret?: string; rootLog?: { entries: unknown; issuer?: string } } = {},
): { ok: true; body: WarrantBody } | { ok: false; error: string } {
  try {
    if (!w || w.kind !== "spl-narrow" || w.v !== 1) {
      return { ok: false, error: "warrant_kind" };
    }
    // W-1 signature rules (fail-closed whenever verification is
    // configured): signed + secret -> must verify; signed + no secret ->
    // unverifiable; unsigned + secret -> denied; unsigned + no secret ->
    // legacy structure-only path.
    const secret = opts.secret;
    if (w.signature !== undefined) {
      if (secret === undefined) return { ok: false, error: "warrant_sig_unverifiable" };
      if (!verifyWarrantSignature(w, secret)) return { ok: false, error: "warrant_sig_invalid" };
    } else if (secret !== undefined) {
      return { ok: false, error: "warrant_unsigned" };
    }
    // Item 7 (2026-11-18): when a root log is supplied, its chain must
    // verify and the warrant's root must not be revoked. An unverifiable
    // log fails closed — a missing/tampered log never degrades to "ok".
    if (opts.rootLog !== undefined) {
      const rootCheck = checkWarrantRootLog(
        opts.rootLog.entries,
        w.authority,
        opts.rootLog.issuer ?? "agentrider.dev",
      );
      if (rootCheck === "log_unavailable") {
        return { ok: false, error: "warrant_root_log_unavailable" };
      }
      if (rootCheck === "revoked") return { ok: false, error: "warrant_revoked" };
    }
    const chain = [body(w.authority), ...w.hops.map(body)];
    for (let i = 1; i < chain.length; i++) {
      if (chain[i].max_cents > chain[i - 1].max_cents) {
        return { ok: false, error: "warrant_widen_cents" };
      }
      if (chain[i].until > chain[i - 1].until) {
        return { ok: false, error: "warrant_widen_until" };
      }
      // M-09: a PRESENT delegated_by must name the previous holder.
      // Absent (legacy hops) still verifies — the binding is enforced
      // only where it is claimed.
      if (
        chain[i].delegated_by !== undefined &&
        chain[i].delegated_by !== chain[i - 1].agent_id
      ) {
        return { ok: false, error: "warrant_hop_binding" };
      }
    }
    const cur = chain[chain.length - 1];
    // M-11: fail 300 s before nominal expiry (see CLOCK_SKEW_LEEWAY_SECONDS).
    if (nowUnix + CLOCK_SKEW_LEEWAY_SECONDS >= cur.until) {
      return { ok: false, error: "warrant_expired" };
    }
    return { ok: true, body: cur };
  } catch (e) {
    return { ok: false, error: (e as Error).message || "warrant_invalid" };
  }
}

/** Remaining cap in integer cents — spend-control.cuni.
 * With a verifier-owned ledger, pass the ledger's spend-to-date and the
 * result is cap-minus-spent; without it, the cap itself (legacy). */
export function remainingCents(w: Warrant, spentCents = 0): number {
  const v = verifyWarrant(w);
  return v.ok ? Math.max(0, v.body.max_cents - spentCents) : 0;
}

export function parseWarrant(raw: unknown): Warrant | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  if (o.kind !== "spl-narrow" || o.v !== 1) return null;
  if (!o.authority || typeof o.authority !== "object") return null;
  if (!Array.isArray(o.hops)) return null;
  try {
    const w: Warrant = {
      v: 1,
      kind: "spl-narrow",
      authority: body(o.authority as WarrantBody),
      hops: (o.hops as WarrantBody[]).map(body),
    };
    // Preserve a well-formed signature so a parsed warrant can still be
    // signature-verified. A malformed signature field is dropped (the
    // warrant then verifies as unsigned, which a configured verifier
    // denies) rather than smuggled through.
    const sig = o.signature as Record<string, unknown> | undefined;
    if (sig && sig.alg === "HS256" && typeof sig.sig === "string") {
      w.signature = { alg: "HS256", sig: sig.sig };
    }
    return w;
  } catch {
    return null;
  }
}

/** Credits-flag gate (item 7, 2026-11-18) — PREPARED, NOT FLIPPED.
 * Pure helper for the RIDER_REQUIRE_SIGNED_WARRANT flag (default OFF).
 * - requireSigned off -> {ok:true} (zero behavior change).
 * - on + no warrant -> {ok:false, error:"warrant_required"}.
 * - on + warrant without a signature -> {ok:false, error:"warrant_unsigned"}.
 * - on + warrant with a signature that does not verify under `secret`
 *   (or no secret to verify against) -> {ok:false, error:"warrant_sig_invalid"}.
 * - on + valid signed warrant -> {ok:true}.
 * Callers pass the flag state explicitly; this helper never reads env. */
export function requireSignedWarrantCheck(args: {
  warrant?: Warrant | null;
  secret?: string;
  requireSigned: boolean;
}): { ok: true } | { ok: false; error: string } {
  if (!args.requireSigned) return { ok: true };
  const w = args.warrant;
  if (!w) return { ok: false, error: "warrant_required" };
  if (w.signature === undefined) return { ok: false, error: "warrant_unsigned" };
  if (!args.secret || !verifyWarrantSignature(w, args.secret)) {
    return { ok: false, error: "warrant_sig_invalid" };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// #14 (2026-11-18): receipt-chained execution — mirror of
// warrant-crossmint/receipt_chain.py. An agent's next externally visible
// action is admissible ONLY if it presents a valid signed receipt for its
// previous action, issued by the gateway/service that executed it (the
// issuer holds the receipt secret; the agent never does). The gate, not
// audit logging, halts step-skipping, replay, forgery, and wrong-agent
// presentations at the boundary. Fixed vectors are asserted in
// narrow.selftest.mjs and match the Python suite byte for byte.
// ---------------------------------------------------------------------------

export type ActionReceipt = {
  v: 1;
  kind: "action-receipt";
  agent_id: string;
  workflow_id: string;
  step: number;
  action: Record<string, unknown>;
  prev_receipt: string | null;
  issued_at: number;
  issuer: string;
  signature?: WarrantSignature;
};

export const RECEIPT_FRESHNESS_SECONDS = 600;

export function receiptHash(r: ActionReceipt): string {
  const { signature: _dropped, ...unsigned } = r as Record<string, unknown>;
  return createHash("sha256").update(canonicalJson(unsigned), "utf8").digest("hex");
}

function isHex64(s: unknown): boolean {
  return typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
}

export function signActionReceipt(
  r: Omit<ActionReceipt, "signature">,
  secret: string,
): ActionReceipt {
  if (!secret) throw new Error("receipt_signing_secret");
  if (!r || r.kind !== "action-receipt" || r.v !== 1) throw new Error("receipt_kind");
  if (!r.agent_id) throw new Error("receipt_agent");
  if (!r.workflow_id) throw new Error("receipt_workflow");
  if (!Number.isInteger(r.step) || r.step < 0) throw new Error("receipt_step");
  if (!r.action || typeof r.action !== "object" || typeof r.action.name !== "string" || !r.action.name) {
    throw new Error("receipt_action");
  }
  if (r.step === 0) {
    if (r.prev_receipt !== null) throw new Error("receipt_prev");
  } else if (!isHex64(r.prev_receipt)) {
    throw new Error("receipt_prev");
  }
  if (!Number.isInteger(r.issued_at) || r.issued_at < 0) throw new Error("receipt_issued_at");
  const sig = createHmac("sha256", secret)
    .update(canonicalJson(r), "utf8")
    .digest("hex");
  return { ...r, signature: { alg: "HS256", sig } };
}

export function verifyActionReceiptSignature(r: unknown, secret: string): boolean {
  try {
    if (!r || typeof r !== "object") return false;
    const o = r as Record<string, unknown>;
    const sig = o.signature as Record<string, unknown> | undefined;
    if (!sig || sig.alg !== "HS256" || typeof sig.sig !== "string") return false;
    const { signature: _dropped, ...unsigned } = o;
    const expect = createHmac("sha256", secret)
      .update(canonicalJson(unsigned), "utf8")
      .digest("hex");
    const a = Buffer.from(expect, "utf8");
    const b = Buffer.from(sig.sig as string, "utf8");
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

/** Issue the receipt for the next step of a workflow. The step number and
 * the prev_receipt hash are derived from the previous receipt, never
 * caller-supplied. */
export function issueActionReceipt(
  prevReceipt: ActionReceipt | null,
  agentId: string,
  workflowId: string,
  action: Record<string, unknown>,
  issuedAt: number,
  secret: string,
  issuer = "agentrider.dev",
): ActionReceipt {
  const step = prevReceipt === null ? 0 : prevReceipt.step + 1;
  const prevHash = prevReceipt === null ? null : receiptHash(prevReceipt);
  return signActionReceipt(
    {
      v: 1,
      kind: "action-receipt",
      agent_id: agentId,
      workflow_id: workflowId,
      step,
      action,
      prev_receipt: prevHash,
      issued_at: issuedAt,
      issuer,
    },
    secret,
  );
}

function receiptStructuralError(r: unknown): string | null {
  if (!r || typeof r !== "object") return "receipt_invalid";
  const o = r as Record<string, unknown>;
  if (o.kind !== "action-receipt" || o.v !== 1) return "receipt_invalid";
  if (typeof o.agent_id !== "string" || !o.agent_id) return "receipt_invalid";
  if (typeof o.workflow_id !== "string" || !o.workflow_id) return "receipt_invalid";
  if (!Number.isInteger(o.step) || (o.step as number) < 0) return "receipt_invalid";
  const action = o.action as Record<string, unknown> | undefined;
  if (!action || typeof action !== "object" || typeof action.name !== "string" || !action.name) {
    return "receipt_invalid";
  }
  if ((o.step as number) === 0) {
    if (o.prev_receipt !== null) return "receipt_invalid";
  } else if (!isHex64(o.prev_receipt)) {
    return "receipt_invalid";
  }
  if (!Number.isInteger(o.issued_at) || (o.issued_at as number) < 0) return "receipt_invalid";
  return null;
}

/** The #14 gate. In-memory state (workflow -> last admitted step/hash +
 * consumed receipt hashes); a durable gateway persists this the same way
 * the spend ledger persists. Errors mirror receipt_chain.py exactly:
 * receipt_missing / receipt_invalid / receipt_step_skip / receipt_replay.
 */
export class ReceiptChainGate {
  private secret: string;
  private freshnessSeconds: number;
  private workflows = new Map<string, { lastStep: number; lastHash: string }>();
  private seenHashes = new Set<string>();

  constructor(secret: string, freshnessSeconds = RECEIPT_FRESHNESS_SECONDS) {
    if (!secret) throw new Error("receipt_signing_secret");
    this.secret = secret;
    this.freshnessSeconds = freshnessSeconds;
  }

  expectedStep(workflowId: string): number {
    const st = this.workflows.get(workflowId);
    return st === undefined ? 0 : st.lastStep + 1;
  }

  check(
    agentId: string,
    workflowId: string,
    receipt: unknown,
    now = Math.floor(Date.now() / 1000),
  ): { ok: true; step: number; receipt_hash: string } | { ok: false; error: string } {
    if (receipt === null || receipt === undefined) {
      return { ok: false, error: "receipt_missing" };
    }
    const structural = receiptStructuralError(receipt);
    if (structural !== null) return { ok: false, error: structural };
    const r = receipt as ActionReceipt;
    if (r.agent_id !== agentId) return { ok: false, error: "receipt_invalid" };
    if (r.workflow_id !== workflowId) return { ok: false, error: "receipt_invalid" };
    if (!verifyActionReceiptSignature(r, this.secret)) {
      return { ok: false, error: "receipt_invalid" };
    }
    if (now - r.issued_at > this.freshnessSeconds || r.issued_at > now + 300) {
      return { ok: false, error: "receipt_invalid" };
    }
    const h = receiptHash(r);
    if (this.seenHashes.has(h)) return { ok: false, error: "receipt_replay" };
    const expected = this.expectedStep(workflowId);
    if (r.step < expected) return { ok: false, error: "receipt_replay" };
    if (r.step > expected) return { ok: false, error: "receipt_step_skip" };
    const st = this.workflows.get(workflowId);
    if (r.step === 0) {
      if (r.prev_receipt !== null) return { ok: false, error: "receipt_invalid" };
    } else if (st === undefined || r.prev_receipt !== st.lastHash) {
      return { ok: false, error: "receipt_step_skip" };
    }
    return { ok: true, step: r.step, receipt_hash: h };
  }

  admit(
    agentId: string,
    workflowId: string,
    receipt: unknown,
    now = Math.floor(Date.now() / 1000),
  ): { ok: true; step: number; receipt_hash: string } | { ok: false; error: string } {
    const res = this.check(agentId, workflowId, receipt, now);
    if (!res.ok) return res;
    this.seenHashes.add(res.receipt_hash);
    this.workflows.set(workflowId, { lastStep: res.step, lastHash: res.receipt_hash });
    return res;
  }
}

// ---------------------------------------------------------------------------
// #19 (2026-11-18): whole-chain delegation verification — mirror of
// warrant-crossmint/delegation_chain.py. The agent submits its whole
// delegation chain as ONE signed object; the verifier checks the whole
// chain at once (scope subset, depth, revocation, terminal coverage) and
// a pass yields a short-lived signed admission ticket. ONLY ticketed
// actions are admitted. Fixed vectors are asserted in narrow.selftest.mjs
// and match the Python suite byte for byte.
// ---------------------------------------------------------------------------

export type DelegationLink = {
  delegator: string;
  delegatee: string;
  scope: string[];
  until: number;
};

export type DelegationChain = {
  v: 1;
  kind: "delegation-chain";
  root: { agent_id: string; scope: string[]; until: number };
  links: DelegationLink[];
  signature?: WarrantSignature;
};

export type AdmissionTicket = {
  v: 1;
  kind: "admission-ticket";
  chain_hash: string;
  agent_id: string;
  action: string;
  scope: string[];
  expires_at: number;
  signature?: WarrantSignature;
};

export const DELEGATION_MAX_DEPTH = 5;
export const ADMISSION_TICKET_TTL_SECONDS = 300;

function normScope(scope: unknown): string[] {
  if (!Array.isArray(scope) || scope.length === 0) throw new Error("chain_scope");
  for (const a of scope) {
    if (typeof a !== "string" || !a) throw new Error("chain_scope");
  }
  return Array.from(new Set(scope as string[])).sort();
}

function normChainUntil(n: unknown): number {
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0) throw new Error("chain_until");
  return n;
}

function normChainAgent(a: unknown): string {
  if (typeof a !== "string" || !a) throw new Error("chain_agent");
  return a;
}

export function buildDelegationChain(
  root: { agent_id: string; scope: string[]; until: number },
  links: DelegationLink[],
): Omit<DelegationChain, "signature"> {
  const r = {
    agent_id: normChainAgent(root.agent_id),
    scope: normScope(root.scope),
    until: normChainUntil(root.until),
  };
  const outLinks = links.map((link) => ({
    delegator: normChainAgent(link.delegator),
    delegatee: normChainAgent(link.delegatee),
    scope: normScope(link.scope),
    until: normChainUntil(link.until),
  }));
  return { v: 1, kind: "delegation-chain", root: r, links: outLinks };
}

export function delegationChainHash(c: DelegationChain): string {
  const { signature: _dropped, ...unsigned } = c as Record<string, unknown>;
  return createHash("sha256").update(canonicalJson(unsigned), "utf8").digest("hex");
}

export function signDelegationChain(
  chain: Omit<DelegationChain, "signature">,
  secret: string,
): DelegationChain {
  if (!secret) throw new Error("chain_signing_secret");
  if (!chain || chain.kind !== "delegation-chain" || chain.v !== 1) {
    throw new Error("chain_kind");
  }
  const canon = buildDelegationChain(chain.root, chain.links);
  const sig = createHmac("sha256", secret)
    .update(canonicalJson(canon), "utf8")
    .digest("hex");
  return { ...canon, signature: { alg: "HS256", sig } };
}

export function verifyDelegationChainSignature(chain: unknown, secret: string): boolean {
  try {
    if (!chain || typeof chain !== "object") return false;
    const o = chain as Record<string, unknown>;
    const sig = o.signature as Record<string, unknown> | undefined;
    if (!sig || sig.alg !== "HS256" || typeof sig.sig !== "string") return false;
    const canon = buildDelegationChain(
      o.root as DelegationChain["root"],
      o.links as DelegationLink[],
    );
    const expect = createHmac("sha256", secret)
      .update(canonicalJson(canon), "utf8")
      .digest("hex");
    const a = Buffer.from(expect, "utf8");
    const b = Buffer.from(sig.sig as string, "utf8");
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function verifyDelegationChain(
  chain: unknown,
  action: string,
  agentId: string,
  now = Math.floor(Date.now() / 1000),
  opts: { secret?: string; revoked?: Set<string>; maxDepth?: number } = {},
): { ok: true; terminal_scope: string[]; chain_hash: string } | { ok: false; error: string } {
  const revoked = opts.revoked ?? new Set<string>();
  const maxDepth = opts.maxDepth ?? DELEGATION_MAX_DEPTH;
  try {
    if (!chain || typeof chain !== "object") return { ok: false, error: "chain_kind" };
    const o = chain as Record<string, unknown>;
    if (o.kind !== "delegation-chain" || o.v !== 1) return { ok: false, error: "chain_kind" };
    if (opts.secret !== undefined) {
      if (o.signature === undefined) return { ok: false, error: "chain_unsigned" };
      if (!verifyDelegationChainSignature(chain, opts.secret)) {
        return { ok: false, error: "chain_sig_invalid" };
      }
    }
    const canon = buildDelegationChain(
      o.root as DelegationChain["root"],
      o.links as DelegationLink[],
    );
    const links = canon.links;
    if (links.length > maxDepth) return { ok: false, error: "chain_too_deep" };
    const nodes = [canon.root.agent_id];
    for (const link of links) nodes.push(link.delegator, link.delegatee);
    if (nodes.some((n) => revoked.has(n))) return { ok: false, error: "chain_revoked" };
    let parentScope = new Set(canon.root.scope);
    let parentUntil = canon.root.until;
    let prevHolder = canon.root.agent_id;
    for (const link of links) {
      if (link.delegator !== prevHolder) return { ok: false, error: "chain_binding" };
      if (!link.scope.every((a) => parentScope.has(a))) {
        return { ok: false, error: "chain_scope_widen" };
      }
      if (link.until > parentUntil) return { ok: false, error: "chain_until_widen" };
      parentScope = new Set(link.scope);
      parentUntil = link.until;
      prevHolder = link.delegatee;
    }
    const terminal = links.length ? links[links.length - 1] : null;
    const terminalAgent = terminal ? terminal.delegatee : canon.root.agent_id;
    const terminalScope = terminal ? terminal.scope : canon.root.scope;
    const terminalUntil = terminal ? terminal.until : canon.root.until;
    if (terminalAgent !== agentId) return { ok: false, error: "chain_agent" };
    if (now + CLOCK_SKEW_LEEWAY_SECONDS >= terminalUntil) {
      return { ok: false, error: "chain_expired" };
    }
    if (!terminalScope.includes(action)) return { ok: false, error: "chain_action" };
    return {
      ok: true,
      terminal_scope: terminalScope,
      chain_hash: delegationChainHash(chain as DelegationChain),
    };
  } catch (e) {
    return { ok: false, error: (e as Error).message || "chain_invalid" };
  }
}

export function issueAdmissionTicket(
  chain: unknown,
  action: string,
  agentId: string,
  now = Math.floor(Date.now() / 1000),
  opts: { secret?: string; ticketSecret: string; revoked?: Set<string>; ttl?: number },
): AdmissionTicket {
  if (!opts.ticketSecret) throw new Error("ticket_signing_secret");
  const v = verifyDelegationChain(chain, action, agentId, now, {
    secret: opts.secret,
    revoked: opts.revoked,
  });
  if (v.ok === false) throw new Error(v.error);
  const ticket: Omit<AdmissionTicket, "signature"> = {
    v: 1,
    kind: "admission-ticket",
    chain_hash: v.chain_hash,
    agent_id: agentId,
    action,
    scope: v.terminal_scope,
    expires_at: now + (opts.ttl ?? ADMISSION_TICKET_TTL_SECONDS),
  };
  const sig = createHmac("sha256", opts.ticketSecret)
    .update(canonicalJson(ticket), "utf8")
    .digest("hex");
  return { ...ticket, signature: { alg: "HS256", sig } };
}

/** The ONLY admission path for #19. */
export function admitTicket(
  ticket: unknown,
  action: string,
  agentId: string,
  now = Math.floor(Date.now() / 1000),
  ticketSecret?: string,
): { ok: true } | { ok: false; error: string } {
  try {
    if (!ticket || typeof ticket !== "object") return { ok: false, error: "ticket_invalid" };
    const o = ticket as Record<string, unknown>;
    if (o.kind !== "admission-ticket" || o.v !== 1) {
      return { ok: false, error: "ticket_invalid" };
    }
    if (!ticketSecret) return { ok: false, error: "ticket_invalid" };
    const sig = o.signature as Record<string, unknown> | undefined;
    if (!sig || sig.alg !== "HS256" || typeof sig.sig !== "string") {
      return { ok: false, error: "ticket_invalid" };
    }
    const { signature: _dropped, ...unsigned } = o;
    const expect = createHmac("sha256", ticketSecret)
      .update(canonicalJson(unsigned), "utf8")
      .digest("hex");
    const a = Buffer.from(expect, "utf8");
    const b = Buffer.from(sig.sig as string, "utf8");
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { ok: false, error: "ticket_invalid" };
    }
    if (!Number.isInteger(o.expires_at) || now >= (o.expires_at as number)) {
      return { ok: false, error: "ticket_expired" };
    }
    if (o.action !== action) return { ok: false, error: "ticket_action" };
    if (o.agent_id !== agentId) return { ok: false, error: "ticket_agent" };
    if (!isHex64(o.chain_hash)) return { ok: false, error: "ticket_invalid" };
    return { ok: true };
  } catch {
    return { ok: false, error: "ticket_invalid" };
  }
}
