/**
 * Lab calls on Rider MCP.
 * CuNi and squeeze post to the lab store. Tollkeeper posts to Rider.
 * Same short names as POST /v1 on the lab site.
 */
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

type TextResult = { content: Array<{ type: "text"; text: string }>; isError?: boolean };

const STORE =
  process.env.LAB_AGENT_URL?.replace(/\/$/, "") || "https://spl-lab-agent.fly.dev";
const RIDER =
  process.env.RIDER_URL?.replace(/\/$/, "") || "https://agentrider.fly.dev";

async function postVerb(path: string, body: unknown, payment?: string): Promise<unknown> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (payment) {
    headers["X-PAYMENT"] = payment;
    headers["payment-signature"] = payment;
  }
  const r = await fetch(`${STORE}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(90000),
  });
  const j = await r.json().catch(() => ({ ok: false, refuse: `http ${r.status}` }));
  return { status: r.status, store: STORE, ...(typeof j === "object" && j ? j : { raw: j }) };
}

async function postRider(path: string, body: unknown, payment?: string, authorization?: string): Promise<unknown> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (payment) {
    headers["X-PAYMENT"] = payment;
    headers["payment-signature"] = payment;
  }
  if (authorization) headers.authorization = authorization;
  const r = await fetch(`${RIDER}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(90000),
  });
  const j = await r.json().catch(() => ({ ok: false, refuse: `http ${r.status}` }));
  return { status: r.status, rider: RIDER, ...(typeof j === "object" && j ? j : { raw: j }) };
}

export function registerLabAgentTools(
  server: McpServer,
  opts: {
    textResult: (data: unknown) => TextResult;
    errorResult: (err: unknown) => TextResult;
  }
) {
  const { textResult, errorResult } = opts;

  server.registerTool(
    "cuni_check",
    {
      description: "CuNi exactness or refuse. POST /v1/check. Receipt: verb, ok, source_hash, pin.",
      inputSchema: {
        source: z.string().describe("CuNi source"),
        payment: z.string().optional().describe("x402 X-PAYMENT. Omit it and the lab answers 402."),
      },
    },
    async ({ source, payment }) => {
      try {
        return textResult(await postVerb("/v1/check", { source }, payment));
      } catch (err) {
        return errorResult(err);
      }
    }
  );

  server.registerTool(
    "bank_paste",
    {
      description: "CuNi Bank: paste N, get X, prove or refuse. POST /v1/translate.",
      inputSchema: {
        source: z.string().describe("Python v1 subset or CuNi"),
        from: z.string().optional().describe("py | cuni"),
        to: z.string().optional().describe("catalog id, e.g. js"),
        payment: z.string().optional().describe("x402 X-PAYMENT. Omit it and the lab answers 402."),
      },
    },
    async ({ source, from, to, payment }) => {
      try {
        return textResult(
          await postVerb("/v1/translate", { source, from: from || "py", to: to || "js" }, payment)
        );
      } catch (err) {
        return errorResult(err);
      }
    }
  );

  server.registerTool(
    "pccx_encode",
    {
      description: "PCCX squeeze. DECODE_OK or no file. Never expand. POST /v1/squeeze.",
      inputSchema: {
        data_b64: z.string().optional().describe("Base64 payload"),
        source: z.string().optional().describe("UTF-8 text if no data_b64"),
        payment: z.string().optional().describe("x402 X-PAYMENT. Omit it and the lab answers 402."),
      },
    },
    async ({ data_b64, source, payment }) => {
      try {
        return textResult(await postVerb("/v1/squeeze", { data_b64, source }, payment));
      } catch (err) {
        return errorResult(err);
      }
    }
  );

  const calls: Array<{
    name: string;
    path: string;
    description: string;
    extra?: Record<string, z.ZodTypeAny>;
    build: (args: Record<string, string | undefined>) => Record<string, unknown>;
  }> = [
    {
      name: "check",
      path: "/v1/check",
      description: "CuNi check. Exact stdout or refuse. POST /v1/check. SKU lab-check $0.05.",
      build: ({ source }) => ({ source }),
    },
    {
      name: "translate",
      path: "/v1/translate",
      description: "CuNi translate. Paste N, get X, or refuse. POST /v1/translate. SKU lab-translate $0.10.",
      extra: {
        from: z.string().optional().describe("py or cuni"),
        to: z.string().optional().describe("catalog id, default js"),
      },
      build: ({ source, from, to }) => ({ source, from: from || "py", to: to || "js" }),
    },
    {
      name: "ingest",
      path: "/v1/ingest",
      description: "CuNi ingest. Foreign source to .cuni, or refuse. POST /v1/ingest. SKU lab-ingest $0.10.",
      extra: { from: z.string().optional().describe("py, go, js, ts, c, cpp, rs, awk, pl, sh, sql, wat") },
      build: ({ source, from }) => ({ source, from: from || "py" }),
    },
    {
      name: "audit",
      path: "/v1/audit",
      description: "CuNi audit. Money law against a foreign implementation. POST /v1/audit. SKU lab-audit $1.00.",
      extra: {
        against: z.string().describe("foreign implementation"),
        against_ext: z.string().optional().describe("py, js, mjs, go, rs, java, sql"),
      },
      build: ({ source, against, against_ext }) => ({ source, against, against_ext: against_ext || "py" }),
    },
    {
      name: "money",
      path: "/v1/money",
      description: "CuNi money. Decimal seats py, rs, go, java, sql. POST /v1/money. SKU lab-money $0.25.",
      build: ({ source }) => ({ source }),
    },
    {
      name: "time",
      path: "/v1/time",
      description: "CuNi time. Time law. POST /v1/time. SKU lab-time $0.25.",
      build: ({ source }) => ({ source }),
    },
    {
      name: "chain",
      path: "/v1/chain",
      description: "CuNi chain. Eight chain emitters, then the Python seat. POST /v1/chain. SKU lab-chain $0.50.",
      extra: { to: z.string().optional().describe("sol,solana,ink,move,vyper,cairo,clarity,cadence") },
      build: ({ source, to }) => ({ source, ...(to ? { to } : {}) }),
    },
    {
      name: "ship",
      path: "/v1/ship",
      description: "CuNi ship. Firmware gate on C and Rust. POST /v1/ship. SKU lab-ship $0.50.",
      build: ({ source }) => ({ source }),
    },
    {
      name: "parity",
      path: "/v1/parity",
      description: "CuNi parity. py, rs, c, go, sql. POST /v1/parity. SKU lab-parity $0.25.",
      build: ({ source }) => ({ source }),
    },
    {
      name: "squeeze",
      path: "/v1/squeeze",
      description: "PCCX squeeze. POST /v1/squeeze. SKU lab-squeeze $0.10. Same door as pccx_encode.",
      extra: {
        data_b64: z.string().optional().describe("Base64 payload"),
      },
      build: ({ source, data_b64 }) => ({ source, data_b64 }),
    },
  ];

  for (const call of calls) {
    server.registerTool(
      call.name,
      {
        description: call.description,
        inputSchema: {
          source: z.string().describe("program text"),
          payment: z.string().optional().describe("x402 X-PAYMENT. Omit it and the lab answers 402."),
          ...(call.extra || {}),
        },
      },
      async (args) => {
        try {
          const fields: Record<string, string | undefined> = {};
          for (const [key, value] of Object.entries(args)) {
            if (typeof value === "string") fields[key] = value;
          }
          return textResult(await postVerb(call.path, call.build(fields), fields.payment));
        } catch (err) {
          return errorResult(err);
        }
      }
    );
  }

  const tolls = [
    "pcc-compress",
    "pcc-verify",
    "attest-notarize",
    "attest-exactness",
    "exactodds-draw",
    "exactodds-resolve",
    "cuni-proof",
    "trustream-pack",
    "chamber-seal",
    "awlpay-quote",
  ] as const;

  for (const name of tolls) {
    server.registerTool(
      name,
      {
        description: `Tollkeeper ${name}. POST /v1/${name} on the lab site. Same body as ${RIDER}/api/toll/tools/${name}. Prices stay the published toll prices.`,
        inputSchema: {
          payment: z.string().optional().describe("x402 X-PAYMENT"),
          authorization: z.string().optional().describe("Bearer ar_ toll key"),
          payload_json: z.string().describe("JSON object body for the toll tool"),
        },
      },
      async ({ payment, authorization, payload_json }) => {
        try {
          const body = JSON.parse(payload_json) as Record<string, unknown>;
          return textResult(await postRider(`/api/toll/tools/${name}`, body, payment, authorization));
        } catch (err) {
          return errorResult(err);
        }
      }
    );
  }
}
