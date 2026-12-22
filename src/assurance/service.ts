import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Envelope } from "./dsse.ts";
import type { ActionRequest, ContextChange, Gate } from "./gate.ts";
import type { Bundle } from "./bundle.ts";
import { sha256 } from "./canon.ts";
import { verifyBundle, type VerifierTrust, type VerifyOptions } from "./verify.ts";

class HttpError extends Error { constructor(readonly status: number, message: string) { super(message); } }

async function json(req: IncomingMessage, limit: number): Promise<any> {
  // Events, not `for await`: leaving that loop early destroys the request, and Bun then answers with an empty 200.
  const data = await new Promise<Buffer>((ok, no) => {
    const parts: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) { req.removeAllListeners("data"); req.pause(); no(new HttpError(413, "request is too large")); } else parts.push(c);
    });
    req.on("end", () => ok(Buffer.concat(parts)));
    req.on("error", no);
  });
  let v: unknown;
  try { v = JSON.parse(data.toString("utf8")); } catch { throw new HttpError(400, "request is not JSON"); }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "request must be a JSON object");
  return v;
}

const same = (a: string, b: string) => timingSafeEqual(Buffer.from(sha256(a)), Buffer.from(sha256(b)));

function serve(routes: Record<string, (req: IncomingMessage) => Promise<unknown>>): Server {
  return createServer((req: IncomingMessage, res: ServerResponse) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", ...(status === 413 ? { connection: "close" } : {}) });
      res.end(JSON.stringify(body) + "\n");
    };
    const route = routes[`${req.method} ${(req.url ?? "").split("?")[0]}`];
    if (!route) return send(404, { error: "no such endpoint" });
    route(req).then((b) => send(200, b), (e) => {
      if (e instanceof HttpError) send(e.status, { error: e.message });
      else if (e instanceof TypeError) send(400, { error: e.message });
      else send(500, { error: "internal error; nothing was allowed by this response" });
    });
  });
}

/**
 * The gate over HTTP, for agents in another process or container. Two tokens: the agent's lets it ask, the
 * auditor's lets it read. Neither can approve; approvals are accepted only on their signature.
 */
export function gateServer(gate: Gate, o: { agentToken: string; auditorToken: string; bundle: () => Bundle }): Server {
  if (o.agentToken.length < 16 || o.auditorToken.length < 16 || o.agentToken === o.auditorToken) throw new TypeError("use two different tokens of at least 16 characters");
  const need = (req: IncomingMessage, token: string) => {
    if (!same(req.headers.authorization ?? "", `Bearer ${token}`)) throw new HttpError(401, "wrong or missing token");
  };
  const M = 1 << 20;
  return serve({
    "GET /healthz": async () => ({ ok: true }),
    "POST /v1/execute": async (req) => { need(req, o.agentToken); return gate.execute((await json(req, M)) as ActionRequest); },
    "POST /v1/context": async (req) => { need(req, o.agentToken); const b = await json(req, M); return { revision: gate.context(b.run, b.change as ContextChange) }; },
    "POST /v1/authority": async (req) => {
      const b = await json(req, 8 * M);
      if (!Array.isArray(b.events)) throw new HttpError(400, "events must be a list");
      try { return { added: gate.sync(b.events as Envelope[]) }; } catch (e) { throw new HttpError(422, (e as Error).message); }
    },
    "GET /v1/status": async (req) => {
      need(req, o.auditorToken);
      return { gate: gate.name, halted: gate.halted, authority_age_ms: gate.authorityAgeMs, head: gate.ledger.head, permits: gate.permitStatus(), unresolved: gate.unresolved() };
    },
    "GET /v1/bundle": async (req) => { need(req, o.auditorToken); return o.bundle(); },
  });
}

/**
 * Stand-alone verification service. It holds public keys only, so running it gives nobody the power to approve or
 * to write history. Run it somewhere the gate's operator does not control.
 */
export function verifierServer(trust: VerifierTrust): Server {
  return serve({
    "GET /healthz": async () => ({ ok: true }),
    "GET /v1/keys": async () => trust,
    "POST /v1/verify": async (req) => {
      const b = await json(req, 64 << 20);
      const opts: VerifyOptions = { trust, ...(b.expect_head ? { expectHead: b.expect_head } : {}), ...(b.effects ? { effects: b.effects } : {}) };
      const { history: _, ...rest } = await verifyBundle(b.bundle, opts);
      return rest;
    },
  });
}
