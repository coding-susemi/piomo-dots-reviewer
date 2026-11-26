// allow: SIZE_OK - the plan pins every loopback IPC route, the mutual-HMAC
// queries, and the SSE lifecycle into src/bridge-api.ts.
/**
 * Loopback `/bridge/*` IPC consumed by the CLI and the PiOMO extension.
 *
 * `GET /bridge/health` proves the daemon's knowledge of `bridge.secret` with
 * an HMAC over the caller's nonce and never returns the MCP path. Sensitive
 * routes additionally require a Bearer token and the caller's own HMAC proof.
 * `POST /bridge/reviews` is the SSE contract: headers and the first keepalive
 * flush immediately, named events follow, and a cancel from the CLI tears the
 * stream down.
 */
import type { IncomingMessage, ServerResponse } from "node:http";

import {
  HEALTH_HMAC_HEADER,
  HEALTH_NONCE_HEADER,
  authorizeBridgeBearer,
  authorizeHealthHmac,
  healthHmac,
  requireHealthNonce,
} from "./auth.js";
import type { PairingWindow } from "./auth.js";
import type { Config } from "./config.js";
import { MCP_SERVER_NAME, Problem } from "./contracts.js";
import type { BridgeState, Clock, TimerHandle, TimerPort } from "./contracts.js";
import type { Events, ReviewEventHub, ReviewEventSink } from "./events.js";
import type { ReviewService } from "./review-service.js";
import type { Store } from "./store.js";

export interface BridgeApiDependencies {
  readonly config: Config;
  readonly store: Store;
  readonly events: Events;
  readonly reviews: ReviewService;
  readonly hub: ReviewEventHub;
  readonly pairing: PairingWindow;
  readonly clock: Clock;
  readonly timer: TimerPort;
  readonly pid: number;
  readonly startedAt: number;
  readonly bridgeSecret: () => string;
  readonly rotateBridgeSecret: () => string;
  readonly persistPairingUntil: (until: number | null) => void;
  readonly maskedMcpUrl: () => string | null;
}

export interface BridgeApi {
  /** Returns true when this module owns the route (including its 404/405). */
  readonly handle: (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<boolean>;
}

const MAX_BODY_MS = 30_000;
const CANCEL_PATH = /^\/bridge\/reviews\/(?<requestId>[A-Za-z0-9_-]{1,128})\/cancel$/u;
const HEALTH_PATH = "/bridge/health";
const STATUS_PATH = "/bridge/status";
const PAIR_PATH = "/bridge/pair";
const ROTATE_PATH = "/bridge/rotate-secret";
const REVIEWS_PATH = "/bridge/reviews";

export function headerText(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];
  return typeof value === "string" ? value : undefined;
}

/** Read a body with the plan's 1 MiB cap and a bounded socket idle deadline. */
export async function readBoundedBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const declared = Number(headerText(req, "content-length") ?? "0");
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Problem(413, "request_body_limit", `request body exceeds ${maxBytes} bytes`);
  }
  const chunks: Buffer[] = [];
  let size = 0;
  let tooLarge = false;
  await new Promise<void>((resolve, reject) => {
    req.setTimeout(MAX_BODY_MS, () => {
      req.destroy(new Problem(408, "request_timeout", "request body was not received in time"));
    });
    req.on("data", (chunk: Buffer) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.once("end", resolve);
    req.once("error", reject);
    req.once("aborted", () => reject(new Problem(400, "request_aborted", "request body was aborted")));
  });
  if (tooLarge) throw new Problem(413, "request_body_limit", `request body exceeds ${maxBytes} bytes`);
  return Buffer.concat(chunks);
}

/** JSON response with no-store headers; safe to call once headers are sent. */
export function sendJson(res: ServerResponse, status: number, value: unknown): void {
  if (res.writableEnded) return;
  const text = JSON.stringify(value);
  if (res.headersSent) {
    res.end(text);
    return;
  }
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(text, "utf8"),
    "x-content-type-options": "nosniff",
  });
  res.end(text);
}

async function readJson(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  let raw: Buffer;
  try {
    raw = await readBoundedBody(req, maxBytes);
  } catch (error) {
    req.resume();
    throw error;
  }
  if (raw.length === 0) return {};
  const type = headerText(req, "content-type") ?? "";
  if (!type.toLowerCase().includes("application/json")) {
    throw new Problem(415, "json_required", "request body must be application/json");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString("utf8"));
  } catch (error) {
    throw new Problem(400, "invalid_json", "request body is not valid JSON", { cause: error });
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Problem(400, "invalid_json", "request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

function errorResponse(res: ServerResponse, error: unknown): void {
  const problem = error instanceof Problem ? error : new Problem(500, "internal_error", "internal error");
  sendJson(res, problem.status, { ok: false, error: { code: problem.code, message: problem.message } });
}

function requireMethod(req: IncomingMessage, res: ServerResponse, method: string): boolean {
  if (req.method === method) return true;
  res.setHeader("allow", method);
  sendJson(res, 405, { ok: false, error: { code: "method_not_allowed", message: `${method} required` } });
  return false;
}

function requireProof(req: IncomingMessage, secret: string): void {
  try {
    authorizeHealthHmac(secret, headerText(req, HEALTH_NONCE_HEADER), headerText(req, HEALTH_HMAC_HEADER));
  } catch (error) {
    if (error instanceof Problem && error.status === 400) {
      throw new Problem(401, "invalid_health_hmac", "a valid caller HMAC proof is required");
    }
    throw error;
  }
}

export function createBridgeApi(deps: BridgeApiDependencies): BridgeApi {
  const { config, store, events, reviews, hub, pairing, clock, timer } = deps;

  const state = (): BridgeState => {
    const counts = events.subscriptionCounts();
    if (counts.active > 0) return "ready";
    if (counts.disabled > 0) return "subscription_disabled";
    return pairing.isOpen(clock.now()) ? "no_active_subscription" : "pairing_window_closed";
  };

  const status = (): Readonly<Record<string, unknown>> => {
    const counts = events.subscriptionCounts();
    return {
      state: state(),
      subscriptionCount: counts.active,
      activePairingUntil: pairing.isOpen(clock.now()) ? pairing.allowSubscribeUntil : null,
      inFlightRequestId: events.inFlightRequestId,
      queuedCount: events.queuedCount,
      hourlyCount: events.hourlyCount,
      lastErrorCode: events.lastErrorCode,
      maskedMcpUrl: deps.maskedMcpUrl(),
    };
  };

  const health = (req: IncomingMessage, res: ServerResponse): void => {
    if (!requireMethod(req, res, "GET")) return;
    const nonce = requireHealthNonce(headerText(req, HEALTH_NONCE_HEADER));
    const hmac = healthHmac(deps.bridgeSecret(), nonce);
    res.setHeader(HEALTH_HMAC_HEADER, hmac);
    sendJson(res, 200, {
      ok: true,
      identity: MCP_SERVER_NAME,
      pid: deps.pid,
      uptimeMs: Math.max(0, clock.now() - deps.startedAt),
      hmac,
    });
  };

  const sse = (res: ServerResponse, requestId: string): void => {
    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-store",
      connection: "keep-alive",
      "x-accel-buffering": "no",
      "x-content-type-options": "nosniff",
    });
    res.flushHeaders();
    res.write(": keepalive\n\n");
    let ended = false;
    let detach: (() => void) | null = null;
    let interval: TimerHandle | null = null;
    const cleanup = (): void => {
      if (ended) return;
      ended = true;
      if (interval !== null) timer.clearInterval(interval);
      detach?.();
      hub.close(requestId);
    };
    const write = (text: string): void => {
      if (ended || res.writableEnded || res.destroyed) {
        cleanup();
        return;
      }
      res.write(text);
    };
    const end = (): void => {
      if (ended) return;
      write("");
      cleanup();
      if (!res.writableEnded) res.end();
    };
    interval = timer.setInterval(config.keepaliveIntervalMs, () => write(": keepalive\n\n"));
    const sink: ReviewEventSink = (event) => {
      if (ended) return;
      write(`event: ${event.event}\ndata: ${JSON.stringify(event.data)}\n\n`);
      if (event.event === "final" || event.event === "error" || event.event === "cancelled" || event.event === "tool_calls") {
        end();
      }
    };
    detach = hub.attach(requestId, sink);
    if (ended) detach();
    res.once("close", cleanup);
  };

  const handle = async (req: IncomingMessage, res: ServerResponse, url: URL): Promise<boolean> => {
    const path = url.pathname;
    if (!path.startsWith("/bridge/")) return false;
    try {
      if (path === HEALTH_PATH) {
        health(req, res);
        return true;
      }
      if (req.method === "OPTIONS") {
        res.writeHead(204, { allow: "GET, POST, OPTIONS" });
        res.end();
        return true;
      }
      authorizeBridgeBearer(headerText(req, "authorization"), deps.bridgeSecret());
      // The extension posts reviews with the loopback Bearer only; status,
      // pair, rotate, and cancel also prove the caller knows bridge.secret.
      if (path !== REVIEWS_PATH) requireProof(req, deps.bridgeSecret());
      if (path === STATUS_PATH) {
        if (!requireMethod(req, res, "GET")) return true;
        sendJson(res, 200, status());
        return true;
      }
      if (path === PAIR_PATH) {
        if (!requireMethod(req, res, "POST")) return true;
        const body = await readJson(req, config.maxRequestBytes);
        const windowMs = body["windowMs"] === undefined ? 300_000 : body["windowMs"];
        if (typeof windowMs !== "number") throw new Problem(400, "invalid_pairing_window", "windowMs must be a number");
        const until = pairing.open(windowMs);
        deps.persistPairingUntil(until);
        sendJson(res, 200, { activePairingUntil: until, maskedMcpUrl: deps.maskedMcpUrl() });
        return true;
      }
      if (path === ROTATE_PATH) {
        if (!requireMethod(req, res, "POST")) return true;
        const body = await readJson(req, config.maxRequestBytes);
        const target = body["target"] === undefined ? "mcp" : body["target"];
        if (target === "mcp") {
          store.rotateMcpSecret();
          sendJson(res, 200, { rotated: "mcp", requires_repair: true, maskedMcpUrl: deps.maskedMcpUrl() });
          return true;
        }
        if (target === "bridge") {
          deps.rotateBridgeSecret();
          sendJson(res, 200, { rotated: "bridge", requires_repair: false });
          return true;
        }
        throw new Problem(400, "invalid_rotate_target", 'target must be "mcp" or "bridge"');
      }
      if (path === REVIEWS_PATH) {
        if (!requireMethod(req, res, "POST")) return true;
        const body = await readJson(req, config.maxRequestBytes);
        const created = reviews.createTurn(body);
        sse(res, created.review.requestId);
        return true;
      }
      const cancel = CANCEL_PATH.exec(path);
      if (cancel !== null) {
        if (!requireMethod(req, res, "POST")) return true;
        req.resume();
        const requestId = cancel.groups?.["requestId"];
        if (requestId === undefined) throw new Problem(400, "invalid_request_id", "request id is missing");
        const outcome = reviews.cancel(requestId, "cancelled_by_cli");
        sendJson(res, 200, { request_id: requestId, ...outcome });
        return true;
      }
      sendJson(res, 404, { ok: false, error: { code: "not_found", message: "unknown bridge route" } });
      return true;
    } catch (error) { // no-excuse-ok: catch - this HTTP handler funnels every failure into one typed response
      errorResponse(res, error);
      return true;
    }
  };

  return { handle };
}
