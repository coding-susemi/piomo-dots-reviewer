// allow: SIZE_OK - loopback transport, the mutual-HMAC challenge, status
// parsing, and the incremental SSE reader form one security boundary; a split
// would separate the secret from the check that protects it.
/**
 * Loopback client for the dots-reviewer bridge, used by the PiOMO extension
 * and the `/dots-status` command.
 *
 * The rule this module exists for: the bridge secret never leaves the process
 * before the listener on the target origin proves it knows that secret through
 * the mutual `/bridge/health` challenge. Health is probed on the same origin
 * the following authenticated request will use, so a rogue listener on another
 * port of `model.baseUrl` can neither receive the Bearer token nor a review.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import { join } from "node:path";

import { HEALTH_HMAC_HEADER, HEALTH_NONCE_HEADER, authorizeHealthHmac, healthHmac } from "../auth.js";
import { DEFAULT_CONFIG, defaultStateDir } from "../config.js";
import type { ConfigEnvironment } from "../config.js";
import { MCP_SERVER_NAME, Problem } from "../contracts.js";
import type { BridgeState, BridgeStatusResponse, JsonObject, JsonValue, ReviewRequestBody } from "../contracts.js";
import { DEFAULT_SENSITIVE_FILES, privateState } from "../windows-state.js";

const MAX_JSON_BYTES = 262_144;
const MAX_ERROR_BYTES = 65_536;
const MAX_SSE_LINE_BYTES = 1_048_576;
const BRIDGE_SECRET = /^[A-Za-z0-9._~+/-]{16,256}$/u;
const BRIDGE_ERROR_CODE = /"code"\s*:\s*"(?<code>[^"]{1,128})"/u;

export interface SseKeepaliveFrame {
  readonly kind: "keepalive";
}

export interface SseEventFrame {
  readonly kind: "event";
  readonly name: string;
  readonly data: string;
}

export type SseFrame = SseKeepaliveFrame | SseEventFrame;

/** Open review reply: headers are available before the SSE body is consumed. */
export interface ReviewStream {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly errorBody: string | null;
  readonly frames: AsyncIterable<SseFrame>;
  close(): void;
}

export interface BridgeClientOptions {
  readonly stateDir?: string;
  readonly environment?: ConfigEnvironment;
  readonly portFallback?: number;
  readonly requestTimeoutMs?: number;
}

interface HttpCall {
  readonly method: "GET" | "POST";
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly signal?: AbortSignal;
}

interface ReviewOptions {
  readonly baseUrl: string;
  readonly signal?: AbortSignal;
}

interface CancelOptions {
  readonly baseUrl: string;
  readonly reason?: string;
  readonly signal?: AbortSignal;
}

function readNumberField(record: Readonly<Record<string, unknown>>, key: string): number | undefined {
  const value = record[key];
  return typeof value === "number" && Number.isSafeInteger(value) ? value : undefined;
}

function readNullableString(record: Readonly<Record<string, unknown>>, key: string): string | null {
  const value = record[key];
  if (value === null) return null;
  if (typeof value === "string") return value;
  throw new Problem(502, "bridge_invalid_response", `status field ${key} must be a string or null`);
}

function bridgeState(value: unknown): BridgeState | null {
  switch (value) {
    case "ready":
    case "no_active_subscription":
    case "subscription_disabled":
    case "pairing_window_closed":
      return value;
    default:
      return null;
  }
}

function recordOf(value: unknown): Readonly<Record<string, unknown>> | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  return Reflect.ownKeys(value).reduce<Record<string, unknown>>((record, key) => {
    if (typeof key === "string") record[key] = Reflect.get(value, key);
    return record;
  }, {});
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Problem(502, "bridge_invalid_response", "the bridge replied with invalid JSON", { cause: error });
  }
}

/** A 200 health reply that is not JSON is a rogue listener, not a broken bridge. */
function parseBridgeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Problem(502, "health_auth_mismatch", "the loopback listener did not answer a bridge health challenge", {
      cause: error,
    });
  }
}

/**
 * The port advertised by `bridge.json` (which never carries a secret), falling
 * back to the documented default while the daemon is not running. A malformed
 * hint file is treated as "not running" rather than crashing extension load.
 */
export function bridgePort(directory: string, fallback: number = DEFAULT_CONFIG.port): number {
  const path = join(directory, "bridge.json");
  if (!existsSync(path)) return fallback;
  try {
    const record = recordOf(JSON.parse(readFileSync(path, "utf8")));
    const port = record === null ? undefined : readNumberField(record, "port");
    return port !== undefined && port > 0 && port <= 65_535 ? port : fallback;
  } catch (error) {
    if (error instanceof SyntaxError) return fallback;
    throw error;
  }
}

/** Deep boundary parse: a JSON object built from fresh values, or `null`. */
function parseJsonObject(value: unknown, depth: number): JsonObject | null {
  if (depth > 64 || value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const object: { [key: string]: JsonValue } = {};
  for (const key of Object.keys(value)) {
    const child = parseJsonValue(Reflect.get(value, key), depth + 1);
    if (child === undefined) return null;
    object[key] = child;
  }
  return object;
}

function parseJsonValue(value: unknown, depth: number): JsonValue | undefined {
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (Array.isArray(value)) {
    const items: JsonValue[] = [];
    for (const item of value) {
      const parsed = parseJsonValue(item, depth + 1);
      if (parsed === undefined) return undefined;
      items.push(parsed);
    }
    return items;
  }
  return parseJsonObject(value, depth + 1) ?? undefined;
}

export function readJsonObject(value: unknown): JsonObject | null {
  return parseJsonObject(value, 0);
}

function headerRecord(headers: IncomingHttpHeaders): Record<string, string> {
  const record: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase();
    if (typeof value === "string") record[name] = value;
    else if (Array.isArray(value)) record[name] = value.join(", ");
  }
  return record;
}

function abortProblem(error: unknown, signal: AbortSignal | undefined): Problem {
  if (signal?.aborted === true) return new Problem(400, "request_aborted", "the request was aborted", { cause: error });
  if (error instanceof Problem) return error;
  const code: unknown = error instanceof Error ? Reflect.get(error, "code") : undefined;
  if (code === "ECONNREFUSED" || code === "ECONNRESET" || code === "EHOSTUNREACH" || code === "ENOTFOUND") {
    return new Problem(503, "bridge_unreachable", "the dots-reviewer bridge is not reachable on loopback", { cause: error });
  }
  return new Problem(502, "bridge_request_failed", "the bridge request failed", { cause: error });
}

function proofHeaders(secret: string): Record<string, string> {
  const nonce = randomBytes(24).toString("base64url");
  return { [HEALTH_NONCE_HEADER]: nonce, [HEALTH_HMAC_HEADER]: healthHmac(secret, nonce) };
}

function errorCodeOfReply(status: number, text: string): string {
  const match = BRIDGE_ERROR_CODE.exec(text);
  return match?.groups?.["code"] ?? `bridge_http_${status}`;
}

async function readText(response: IncomingMessage, maxBytes: number): Promise<string> {
  response.setEncoding("utf8");
  const chunks: string[] = [];
  let size = 0;
  for await (const chunk of response) {
    const text: string = typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    size += Buffer.byteLength(text, "utf8");
    if (size > maxBytes) {
      response.destroy();
      throw new Problem(502, "bridge_response_too_large", `the bridge reply exceeded ${maxBytes} bytes`);
    }
    chunks.push(text);
  }
  return chunks.join("");
}

/** Incremental SSE reader: comments are keepalives, blank lines close events. */
async function* sseFrames(response: IncomingMessage): AsyncGenerator<SseFrame> {
  response.setEncoding("utf8");
  let buffer = "";
  let name = "";
  let data: string[] = [];
  for await (const chunk of response) {
    buffer += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    for (;;) {
      const newline = buffer.indexOf("\n");
      if (newline < 0) break;
      let line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);
      if (line.length === 0) {
        if (data.length > 0) yield { kind: "event", name: name === "" ? "message" : name, data: data.join("\n") };
        name = "";
        data = [];
        continue;
      }
      if (line.startsWith(":")) {
        yield { kind: "keepalive" };
        continue;
      }
      if (line.startsWith("event:")) {
        name = line.slice(6).trim();
        continue;
      }
      if (line.startsWith("data:")) {
        const value = line.slice(5);
        data.push(value.startsWith(" ") ? value.slice(1) : value);
      }
    }
    if (buffer.length > MAX_SSE_LINE_BYTES) {
      response.destroy();
      throw new Problem(502, "bridge_invalid_stream", "an SSE line exceeded the 1 MiB cap");
    }
  }
}

async function* emptyFrames(): AsyncGenerator<SseFrame> {
  // A non-200 reply carries a JSON error body, never SSE frames.
}

function parseStatus(text: string): BridgeStatusResponse {
  const record = recordOf(parseJson(text));
  const state = record === null ? null : bridgeState(record["state"]);
  if (record === null || state === null) {
    throw new Problem(502, "bridge_invalid_response", "the bridge status reply is missing a known state");
  }
  const subscriptionCount = readNumberField(record, "subscriptionCount");
  const queuedCount = readNumberField(record, "queuedCount");
  const hourlyCount = readNumberField(record, "hourlyCount");
  const activePairingUntil = record["activePairingUntil"];
  if (
    subscriptionCount === undefined ||
    queuedCount === undefined ||
    hourlyCount === undefined ||
    (activePairingUntil !== null && typeof activePairingUntil !== "number")
  ) {
    throw new Problem(502, "bridge_invalid_response", "the bridge status reply is incomplete");
  }
  return {
    state,
    subscriptionCount,
    activePairingUntil,
    inFlightRequestId: readNullableString(record, "inFlightRequestId"),
    queuedCount,
    hourlyCount,
    lastErrorCode: readNullableString(record, "lastErrorCode"),
    maskedMcpUrl: readNullableString(record, "maskedMcpUrl"),
  };
}

export class BridgeClient {
  readonly #stateDir: string;
  readonly #portFallback: number;
  readonly #requestTimeoutMs: number;
  readonly #verified: Set<string> = new Set();

  constructor(options: BridgeClientOptions = {}) {
    this.#stateDir = options.stateDir ?? defaultStateDir(options.environment ?? process.env);
    this.#portFallback = options.portFallback ?? DEFAULT_CONFIG.port;
    this.#requestTimeoutMs = options.requestTimeoutMs ?? 30_000;
  }

  get stateDir(): string {
    return this.#stateDir;
  }

  /** Origin advertised by `bridge.json`; used by `/dots-status` and the CLI. */
  baseUrl(): string {
    return `http://127.0.0.1:${bridgePort(this.#stateDir, this.#portFallback)}`;
  }

  async #request(baseUrl: string, pathname: string, call: HttpCall): Promise<IncomingMessage> {
    const target = new URL(pathname, baseUrl);
    return new Promise<IncomingMessage>((resolve, reject) => {
      const request = httpRequest(
        target,
        {
          method: call.method,
          headers: call.headers,
          ...(call.signal === undefined ? {} : { signal: call.signal }),
        },
        (response) => resolve(response),
      );
      request.setTimeout(this.#requestTimeoutMs, () => {
        request.destroy(new Problem(504, "bridge_timeout", "the bridge did not answer in time"));
      });
      request.once("error", (error) => reject(abortProblem(error, call.signal)));
      request.end(call.body);
    });
  }

  #secret(): string {
    if (!this.#verified.has(this.#stateDir)) {
      privateState(this.#stateDir, DEFAULT_SENSITIVE_FILES);
      this.#verified.add(this.#stateDir);
    }
    const path = join(this.#stateDir, "bridge.secret");
    let text: string;
    try {
      text = readFileSync(path, "utf8").trim();
    } catch (error) {
      throw new Problem(503, "bridge_unreachable", "bridge.secret is missing; start the dots-reviewer bridge first", {
        cause: error,
      });
    }
    if (!BRIDGE_SECRET.test(text)) {
      throw new Problem(500, "invalid_bridge_secret", "bridge.secret does not hold a valid token");
    }
    return text;
  }

  /** Mutual HMAC challenge on the exact origin the next authenticated call uses. */
  async health(baseUrl: string, signal?: AbortSignal): Promise<void> {
    const secret = this.#secret();
    const nonce = randomBytes(24).toString("base64url");
    const response = await this.#request(baseUrl, "/bridge/health", {
      method: "GET",
      headers: { [HEALTH_NONCE_HEADER]: nonce },
      ...(signal === undefined ? {} : { signal }),
    });
    const status = response.statusCode ?? 0;
    const text = await readText(response, MAX_JSON_BYTES);
    if (status !== 200) {
      throw new Problem(503, "bridge_unreachable", `bridge health returned HTTP ${status}`);
    }
    const record = recordOf(parseBridgeJson(text));
    const hmac = record?.["hmac"];
    const identity = record?.["identity"];
    const ok = record?.["ok"];
    if (ok !== true || identity !== MCP_SERVER_NAME || typeof hmac !== "string") {
      throw new Problem(502, "health_auth_mismatch", "the loopback listener is not a dots-reviewer bridge");
    }
    try {
      authorizeHealthHmac(secret, nonce, hmac);
    } catch (error) {
      throw new Problem(502, "health_auth_mismatch", "the listener does not know this bridge.secret", { cause: error });
    }
    const header = response.headers[HEALTH_HMAC_HEADER];
    if (typeof header === "string" && header !== hmac) {
      throw new Problem(502, "health_auth_mismatch", "the health header and body proofs disagree");
    }
  }

  /** Authenticated diagnostics for `/dots-status`; never returns the secret. */
  async status(baseUrl: string = this.baseUrl(), signal?: AbortSignal): Promise<BridgeStatusResponse> {
    await this.health(baseUrl, signal);
    const secret = this.#secret();
    const response = await this.#request(baseUrl, "/bridge/status", {
      method: "GET",
      headers: { authorization: `Bearer ${secret}`, ...proofHeaders(secret) },
      ...(signal === undefined ? {} : { signal }),
    });
    const status = response.statusCode ?? 0;
    const text = await readText(response, MAX_JSON_BYTES);
    if (status !== 200) throw new Problem(502, errorCodeOfReply(status, text), "the bridge status request failed");
    return parseStatus(text);
  }

  /** Open one review turn. Body bytes are consumed only when `frames` iterates. */
  async openReview(body: ReviewRequestBody | JsonObject, options: ReviewOptions): Promise<ReviewStream> {
    await this.health(options.baseUrl, options.signal);
    const secret = this.#secret();
    const response = await this.#request(options.baseUrl, "/bridge/reviews", {
      method: "POST",
      headers: {
        authorization: `Bearer ${secret}`,
        "content-type": "application/json",
        accept: "text/event-stream",
        ...proofHeaders(secret),
      },
      body: JSON.stringify(body),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    const status = response.statusCode ?? 0;
    if (status !== 200) {
      const errorBody = await readText(response, MAX_ERROR_BYTES);
      return { status, headers: headerRecord(response.headers), errorBody, frames: emptyFrames(), close: () => response.destroy() };
    }
    return {
      status,
      headers: headerRecord(response.headers),
      errorBody: null,
      frames: sseFrames(response),
      close: () => response.destroy(),
    };
  }

  /** Cancel an in-flight review after the same mutual HMAC check. */
  async cancel(requestId: string, options: CancelOptions): Promise<void> {
    await this.health(options.baseUrl, options.signal);
    const secret = this.#secret();
    const response = await this.#request(options.baseUrl, `/bridge/reviews/${encodeURIComponent(requestId)}/cancel`, {
      method: "POST",
      headers: { authorization: `Bearer ${secret}`, "content-type": "application/json", ...proofHeaders(secret) },
      body: JSON.stringify({ reason: options.reason ?? "aborted" }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    const text = await readText(response, MAX_ERROR_BYTES);
    if ((response.statusCode ?? 0) !== 200) {
      throw new Problem(502, errorCodeOfReply(response.statusCode ?? 0, text), "the bridge cancel request failed");
    }
  }
}
