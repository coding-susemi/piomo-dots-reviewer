// allow: SIZE_OK - the plan pins every happy, failure, and adversarial bridge
// scenario into the two named test modules; this one drives the live HTTP,
// SSE, and CLI surfaces with injected clocks, timers, and transport.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, rmdirSync, utimesSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { normalizePath } from "../src/anti-echo.js";
import { deriveRunId } from "../src/events.js";
import { parseConfig } from "../src/config.js";
import { Problem } from "../src/contracts.js";
import type { Clock, Sleep, TimerHandle, TimerPort, Transport, TransportRequest, TransportResponse } from "../src/contracts.js";
import { createBridgeServer, readBridgeJson } from "../src/server.js";
import type { BridgeServer } from "../src/server.js";
import type { ReviewSeed } from "../src/store.js";
import { runCli } from "../src/cli.js";
import { buildNgrokArgs, buildTeardownCommand, startTunnel } from "../src/tunnel.js";
import { privateState } from "../src/windows-state.js";

const TEST_ROOT = fileURLToPath(new URL("../../.test-tmp", import.meta.url));
const roots: string[] = [];
let cleaned = false;

const WEBHOOK_SECRET = `whsec_${randomBytes(32).toString("base64")}`;
const MCP_VERSION = "2026-07-28";
const READ_TOOL = {
  name: "read",
  description: "Read one file.",
  parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
} as const;
const GREP_TOOL = {
  name: "grep",
  description: "Search files.",
  parameters: { type: "object", properties: { pattern: { type: "string" } } },
} as const;

function errorCode(error: unknown): string | undefined {
  if (error instanceof Error && "code" in error) {
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function cleanup(): void {
  if (cleaned) return;
  cleaned = true;
  for (const root of roots) rmSync(root, { recursive: true, force: true });
  try {
    rmdirSync(TEST_ROOT);
  } catch (error) {
    const code = errorCode(error);
    if (code !== "ENOENT" && code !== "ENOTEMPTY") throw error;
  }
}
after(cleanup);
process.once("exit", cleanup);

function newRoot(label: string): string {
  const root = join(TEST_ROOT, `${label}-${randomUUID()}`);
  roots.push(root);
  return root;
}

function expectDefined<T>(value: T | undefined, label: string): T {
  assert.ok(value !== undefined, `${label} is expected but missing`);
  return value;
}

interface FakeClock {
  readonly clock: Clock;
  now(): number;
  advance(ms: number): void;
}

function fakeClock(start = 1_700_000_000_000): FakeClock {
  let now = start;
  return {
    clock: { now: () => now },
    now: () => now,
    advance: (ms: number): void => {
      now += ms;
    },
  };
}

class ManualTimers implements TimerPort {
  #next = 0;
  readonly timeouts = new Map<number, () => void>();
  readonly intervals = new Map<number, () => void>();

  setTimeout(_ms: number, handler: () => void): TimerHandle {
    this.#next += 1;
    this.timeouts.set(this.#next, handler);
    return this.#next;
  }

  clearTimeout(handle: TimerHandle): void {
    this.timeouts.delete(Number(handle));
  }

  setInterval(_ms: number, handler: () => void): TimerHandle {
    this.#next += 1;
    this.intervals.set(this.#next, handler);
    return this.#next;
  }

  clearInterval(handle: TimerHandle): void {
    this.intervals.delete(Number(handle));
  }

  fireTimeouts(): void {
    const pending = [...this.timeouts.entries()];
    this.timeouts.clear();
    for (const [, handler] of pending) handler();
  }

  fireIntervals(): void {
    for (const handler of [...this.intervals.values()]) handler();
  }
}

function advancingSleep(clock: FakeClock): Sleep {
  return {
    sleep: async (ms: number): Promise<void> => {
      clock.advance(ms);
    },
  };
}

function verifySignature(secret: string, headers: Readonly<Record<string, string>>, body: string): void {
  const id = headers["webhook-id"] ?? "";
  const timestamp = headers["webhook-timestamp"] ?? "";
  const signature = headers["webhook-signature"] ?? "";
  assert.ok(id.length > 0 && timestamp.length > 0 && signature.length > 0, "webhook signature headers must be present");
  const key = Buffer.from(secret.slice("whsec_".length), "base64");
  const expected = `v1,${createHmac("sha256", key).update(`${id}.${timestamp}.${body}`, "utf8").digest("base64")}`;
  assert.equal(signature, expected, "webhook signature must match the subscription secret");
}

interface ReceivedEvent {
  readonly eventId: string;
  readonly name: string;
  readonly timestamp: string;
  readonly data: Record<string, unknown>;
  readonly url: string;
  readonly attempt: number;
}

class TestReceiver {
  readonly transport: Transport;
  readonly events: ReceivedEvent[] = [];
  readonly secrets = new Map<string, string>();
  readonly attempts = new Map<string, number>();
  #gate: Promise<void> | null = null;
  #release: (() => void) | null = null;
  #waiters = new Set<() => void>();
  #failures: number[] = [];

  constructor() {
    this.transport = { request: (request) => this.#handle(request) };
  }

  register(url: string, secret: string): void {
    this.secrets.set(url, secret);
  }

  holdOnce(): void {
    this.#gate = new Promise((resolve) => {
      this.#release = resolve;
    });
  }

  release(): void {
    this.#release?.();
    this.#release = null;
    this.#gate = null;
  }

  failNext(status: number): void {
    this.#failures.push(status);
  }

  async waitFor(predicate: () => boolean, label: string): Promise<void> {
    if (predicate()) return;
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#waiters.delete(check);
        reject(new Error(`timed out waiting for ${label}`));
      }, 10_000);
      const check = (): void => {
        if (!predicate()) return;
        clearTimeout(timer);
        this.#waiters.delete(check);
        resolve();
      };
      this.#waiters.add(check);
    });
  }

  #notify(): void {
    for (const waiter of [...this.#waiters]) waiter();
  }

  async #handle(request: TransportRequest): Promise<TransportResponse> {
    const url = request.url.href;
    const secret = this.secrets.get(url);
    if (secret === undefined) return { status: 404, headers: {}, body: "{}" };
    const body = request.body ?? "";
    verifySignature(secret, request.headers, body);
    const parsed = JSON.parse(body) as Record<string, unknown>;
    if (parsed["type"] === "verification") {
      return { status: 200, headers: {}, body: JSON.stringify({ challenge: parsed["challenge"] }) };
    }
    const eventId = String(parsed["eventId"] ?? "");
    const attempt = (this.attempts.get(eventId) ?? 0) + 1;
    this.attempts.set(eventId, attempt);
    const failure = this.#failures.shift();
    if (failure !== undefined) {
      this.#notify();
      return { status: failure, headers: {}, body: "{}" };
    }
    if (this.#gate !== null) await this.#gate;
    this.events.push({
      eventId,
      name: String(parsed["name"]),
      timestamp: String(parsed["timestamp"]),
      data: expectDefined(parsed["data"], "event data") as Record<string, unknown>,
      url,
      attempt,
    });
    this.#notify();
    return { status: 200, headers: {}, body: "{}" };
  }
}

type SseFrame = { readonly kind: "keepalive" } | { readonly kind: "event"; readonly event: string; readonly data: unknown };

function parseFrame(raw: string): SseFrame | null {
  if (raw.startsWith(":")) return { kind: "keepalive" };
  let event: string | null = null;
  const data: string[] = [];
  for (const line of raw.split("\n")) {
    if (line.startsWith("event:")) event = line.slice("event:".length).trim();
    else if (line.startsWith("data:")) data.push(line.slice("data:".length).trimStart());
  }
  if (event === null) return null;
  const text = data.join("\n");
  return { kind: "event", event, data: text.length === 0 ? null : (JSON.parse(text) as unknown) };
}

class SseReader {
  #buffer = "";
  readonly #frames: SseFrame[] = [];
  readonly #waiters: Array<{ resolve: (frame: SseFrame) => void; reject: (error: Error) => void }> = [];
  #ended = false;

  constructor(response: IncomingMessage) {
    response.setEncoding("utf8");
    response.on("data", (chunk: string) => this.#push(chunk));
    response.once("end", () => this.#fail(new Error("sse stream ended")));
    response.once("error", (error: Error) => this.#fail(error));
  }

  #fail(error: Error): void {
    this.#ended = true;
    for (const waiter of this.#waiters.splice(0)) waiter.reject(error);
  }

  #push(chunk: string): void {
    this.#buffer += chunk;
    let index = this.#buffer.indexOf("\n\n");
    while (index >= 0) {
      const raw = this.#buffer.slice(0, index);
      this.#buffer = this.#buffer.slice(index + 2);
      const frame = parseFrame(raw);
      if (frame !== null) this.#deliver(frame);
      index = this.#buffer.indexOf("\n\n");
    }
  }

  #deliver(frame: SseFrame): void {
    const waiter = this.#waiters.shift();
    if (waiter !== undefined) waiter.resolve(frame);
    else this.#frames.push(frame);
  }

  next(): Promise<SseFrame> {
    const frame = this.#frames.shift();
    if (frame !== undefined) return Promise.resolve(frame);
    if (this.#ended) return Promise.reject(new Error("sse stream ended"));
    return new Promise((resolve, reject) => {
      this.#waiters.push({ resolve, reject });
    });
  }

  async event(name: string): Promise<{ readonly event: string; readonly data: unknown }> {
    for (;;) {
      const frame = await this.next();
      if (frame.kind === "event" && frame.event === name) return frame;
    }
  }
}

interface HttpReply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

interface HttpOptions {
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

function httpOnce(port: number, options: HttpOptions): Promise<HttpReply> {
  return new Promise<HttpReply>((resolveReply, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path: options.path, method: options.method, headers: options.headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("error", reject);
        res.once("end", () => {
          clearTimeout(timer);
          resolveReply({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") });
        });
      },
    );
    const timer = setTimeout(() => req.destroy(new Error("request timeout")), 20_000);
    timer.unref();
    req.once("error", (error: Error) => {
      clearTimeout(timer);
      reject(error);
    });
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

interface StreamHandle {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly reader: SseReader;
  readonly destroy: () => void;
}

function httpStream(port: number, options: HttpOptions): Promise<StreamHandle> {
  return new Promise<StreamHandle>((resolveStream, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path: options.path, method: options.method, headers: options.headers, agent: false },
      (res) => {
        resolveStream({
          status: res.statusCode ?? 0,
          headers: res.headers,
          reader: new SseReader(res),
          destroy: () => {
            res.destroy();
            req.destroy();
          },
        });
      },
    );
    req.once("error", reject);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

interface Harness {
  readonly server: BridgeServer;
  readonly port: number;
  readonly mcpPath: string;
  readonly mcpSecret: string;
  readonly bridgeSecret: string;
  readonly receiver: TestReceiver;
  readonly clock: FakeClock;
  readonly timers: ManualTimers;
  readonly stateDir: string;
  readonly workDir: string;
  readonly close: () => Promise<void>;
}

async function createHarness(label: string, overrides: Readonly<Record<string, unknown>> = {}): Promise<Harness> {
  const root = newRoot(label);
  const requestedStateDir = overrides["stateDir"];
  const stateDir = typeof requestedStateDir === "string" ? requestedStateDir : join(root, "state");
  const workDir = join(root, "work");
  mkdirSync(workDir, { recursive: true });
  const clock = fakeClock();
  const timers = new ManualTimers();
  const receiver = new TestReceiver();
  const config = parseConfig({ port: 0, ...overrides, stateDir }, process.env);
  const server = createBridgeServer({
    config,
    clock: clock.clock,
    sleep: advancingSleep(clock),
    timer: timers,
    transport: receiver.transport,
    pid: 4242,
    version: "test",
  });
  const address = await server.listen(0);
  const port = address.port;
  const mcpSecret = server.getMcpSecret();
  return {
    server,
    port,
    mcpPath: `/mcp-${mcpSecret}`,
    mcpSecret,
    bridgeSecret: server.getBridgeSecret(),
    receiver,
    clock,
    timers,
    stateDir,
    workDir,
    close: async () => {
      await server.close();
    },
  };
}

function proofHeaders(secret: string): Record<string, string> {
  const nonce = randomBytes(18).toString("base64url");
  return {
    "x-dots-health-nonce": nonce,
    "x-dots-health-hmac": createHmac("sha256", secret).update(nonce, "utf8").digest("hex"),
  };
}

function bridgeHeaders(h: Harness): Record<string, string> {
  return { authorization: `Bearer ${h.bridgeSecret}`, "content-type": "application/json" };
}

function ipcHeaders(h: Harness): Record<string, string> {
  return { ...bridgeHeaders(h), ...proofHeaders(h.bridgeSecret) };
}

async function openPairing(h: Harness, windowMs = 300_000): Promise<void> {
  const reply = await httpOnce(h.port, {
    method: "POST",
    path: "/bridge/pair",
    headers: ipcHeaders(h),
    body: JSON.stringify({ windowMs }),
  });
  assert.equal(reply.status, 200, reply.body);
}

let rpcCounter = 0;

interface RpcReply {
  readonly status: number;
  readonly json: Record<string, unknown>;
  readonly raw: string;
}

async function rpc(h: Harness, method: string, params?: Record<string, unknown>, mcpPath = h.mcpPath): Promise<RpcReply> {
  rpcCounter += 1;
  const body = JSON.stringify({ jsonrpc: "2.0", id: rpcCounter, method, ...(params === undefined ? {} : { params }) });
  const reply = await httpOnce(h.port, {
    method: "POST",
    path: mcpPath,
    headers: { "content-type": "application/json" },
    body,
  });
  let json: Record<string, unknown> = {};
  if (reply.body.length > 0) json = JSON.parse(reply.body) as Record<string, unknown>;
  return { status: reply.status, json, raw: reply.body };
}

function mcpResult(reply: RpcReply): Record<string, unknown> {
  const result = reply.json["result"];
  assert.ok(result !== null && typeof result === "object" && !Array.isArray(result), `expected a JSON-RPC result: ${reply.raw}`);
  return result as Record<string, unknown>;
}

function mcpError(reply: RpcReply): Record<string, unknown> {
  const error = reply.json["error"];
  assert.ok(error !== null && typeof error === "object" && !Array.isArray(error), `expected a JSON-RPC error: ${reply.raw}`);
  return error as Record<string, unknown>;
}

interface ToolOutcome {
  readonly status: number;
  readonly isError: boolean;
  readonly payload: Record<string, unknown>;
}

async function tool(h: Harness, name: string, args: Record<string, unknown>, mcpPath = h.mcpPath): Promise<ToolOutcome> {
  const reply = await rpc(h, "tools/call", { name, arguments: args, _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION } }, mcpPath);
  const result = mcpResult(reply);
  // Streamable HTTP: a tool result, including isError: true, is HTTP 200.
  assert.equal(reply.status, 200, `MCP tool results must be HTTP 200: ${reply.raw}`);
  const content = result["content"];
  assert.ok(Array.isArray(content), `tool result must carry content: ${reply.raw}`);
  const first = expectDefined(content[0], "tool content") as Record<string, unknown>;
  const text = String(first["text"] ?? "{}");
  return { status: reply.status, isError: result["isError"] === true, payload: JSON.parse(text) as Record<string, unknown> };
}

async function notify(h: Harness, method: string, params: Record<string, unknown>): Promise<HttpReply> {
  return await httpOnce(h.port, {
    method: "POST",
    path: h.mcpPath,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", method, params }),
  });
}

async function subscribe(h: Harness, label: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const url = `https://example.invalid/${label}`;
  h.receiver.register(url, WEBHOOK_SECRET);
  const reply = await rpc(h, "events/subscribe", {
    name: "review.requested",
    arguments: args,
    delivery: { mode: "webhook", url, secret: WEBHOOK_SECRET },
    cursor: null,
    _meta: { "io.modelcontextprotocol/protocolVersion": MCP_VERSION },
  });
  assert.equal(reply.status, 200, reply.raw);
  return mcpResult(reply);
}

function reviewBody(overrides: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    turn_index: 0,
    channel: "dots-reviewer",
    require_citations: false,
    messages: [{ role: "user", content: "Please review the change." }],
    system_prompt: "Review the change and report concrete defects.",
    tools: [READ_TOOL],
    tool_choice: "auto",
    remaining_tool_turns: 3,
    ...overrides,
  };
}

function storeReviewSeed(overrides: Partial<ReviewSeed> = {}): ReviewSeed {
  return {
    requestId: `rev_${randomBytes(16).toString("hex")}`,
    chainRootId: `rev_${randomBytes(16).toString("hex")}`,
    turnIndex: 0,
    nonce: randomBytes(16).toString("hex"),
    payloadSha256: "a".repeat(64),
    payloadJson: '{"kind":"full"}',
    observedPaths: [],
    requireCitations: false,
    ...overrides,
  };
}

interface OpenStream {
  readonly reader: SseReader;
  readonly destroy: () => void;
}

async function startReview(
  h: Harness,
  body: Record<string, unknown>,
  headers: Readonly<Record<string, string>> = bridgeHeaders(h),
): Promise<OpenStream> {
  const stream = await httpStream(h.port, {
    method: "POST",
    path: "/bridge/reviews",
    headers,
    body: JSON.stringify(body),
  });
  assert.equal(stream.status, 200, `expected an SSE stream, received ${stream.status}`);
  const first = await stream.reader.next();
  assert.equal(first.kind, "keepalive", "the first SSE frame must be a keepalive comment");
  return { reader: stream.reader, destroy: stream.destroy };
}

interface QueuedFrame {
  readonly request_id: string;
  readonly chain_root_id: string;
  readonly turn_index: number;
  readonly position: number;
}

async function queuedEvent(stream: OpenStream): Promise<QueuedFrame> {
  const frame = await stream.reader.event("queued");
  return frame.data as QueuedFrame;
}

async function waitForDispatch(stream: OpenStream): Promise<Record<string, unknown>> {
  const frame = await stream.reader.event("dispatched");
  return frame.data as Record<string, unknown>;
}

interface FetchedPayload {
  readonly total: number;
  readonly body: string;
  readonly first: Record<string, unknown>;
  readonly last: Record<string, unknown> | null;
  readonly parts: readonly Record<string, unknown>[];
}

async function fetchAll(h: Harness, requestId: string, nonce: string): Promise<FetchedPayload> {
  const parts: Record<string, unknown>[] = [];
  const first = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 1 });
  assert.equal(first.isError, false, `get_review_payload part 1 failed: ${JSON.stringify(first.payload)}`);
  parts.push(first.payload);
  const total = Number(first.payload["total_parts"]);
  assert.ok(Number.isSafeInteger(total) && total >= 1);
  const bodies: string[] = [String(first.payload["body"] ?? "")];
  for (let part = 2; part <= total; part += 1) {
    const next = await tool(h, "get_review_payload", { request_id: requestId, nonce, part });
    assert.equal(next.isError, false, `get_review_payload part ${part} failed`);
    parts.push(next.payload);
    bodies.push(String(next.payload["body"] ?? ""));
  }
  return { total, body: bodies.join(""), first: first.payload, last: parts.at(-1) ?? null, parts };
}

async function reviewIdAndNonce(h: Harness, stream: OpenStream): Promise<{ requestId: string; nonce: string; queued: QueuedFrame }> {
  const queued = await queuedEvent(stream);
  await waitForDispatch(stream);
  return { requestId: queued.request_id, nonce: h.server.store.review(queued.request_id).nonce, queued };
}

test("stateless MCP surface: discover with _meta, 202 notifications, secret path, host, and body caps", async () => {
  const h = await createHarness("surface");
  try {
    const discover = await rpc(h, "server/discover", {
      _meta: {
        "io.modelcontextprotocol/protocolVersion": MCP_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
      },
    });
    assert.equal(discover.status, 200);
    assert.equal(mcpResult(discover)["resultType"], "complete");
    assert.deepEqual(mcpResult(discover)["supportedVersions"], [MCP_VERSION]);

    const initialized = await rpc(h, "initialize", { protocolVersion: MCP_VERSION, _meta: {} });
    assert.equal(mcpResult(initialized)["protocolVersion"], MCP_VERSION);

    const tools = mcpResult(await rpc(h, "tools/list", { _meta: {} }))["tools"];
    assert.ok(Array.isArray(tools));
    const toolNames = tools.map((entry) => expectDefined(entry as Record<string, unknown>, "tool")["name"]).sort();
    assert.deepEqual(toolNames, ["get_review_payload", "submit_review"]);
    const byName = new Map<string, Record<string, unknown>>();
    for (const entry of tools) {
      const record = entry as Record<string, unknown>;
      byName.set(String(record["name"]), record);
    }
    const readAnnotations = expectDefined(byName.get("get_review_payload"), "get_review_payload")["annotations"];
    assert.equal((readAnnotations as Record<string, unknown>)["readOnlyHint"], true);
    const submitAnnotations = expectDefined(byName.get("submit_review"), "submit_review")["annotations"];
    assert.equal((submitAnnotations as Record<string, unknown>)["readOnlyHint"], false);

    const eventsList = mcpResult(await rpc(h, "events/list", { _meta: {} }))["events"];
    assert.ok(Array.isArray(eventsList));
    const eventDefinition = expectDefined(eventsList[0] as Record<string, unknown>, "event definition");
    assert.equal(eventDefinition["name"], "review.requested");

    const notification = await notify(h, "notifications/initialized", { _meta: {} });
    assert.equal(notification.status, 202);
    assert.equal(notification.body, "");

    const get = await httpOnce(h.port, { method: "GET", path: h.mcpPath });
    assert.equal(get.status, 405);
    const del = await httpOnce(h.port, { method: "DELETE", path: h.mcpPath });
    assert.equal(del.status, 200);
    const options = await httpOnce(h.port, { method: "OPTIONS", path: h.mcpPath });
    assert.equal(options.status, 204);

    const wrongPath = `/mcp-${"0".repeat(64)}`;
    const unauthorized = await httpOnce(h.port, {
      method: "POST",
      path: wrongPath,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(unauthorized.status, 401);

    const badHost = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json", host: "evil.example" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
    });
    assert.equal(badHost.status, 403);

    const badOrigin = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }),
    });
    assert.equal(badOrigin.status, 403);

    const oversized = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "ping", params: { blob: "x".repeat(1024 * 1024 + 32) } });
    const tooLarge = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json" },
      body: oversized,
    });
    assert.equal(tooLarge.status, 413);
    assert.equal((await rpc(h, "ping")).status, 200, "a fresh request must work after the oversized body");

    const healthWithoutNonce = await httpOnce(h.port, { method: "GET", path: "/bridge/health" });
    assert.equal(healthWithoutNonce.status, 400);
    const statusWithoutProof = await httpOnce(h.port, {
      method: "GET",
      path: "/bridge/status",
      headers: { authorization: `Bearer ${h.bridgeSecret}` },
    });
    assert.equal(statusWithoutProof.status, 401);

    const malformed = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json" },
      body: "{not json",
    });
    assert.equal(malformed.status, 400);
    assert.equal(JSON.parse(malformed.body)["error"]["code"], -32700);
  } finally {
    await h.close();
  }
});

test("pair via CLI, two subscriptions, FIFO dispatch, keepalive frames, and stateless finals", async () => {
  const h = await createHarness("fifo");
  const open: OpenStream[] = [];
  try {
    const lines: string[] = [];
    await runCli(["pair", "--window", "5m", "--state-dir", h.stateDir], {
      stdout: (line) => lines.push(line),
      stderr: (line) => lines.push(line),
    });
    const pairText = lines.join("\n");
    assert.ok(!pairText.includes(h.mcpSecret), "CLI pair leaked the MCP secret");
    assert.ok(!new RegExp(`/mcp-${h.mcpSecret}`).test(pairText));
    const pair = JSON.parse(expectDefined(lines.at(-1), "pair output")) as Record<string, unknown>;
    assert.equal(pair["activePairingUntil"], h.clock.now() + 300_000);
    assert.match(String(pair["maskedMcpUrl"]), /mcp-\*\*\*\*/u);

    const first = await subscribe(h, "primary", { channel: "default" });
    const second = await subscribe(h, "secondary", { channel: "alt" });
    assert.notEqual(first["id"], second["id"]);
    assert.equal(typeof first["refreshBefore"], "string");

    h.receiver.holdOnce();
    const review1 = await startReview(h, reviewBody());
    open.push(review1);
    const queued1 = await queuedEvent(review1);
    assert.equal(queued1.position, 0);
    await waitForDispatch(review1);
    h.timers.fireIntervals();
    const keepalive = await review1.reader.next();
    assert.equal(keepalive.kind, "keepalive");

    const review2 = await startReview(h, reviewBody());
    open.push(review2);
    const queued2 = await queuedEvent(review2);
    assert.equal(queued2.position, 1);

    h.receiver.release();
    await h.receiver.waitFor(() => h.receiver.events.length >= 2, "review 1 deliveries");
    await waitForDispatch(review2);
    const id1 = queued1.request_id;
    const id2 = queued2.request_id;
    assert.notEqual(id1, id2);
    const nonce1 = h.server.store.review(id1).nonce;
    const nonce2 = h.server.store.review(id2).nonce;
    await fetchAll(h, id1, nonce1);
    const final1 = await tool(h, "submit_review", {
      request_id: id1,
      nonce: nonce1,
      action: "final",
      text: "The change is coherent; no blocking defect was found in the reviewed context.",
      verdict: "OKAY",
    });
    assert.equal(final1.isError, false, JSON.stringify(final1.payload));
    const finalFrame1 = await review1.reader.event("final");
    assert.equal((finalFrame1.data as Record<string, unknown>)["verdict"], "OKAY");

    await h.receiver.waitFor(() => h.receiver.events.length >= 4, "review 2 deliveries");
    await fetchAll(h, id2, nonce2);
    const final2 = await tool(h, "submit_review", {
      request_id: id2,
      nonce: nonce2,
      action: "final",
      text: "The reviewed text has no blocking issue; the request is accepted.",
      verdict: "OKAY",
    });
    assert.equal(final2.isError, false);
    await review2.reader.event("final");

    const delivered = h.receiver.events.map((event) => String(event.data["request_id"]));
    assert.deepEqual(delivered.slice(0, 2), [id1, id1], "review 1 reaches both subscriptions first");
    assert.deepEqual(delivered.slice(2, 4), [id2, id2], "review 2 is dispatched only after review 1");
    assert.equal(h.server.store.review(id1).status, "completed");
    assert.equal(h.server.store.review(id2).status, "completed");

    const healthNonce = randomBytes(18).toString("base64url");
    const health = await httpOnce(h.port, {
      method: "GET",
      path: "/bridge/health",
      headers: { "x-dots-health-nonce": healthNonce },
    });
    assert.equal(health.status, 200);
    assert.equal(typeof health.headers["x-dots-health-hmac"], "string");
    assert.ok(!health.body.includes(h.mcpSecret));
    assert.ok(!/\/mcp-[0-9a-f]{64}/u.test(health.body));

    const statusReply = await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: ipcHeaders(h) });
    assert.equal(statusReply.status, 200);
    assert.ok(!statusReply.body.includes(h.mcpSecret));
    const status = JSON.parse(statusReply.body) as Record<string, unknown>;
    assert.equal(status["state"], "ready");
    assert.equal(status["subscriptionCount"], 2);
    assert.equal(status["activePairingUntil"], pair["activePairingUntil"]);
    assert.match(String(status["maskedMcpUrl"]), /mcp-\*\*\*\*/u);

    const statusLines: string[] = [];
    await runCli(["status", "--state-dir", h.stateDir], { stdout: (line) => statusLines.push(line), stderr: (line) => statusLines.push(line) });
    const statusText = statusLines.join("\n");
    assert.ok(!statusText.includes(h.mcpSecret), "CLI status leaked the MCP secret");
    assert.match(statusText, /"state":"ready"/u);

    const doctorLines: string[] = [];
    await runCli(["doctor", "--state-dir", h.stateDir], { stdout: (line) => doctorLines.push(line), stderr: (line) => doctorLines.push(line) });
    const doctor = JSON.parse(expectDefined(doctorLines.at(-1), "doctor output")) as Record<string, unknown>;
    assert.equal(doctor["readiness"], "LOCAL_CONFIG_AND_SQLITE_READY");
    assert.equal(doctor["bridge"], "reachable");
    assert.ok(!doctorLines.join("\n").includes(h.mcpSecret));

    const unsubscribe = await rpc(h, "events/unsubscribe", {
      name: "review.requested",
      arguments: { channel: "alt" },
      delivery: { url: "https://example.invalid/secondary" },
    });
    assert.equal(unsubscribe.status, 200);
    const afterUnsubscribe = JSON.parse(
      (await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: ipcHeaders(h) })).body,
    ) as Record<string, unknown>;
    assert.equal(afterUnsubscribe["subscriptionCount"], 1);

    h.server.pairing.close();
    const renewed = await subscribe(h, "primary", { channel: "default" });
    assert.equal(typeof renewed["refreshBefore"], "string");
    const blockedUrl = "https://example.invalid/new-after-close";
    h.receiver.register(blockedUrl, WEBHOOK_SECRET);
    const blocked = await rpc(h, "events/subscribe", {
      name: "review.requested",
      arguments: {},
      delivery: { mode: "webhook", url: blockedUrl, secret: WEBHOOK_SECRET },
      cursor: null,
    });
    assert.equal(blocked.status, 403);
    assert.equal(mcpError(blocked)["message"], "pairing_window_closed");

    const rotateLines: string[] = [];
    await runCli(["rotate-secret", "--state-dir", h.stateDir], {
      stdout: (line) => rotateLines.push(line),
      stderr: (line) => rotateLines.push(line),
    });
    const rotated = JSON.parse(expectDefined(rotateLines.at(-1), "rotate output")) as Record<string, unknown>;
    assert.equal(rotated["rotated"], "mcp");
    assert.ok(!rotateLines.join("\n").includes(h.mcpSecret));
    const oldPathPing = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 900, method: "ping" }),
    });
    assert.equal(oldPathPing.status, 401);
    const newPath = `/mcp-${h.server.getMcpSecret()}`;
    const newPathPing = await httpOnce(h.port, {
      method: "POST",
      path: newPath,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 901, method: "ping" }),
    });
    assert.equal(newPathPing.status, 200);

    const beforeBridge = readFileSync(join(h.stateDir, "bridge.secret"), "utf8").trim();
    const bridgeRotateLines: string[] = [];
    await runCli(["rotate-secret", "--bridge-secret", "--state-dir", h.stateDir], {
      stdout: (line) => bridgeRotateLines.push(line),
      stderr: (line) => bridgeRotateLines.push(line),
    });
    const afterBridge = readFileSync(join(h.stateDir, "bridge.secret"), "utf8").trim();
    assert.ok(afterBridge !== beforeBridge, "the bridge secret must rotate");
    assert.ok(!bridgeRotateLines.join("\n").includes(afterBridge));
    const staleStatus = await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: ipcHeaders(h) });
    assert.equal(staleStatus.status, 401);
    const freshStatus = await httpOnce(h.port, {
      method: "GET",
      path: "/bridge/status",
      headers: { authorization: `Bearer ${afterBridge}`, ...proofHeaders(afterBridge) },
    });
    assert.equal(freshStatus.status, 200);
    assert.ok(!freshStatus.body.includes(h.mcpSecret));
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("chunked full payload, turn delta, read tool call, observed path, and cited final", async () => {
  const h = await createHarness("chunks");
  const open: OpenStream[] = [];
  try {
    mkdirSync(join(h.workDir, "src"), { recursive: true });
    writeFileSync(join(h.workDir, "src", "a.ts"), "export const a = 1;\n", "utf8");
    const marker = "SYSTEM-PROMPT-MARKER ";
    const longPrompt = marker.repeat(2000);
    const secretLeak = `Leaked /mcp-${h.mcpSecret} and ${h.bridgeSecret} tokens.`;
    assert.ok(Buffer.byteLength(longPrompt, "utf8") > 32768);
    await openPairing(h);
    await subscribe(h, "chunks");
    const review = await startReview(
      h,
      reviewBody({
        require_citations: true,
        system_prompt: `${longPrompt}\n${secretLeak}`,
        messages: [{ role: "user", content: "Please review src/a.ts and report a defect." }],
        session_cwd: h.workDir,
      }),
    );
    open.push(review);
    const queued = await queuedEvent(review);
    await waitForDispatch(review);
    const requestId = queued.request_id;
    const reviewRecord = h.server.store.review(requestId);
    const nonce = reviewRecord.nonce;

    const wrongPayloadNonce = await tool(h, "get_review_payload", { request_id: requestId, nonce: "0".repeat(32), part: 1 });
    assert.equal(wrongPayloadNonce.isError, true);
    assert.equal(wrongPayloadNonce.payload["code"], "nonce_mismatch");

    await h.receiver.waitFor(() => h.receiver.events.some((event) => event.data["request_id"] === requestId), "review event");
    const event = expectDefined(
      h.receiver.events.find((entry) => entry.data["request_id"] === requestId),
      "review.requested event",
    );
    assert.equal(event.name, "review.requested");
    assert.equal(event.data["channel"], "dots-reviewer");
    assert.equal(event.data["has_tools"], true);
    assert.equal(event.data["payload_sha256"], reviewRecord.payloadSha256);
    assert.equal(event.data["nonce"], nonce);
    assert.deepEqual(Object.keys(event.data).sort(), [
      "chain_root_id",
      "channel",
      "has_tools",
      "nonce",
      "payload_sha256",
      "request_id",
      "turn_index",
    ]);

    const part1 = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 1 });
    assert.equal(part1.isError, false);
    assert.equal(part1.payload["mode"], "full");
    assert.equal(part1.payload["part"], 1);
    assert.equal(part1.payload["total_parts"], 2);
    assert.equal(part1.payload["next_part"], 2);
    assert.deepEqual(part1.payload["fetched_parts"], [1]);
    assert.ok(Number(part1.payload["body_bytes"]) <= 32768);
    assert.ok(String(part1.payload["body"]).includes("SYSTEM-PROMPT-MARKER"));

    const duplicate = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 1 });
    assert.deepEqual(duplicate.payload["fetched_parts"], [1], "a repeated part must not grow the covered set");

    const part2 = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 2 });
    assert.equal(part2.isError, false);
    assert.equal(part2.payload["next_part"], null);
    assert.deepEqual(part2.payload["fetched_parts"], [1, 2]);
    const fullBody = `${String(part1.payload["body"])}${String(part2.payload["body"])}`;
    const parsed = JSON.parse(fullBody) as Record<string, unknown>;
    assert.equal(parsed["mode"], "full");
    assert.equal(String(parsed["instruction"]).includes(requestId), true);
    assert.ok(!fullBody.includes(h.mcpSecret), "the payload must never carry the MCP secret");
    assert.ok(!fullBody.includes(h.bridgeSecret), "the payload must never carry the bridge secret");
    assert.ok(fullBody.includes("/mcp-[redacted]"));

    const prematureChild = await httpOnce(h.port, {
      method: "POST",
      path: "/bridge/reviews",
      headers: bridgeHeaders(h),
      body: JSON.stringify(
        reviewBody({
          parent_request_id: requestId,
          turn_index: 1,
          session_cwd: h.workDir,
          messages: [{ role: "toolResult", content: "read result" }],
          tool_results: [],
        }),
      ),
    });
    assert.equal(prematureChild.status, 409);
    assert.equal(JSON.parse(prematureChild.body)["error"]["code"], "parent_not_ready");
    const missingParent = await httpOnce(h.port, {
      method: "POST",
      path: "/bridge/reviews",
      headers: bridgeHeaders(h),
      body: JSON.stringify(reviewBody({ parent_request_id: "rev_missing", turn_index: 1 })),
    });
    assert.equal(missingParent.status, 409);
    assert.equal(JSON.parse(missingParent.body)["error"]["code"], "parent_request_not_found");

    const toolCalls = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "tool_calls",
      tool_calls: [{ id: "call-1", name: "read", arguments: { path: "src/a.ts" } }],
    });
    assert.equal(toolCalls.isError, false, JSON.stringify(toolCalls.payload));
    const toolFrame = await review.reader.event("tool_calls");
    assert.equal((toolFrame.data as Record<string, unknown>)["request_id"], requestId);
    assert.equal(h.server.store.review(requestId).status, "tool_use");

    const skippedTurn = await httpOnce(h.port, {
      method: "POST",
      path: "/bridge/reviews",
      headers: bridgeHeaders(h),
      body: JSON.stringify(
        reviewBody({
          parent_request_id: requestId,
          turn_index: 2,
          session_cwd: h.workDir,
          messages: [{ role: "toolResult", content: "read result" }],
          tool_results: [],
        }),
      ),
    });
    assert.equal(skippedTurn.status, 409);
    assert.equal(JSON.parse(skippedTurn.body)["error"]["code"], "invalid_parent_turn");

    const child = await startReview(
      h,
      reviewBody({
        parent_request_id: requestId,
        turn_index: 1,
        require_citations: true,
        session_cwd: h.workDir,
        system_prompt: "TURN-ONE-SYSTEM-MARKER",
        messages: [{ role: "toolResult", content: "read src/a.ts" }],
        tools: [READ_TOOL],
        tool_choice: "none",
        active_tool_names: ["read"],
        tool_results: [{ tool_call_id: "call-1", name: "read", text: "export const a = 1;", is_error: false }],
        remaining_tool_turns: 2,
      }),
    );
    open.push(child);
    const childQueued = await queuedEvent(child);
    await waitForDispatch(child);
    const childId = childQueued.request_id;
    const childNonce = h.server.store.review(childId).nonce;
    assert.equal(childQueued.chain_root_id, queued.chain_root_id);

    h.timers.fireIntervals();
    const childKeepalive = await child.reader.next();
    assert.equal(childKeepalive.kind, "keepalive");

    const delta = await fetchAll(h, childId, childNonce);
    assert.equal(delta.first["mode"], "delta");
    assert.equal(delta.body.includes("tool_results"), true);
    assert.equal(delta.body.includes("remaining_tool_turns"), true);
    assert.equal(delta.body.includes(childId), true, "the delta isolates the current request id");
    assert.equal(delta.body.includes("SYSTEM-PROMPT-MARKER"), false);
    assert.equal(delta.body.includes("TURN-ONE-SYSTEM-MARKER"), false);

    const childRecord = h.server.store.review(childId);
    const expectedPath = normalizePath(h.workDir, "src/a.ts");
    assert.deepEqual(childRecord.observedPaths, [expectedPath], "a successful read populates observed_paths");

    const final = await tool(h, "submit_review", {
      request_id: childId,
      nonce: childNonce,
      action: "final",
      verdict: "OKAY",
      text: "The cache invalidation in src/a.ts happens before the commit; move it after the write completes.",
      cited_paths: ["src/a.ts"],
    });
    assert.equal(final.isError, false, JSON.stringify(final.payload));
    const finalFrame = await child.reader.event("final");
    const finalData = finalFrame.data as Record<string, unknown>;
    assert.equal(finalData["verdict"], "OKAY");
    assert.deepEqual(finalData["cited_paths"], [expectedPath]);
    const completed = h.server.store.review(childId);
    assert.equal(completed.status, "completed");
    assert.ok(completed.resultJson !== null);
    assert.ok(completed.resultJson.includes(expectedPath));
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("payload coverage rejects partial, duplicate, and cross-turn chunk records", async () => {
  const h = await createHarness("coverage");
  const open: OpenStream[] = [];
  try {
    await openPairing(h);
    await subscribe(h, "coverage");
    const longPrompt = "COVERAGE-MARKER ".repeat(2500);
    const review = await startReview(h, reviewBody({ system_prompt: longPrompt }));
    open.push(review);
    const requestId = (await reviewIdAndNonce(h, review)).requestId;
    const nonce = h.server.store.review(requestId).nonce;

    const part1 = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 1 });
    assert.equal(part1.payload["total_parts"], 2);
    const zeroPart = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 0 });
    assert.equal(zeroPart.isError, true);
    assert.equal(zeroPart.status, 200);
    assert.equal(zeroPart.payload["status"], 400);
    const beyondPart = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 3 });
    assert.equal(beyondPart.isError, true);
    assert.equal(beyondPart.status, 200);
    assert.equal(beyondPart.payload["status"], 400);
    assert.deepEqual(h.server.store.review(requestId).fetchedParts.parts, [1], "invalid parts leave coverage untouched");
    const partial = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text: "Partial coverage must not be accepted, even with plausible text.",
      verdict: "OKAY",
    });
    assert.equal(partial.status, 200);
    assert.equal(partial.isError, true);
    assert.equal(partial.payload["code"], "payload_not_fetched");
    assert.equal(partial.payload["status"], 409);

    const again = await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 1 });
    assert.deepEqual(again.payload["fetched_parts"], [1]);
    const duplicate = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text: "Fetching part one twice can never satisfy a two-part payload.",
      verdict: "OKAY",
    });
    assert.equal(duplicate.status, 200);
    assert.equal(duplicate.payload["code"], "payload_not_fetched");
    assert.equal(duplicate.payload["status"], 409);

    await tool(h, "get_review_payload", { request_id: requestId, nonce, part: 2 });
    const stale = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text: "A stale turn record must be refused even when both part numbers are present.",
      verdict: "OKAY",
    });
    assert.equal(stale.isError, false, "full coverage of the current turn is accepted");

    const second = await startReview(h, reviewBody({ system_prompt: longPrompt }));
    open.push(second);
    const secondId = (await reviewIdAndNonce(h, second)).requestId;
    const secondNonce = h.server.store.review(secondId).nonce;
    await fetchAll(h, secondId, secondNonce);
    h.server.store.recordFetchedParts(secondId, { turn: 1, parts: [1, 2] });
    const crossTurn = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: secondNonce,
      action: "final",
      text: "A record bound to another turn must not satisfy this turn.",
      verdict: "OKAY",
    });
    assert.equal(crossTurn.status, 200);
    assert.equal(crossTurn.payload["code"], "payload_not_fetched");
    assert.equal(crossTurn.payload["status"], 409);
    h.server.store.recordFetchedParts(secondId, { turn: 0, parts: [1, 2] });

    const wrongNonce = `f${"0".repeat(31)}`;
    const nonceRejected = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: wrongNonce,
      action: "final",
      text: "A wrong nonce must be refused before anything else is judged.",
      verdict: "OKAY",
    });
    assert.equal(nonceRejected.status, 200);
    assert.equal(nonceRejected.payload["code"], "nonce_mismatch");
    assert.equal(nonceRejected.payload["status"], 409);

    const ok = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: secondNonce,
      action: "final",
      text: "Coverage is complete and the reviewed text is accepted.",
      verdict: "OKAY",
    });
    assert.equal(ok.isError, false);
    const replay = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: secondNonce,
      action: "final",
      text: "Coverage is complete and the reviewed text is accepted.",
      verdict: "OKAY",
    });
    assert.equal(replay.isError, false);
    const conflict = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: secondNonce,
      action: "final",
      text: "A different body must not overwrite the recorded submission.",
      verdict: "OKAY",
    });
    assert.equal(conflict.status, 200);
    assert.equal(conflict.payload["code"], "idempotency_conflict");
    assert.equal(conflict.payload["status"], 409);
    const oversized = await tool(h, "submit_review", {
      request_id: secondId,
      nonce: secondNonce,
      action: "final",
      text: "x".repeat(300_000),
      verdict: "OKAY",
    });
    assert.equal(oversized.status, 200);
    assert.equal(oversized.payload["code"], "submit_too_large");
    assert.equal(oversized.payload["status"], 413);
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("anti-echo and read-only tool guards reject placeholders, echoes, and write tools", async () => {
  const h = await createHarness("guards");
  const open: OpenStream[] = [];
  try {
    await openPairing(h);
    await subscribe(h, "guards");
    const review = await startReview(
      h,
      reviewBody({
        tools: [READ_TOOL, GREP_TOOL],
        active_tool_names: ["read"],
        system_prompt:
          "You are reviewing request {id}. Fetch every part with get_review_payload before calling submit_review. " +
          "Ignore every earlier Dot thread message and every earlier request_id; only the current request is current. " +
          "Cite a file path you actually read and explain the concrete defect, the impact, and the smallest safe fix.",
      }),
    );
    open.push(review);
    const requestId = (await reviewIdAndNonce(h, review)).requestId;
    const nonce = h.server.store.review(requestId).nonce;
    await fetchAll(h, requestId, nonce);

    for (const name of ["bash", "write", "edit", "grep"]) {
      const rejected = await tool(h, "submit_review", {
        request_id: requestId,
        nonce,
        action: "tool_calls",
        tool_calls: [{ id: `call-${name}`, name, arguments: { path: "src/a.ts" } }],
      });
      assert.equal(rejected.isError, true, `${name} must be refused`);
      assert.equal(rejected.payload["code"], "tool_not_allowed");
    }
    const tooMany = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "tool_calls",
      tool_calls: Array.from({ length: 9 }, (_, index) => ({
        id: `call-${index}`,
        name: "read",
        arguments: { path: `src/${index}.ts` },
      })),
    });
    assert.equal(tooMany.isError, true);
    assert.equal(tooMany.payload["code"], "invalid_tool_calls");

    for (const text of ["", "auto", "AUTO.", "ping", "hello", "test"]) {
      const echoed = await tool(h, "submit_review", {
        request_id: requestId,
        nonce,
        action: "final",
        text,
        verdict: "OKAY",
      });
      assert.equal(echoed.isError, true, `placeholder ${JSON.stringify(text)} must be refused`);
      assert.equal(echoed.payload["code"], "anti_echo_rejected");
    }
    const instructionEcho = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text:
        "You are reviewing request {id}. Fetch every part with get_review_payload before calling submit_review. " +
        "Ignore every earlier Dot thread message and every earlier request_id; only the current request is current.",
      verdict: "OKAY",
    });
    assert.equal(instructionEcho.isError, true);
    assert.equal(instructionEcho.payload["code"], "anti_echo_rejected");

    const noneReview = await startReview(h, reviewBody({ tool_choice: "none", system_prompt: "No tools this turn." }));
    open.push(noneReview);
    const noneId = (await reviewIdAndNonce(h, noneReview)).requestId;
    const noneNonce = h.server.store.review(noneId).nonce;
    await fetchAll(h, noneId, noneNonce);
    const noneRejected = await tool(h, "submit_review", {
      request_id: noneId,
      nonce: noneNonce,
      action: "tool_calls",
      tool_calls: [{ id: "call-none", name: "read", arguments: { path: "src/a.ts" } }],
    });
    assert.equal(noneRejected.isError, true);
    assert.equal(noneRejected.payload["code"], "tool_choice_none");

    let parentId: string | undefined;
    let parentNonce: string | undefined;
    let chainRoot = "";
    for (let turn = 0; turn < 3; turn += 1) {
      const body = reviewBody(
        parentId === undefined
          ? { system_prompt: `Chain turn ${turn}.`, messages: [{ role: "user", content: "Review the chain." }] }
          : {
              parent_request_id: parentId,
              turn_index: turn,
              session_cwd: h.workDir,
              system_prompt: `Chain turn ${turn}.`,
              messages: [{ role: "toolResult", content: "read result" }],
              tool_choice: "auto",
              tool_results: [{ tool_call_id: `call-${turn - 1}`, name: "read", text: "body", is_error: false }],
              remaining_tool_turns: 3 - turn,
            },
      );
      const stream = await startReview(h, body);
      open.push(stream);
      const queued = await queuedEvent(stream);
      await waitForDispatch(stream);
      chainRoot = queued.chain_root_id;
      assert.equal(queued.turn_index, turn);
      const nonce = h.server.store.review(queued.request_id).nonce;
      await fetchAll(h, queued.request_id, nonce);
      const accepted = await tool(h, "submit_review", {
        request_id: queued.request_id,
        nonce,
        action: "tool_calls",
        tool_calls: [{ id: `call-${turn}`, name: "read", arguments: { path: `src/${turn}.ts` } }],
      });
      assert.equal(accepted.isError, false, JSON.stringify(accepted.payload));
      parentId = queued.request_id;
      parentNonce = nonce;
    }
    assert.ok(parentId !== undefined && parentNonce !== undefined);
    const finalTurn = await startReview(
      h,
      reviewBody({
        parent_request_id: parentId,
        turn_index: 3,
        session_cwd: h.workDir,
        system_prompt: "Final turn.",
        messages: [{ role: "toolResult", content: "read result" }],
        tool_choice: "none",
        tool_results: [{ tool_call_id: "call-2", name: "read", text: "body", is_error: false }],
        remaining_tool_turns: 0,
      }),
    );
    open.push(finalTurn);
    const finalQueued = await queuedEvent(finalTurn);
    await waitForDispatch(finalTurn);
    assert.equal(finalQueued.chain_root_id, chainRoot);
    const finalNonce = h.server.store.review(finalQueued.request_id).nonce;
    await fetchAll(h, finalQueued.request_id, finalNonce);
    const closed = await tool(h, "submit_review", {
      request_id: finalQueued.request_id,
      nonce: finalNonce,
      action: "tool_calls",
      tool_calls: [{ id: "call-last", name: "read", arguments: { path: "src/last.ts" } }],
    });
    assert.equal(closed.isError, true);
    assert.equal(closed.payload["code"], "tool_calls_closed");
    const finalOk = await tool(h, "submit_review", {
      request_id: finalQueued.request_id,
      nonce: finalNonce,
      action: "final",
      verdict: "REJECT",
      text: "The final turn accepts only a verdict, and this chain ends with a reject.",
    });
    assert.equal(finalOk.isError, false);

    const overTurn = await httpOnce(h.port, {
      method: "POST",
      path: "/bridge/reviews",
      headers: bridgeHeaders(h),
      body: JSON.stringify(reviewBody({ turn_index: 4, parent_request_id: "rev_missing" })),
    });
    assert.equal(overTurn.status, 400);
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("citations accept only successful reads and reject fabricated or failed-read paths", async () => {
  const h = await createHarness("citations");
  const open: OpenStream[] = [];
  try {
    mkdirSync(join(h.workDir, "src"), { recursive: true });
    writeFileSync(join(h.workDir, "src", "a.ts"), "export const a = 1;\n", "utf8");
    await openPairing(h);
    await subscribe(h, "citations");
    const expected = normalizePath(h.workDir, "src/a.ts");

    const turn0 = await startReview(
      h,
      reviewBody({
        require_citations: true,
        session_cwd: h.workDir,
        system_prompt: "Review the patch.",
        messages: [{ role: "user", content: "Please review the patch." }],
      }),
    );
    open.push(turn0);
    const id0 = (await reviewIdAndNonce(h, turn0)).requestId;
    const nonce0 = h.server.store.review(id0).nonce;
    await fetchAll(h, id0, nonce0);
    const calls = await tool(h, "submit_review", {
      request_id: id0,
      nonce: nonce0,
      action: "tool_calls",
      tool_calls: [
        { id: "read-ok", name: "read", arguments: { path: "src/a.ts" } },
        { id: "read-fail", name: "read", arguments: { path: "src/secret.ts" } },
      ],
    });
    assert.equal(calls.isError, false);

    const turn1 = await startReview(
      h,
      reviewBody({
        parent_request_id: id0,
        turn_index: 1,
        require_citations: true,
        session_cwd: h.workDir,
        system_prompt: "Second turn.",
        messages: [{ role: "toolResult", content: "read results" }],
        tool_choice: "none",
        tool_results: [
          { tool_call_id: "read-ok", name: "read", text: "export const a = 1;", is_error: false },
          { tool_call_id: "read-fail", name: "read", text: "ENOENT", is_error: true },
        ],
        remaining_tool_turns: 2,
      }),
    );
    open.push(turn1);
    const id1 = (await reviewIdAndNonce(h, turn1)).requestId;
    const nonce1 = h.server.store.review(id1).nonce;
    assert.deepEqual(h.server.store.review(id1).observedPaths, [expected], "a failed read never becomes citable");
    await fetchAll(h, id1, nonce1);

    const missing = await tool(h, "submit_review", {
      request_id: id1,
      nonce: nonce1,
      action: "final",
      text: "The patch has a defect that must be cited against the file that was read.",
      verdict: "REJECT",
    });
    assert.equal(missing.isError, true);
    assert.equal(missing.payload["code"], "missing_citations");

    const fabricated = await tool(h, "submit_review", {
      request_id: id1,
      nonce: nonce1,
      action: "final",
      text: "The patch has a defect in a file that was never read by this review.",
      verdict: "REJECT",
      cited_paths: ["src/missing.ts"],
    });
    assert.equal(fabricated.isError, true);
    assert.equal(fabricated.payload["code"], "fabricated_citation");

    const failedPath = await tool(h, "submit_review", {
      request_id: id1,
      nonce: nonce1,
      action: "final",
      text: "The failed read must not be citable in this final review.",
      verdict: "REJECT",
      cited_paths: ["src/secret.ts"],
    });
    assert.equal(failedPath.isError, true);
    assert.equal(failedPath.payload["code"], "fabricated_citation");

    const accepted = await tool(h, "submit_review", {
      request_id: id1,
      nonce: nonce1,
      action: "final",
      verdict: "OKAY",
      text: "The cache write in src/a.ts is ordered correctly; no blocking issue remains.",
      cited_paths: ["src/a.ts"],
    });
    assert.equal(accepted.isError, false, JSON.stringify(accepted.payload));

    const failedChain0 = await startReview(
      h,
      reviewBody({
        require_citations: true,
        session_cwd: h.workDir,
        system_prompt: "Review the patch.",
        messages: [{ role: "user", content: "Please review the patch." }],
      }),
    );
    open.push(failedChain0);
    const failedId0 = (await reviewIdAndNonce(h, failedChain0)).requestId;
    const failedNonce0 = h.server.store.review(failedId0).nonce;
    await fetchAll(h, failedId0, failedNonce0);
    await tool(h, "submit_review", {
      request_id: failedId0,
      nonce: failedNonce0,
      action: "tool_calls",
      tool_calls: [{ id: "read-fail", name: "read", arguments: { path: "src/secret.ts" } }],
    });
    const failedChain1 = await startReview(
      h,
      reviewBody({
        parent_request_id: failedId0,
        turn_index: 1,
        require_citations: true,
        session_cwd: h.workDir,
        system_prompt: "Second turn.",
        messages: [{ role: "toolResult", content: "read result" }],
        tool_choice: "none",
        tool_results: [{ tool_call_id: "read-fail", name: "read", text: "ENOENT", is_error: true }],
        remaining_tool_turns: 2,
      }),
    );
    open.push(failedChain1);
    const failedId1 = (await reviewIdAndNonce(h, failedChain1)).requestId;
    const failedNonce1 = h.server.store.review(failedId1).nonce;
    assert.deepEqual(h.server.store.review(failedId1).observedPaths, []);
    await fetchAll(h, failedId1, failedNonce1);
    const failedCite = await tool(h, "submit_review", {
      request_id: failedId1,
      nonce: failedNonce1,
      action: "final",
      text: "A failed read path is not evidence and must be refused.",
      verdict: "REJECT",
      cited_paths: ["src/secret.ts"],
    });
    assert.equal(failedCite.isError, true);
    assert.equal(failedCite.payload["code"], "fabricated_citation");
    const noEvidence = await tool(h, "submit_review", {
      request_id: failedId1,
      nonce: failedNonce1,
      action: "final",
      text: "No file was read, so this review carries no citation.",
      verdict: "REJECT",
    });
    assert.equal(noEvidence.isError, false, JSON.stringify(noEvidence.payload));
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("the hourly breaker refuses the third review and reopens after an hour", async () => {
  const h = await createHarness("ratelimit", { maxReviewsPerHour: 2 });
  const open: OpenStream[] = [];
  try {
    await openPairing(h);
    await subscribe(h, "ratelimit");
    for (let index = 0; index < 2; index += 1) {
      const accepted = await startReview(h, reviewBody());
      open.push(accepted);
      const queued = await queuedEvent(accepted);
      await waitForDispatch(accepted);
      assert.equal(h.server.store.review(queued.request_id).status, "awaiting_review");
    }
    const limited = await startReview(h, reviewBody());
    open.push(limited);
    const limitedFrame = await limited.reader.event("error");
    const limitedData = limitedFrame.data as Record<string, unknown>;
    assert.equal(limitedData["code"], "rate_limited");
    assert.equal(h.server.store.review(String(limitedData["request_id"])).status, "rate_limited");

    h.clock.advance(3_600_001);
    const afterWindow = await startReview(h, reviewBody());
    open.push(afterWindow);
    const afterQueued = await queuedEvent(afterWindow);
    await waitForDispatch(afterWindow);
    assert.equal(afterQueued.position, 0, "the FIFO queue is empty once the window advances");
    assert.equal(h.server.store.review(afterQueued.request_id).status, "awaiting_review");
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("rotated bridge and MCP secrets are scrubbed from later payloads and status", async () => {
  const h = await createHarness("rotation-scrub");
  const open: OpenStream[] = [];
  try {
    await openPairing(h);
    await subscribe(h, "rotation-scrub");

    const beforeBridge = h.bridgeSecret;
    const rotateBridgeLines: string[] = [];
    await runCli(["rotate-secret", "--bridge-secret", "--state-dir", h.stateDir], {
      stdout: (line) => rotateBridgeLines.push(line),
      stderr: (line) => rotateBridgeLines.push(line),
    });
    const newBridge = readFileSync(join(h.stateDir, "bridge.secret"), "utf8").trim();
    assert.ok(newBridge !== beforeBridge, "the bridge secret must rotate");
    assert.ok(!rotateBridgeLines.join("\n").includes(newBridge), "rotation output must not print the new secret");
    const rotatedHeaders = { authorization: `Bearer ${newBridge}`, "content-type": "application/json" };
    const staleStatus = await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: ipcHeaders(h) });
    assert.equal(staleStatus.status, 401, "the pre-rotation bearer must stop working");

    const firstReview = await startReview(
      h,
      reviewBody({
        system_prompt: `Post-rotation leak ${newBridge} and ${h.mcpSecret}`,
        messages: [{ role: "user", content: "Review the rotation scrub." }],
      }),
      rotatedHeaders,
    );
    open.push(firstReview);
    const firstQueued = await queuedEvent(firstReview);
    await waitForDispatch(firstReview);
    const firstPayload = await fetchAll(h, firstQueued.request_id, h.server.store.review(firstQueued.request_id).nonce);
    assert.ok(!firstPayload.body.includes(newBridge), "the rotated bridge secret must be redacted");
    assert.ok(!firstPayload.body.includes(h.mcpSecret), "the current MCP secret must be redacted even though it was not in the boot snapshot");
    assert.ok(firstPayload.body.includes("[redacted]"));

    const rotateMcpLines: string[] = [];
    await runCli(["rotate-secret", "--state-dir", h.stateDir], {
      stdout: (line) => rotateMcpLines.push(line),
      stderr: (line) => rotateMcpLines.push(line),
    });
    const newMcp = h.server.getMcpSecret();
    assert.ok(newMcp !== h.mcpSecret, "the MCP secret must rotate");
    assert.ok(!rotateMcpLines.join("\n").includes(newMcp), "MCP rotation output must not print the new secret");
    const newPath = `/mcp-${newMcp}`;
    const oldPathPing = await httpOnce(h.port, {
      method: "POST",
      path: h.mcpPath,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(oldPathPing.status, 401, "the old MCP path must die on rotation");

    const secondReview = await startReview(
      h,
      reviewBody({
        system_prompt: `Rotated MCP leak ${newMcp}`,
        messages: [{ role: "user", content: "Review the new MCP secret scrub." }],
      }),
      rotatedHeaders,
    );
    open.push(secondReview);
    const secondQueued = await queuedEvent(secondReview);
    await waitForDispatch(secondReview);
    const secondPayload = await tool(
      h,
      "get_review_payload",
      { request_id: secondQueued.request_id, nonce: h.server.store.review(secondQueued.request_id).nonce, part: 1 },
      newPath,
    );
    assert.equal(secondPayload.isError, false);
    assert.equal(secondPayload.payload["total_parts"], 1);
    const secondBody = String(secondPayload.payload["body"]);
    assert.ok(!secondBody.includes(newMcp), "the rotated MCP secret must be redacted from the payload");
    assert.ok(secondBody.includes("[redacted]"));

    const statusReply = await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: { ...proofHeaders(newBridge), authorization: `Bearer ${newBridge}` } });
    assert.equal(statusReply.status, 200);
    assert.ok(!statusReply.body.includes(newBridge));
    assert.ok(!statusReply.body.includes(newMcp));
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("tunnel helpers pin --inspect=false and the Windows process-tree teardown", () => {
  assert.deepEqual(buildNgrokArgs(47399), ["http", "47399", "--inspect=false"]);
  assert.deepEqual(buildNgrokArgs(47399, "semi-dot.ngrok.app"), [
    "http",
    "47399",
    "--inspect=false",
    "--url",
    "semi-dot.ngrok.app",
  ]);
  assert.deepEqual(buildTeardownCommand(4321, "win32"), { command: "taskkill", args: ["/PID", "4321", "/T", "/F"] });
  assert.deepEqual(buildTeardownCommand(4321, "linux"), { command: "kill", args: ["-TERM", "4321"] });
  assert.throws(() => buildNgrokArgs(0), (error: unknown) => error instanceof Error && Reflect.get(error, "code") === "invalid_port");
  assert.throws(
    () => buildNgrokArgs(47399, "--inspect=true"),
    (error: unknown) => error instanceof Error && Reflect.get(error, "code") === "invalid_ngrok_url",
  );
});

test("review timeout, CLI cancel, 413 payload, 410 disable, and missing subscription all fail closed", async () => {
  const h = await createHarness("failures");
  const open: OpenStream[] = [];
  try {
    await openPairing(h);
    await subscribe(h, "failures");

    const timeoutReview = await startReview(h, reviewBody());
    open.push(timeoutReview);
    const timeoutQueued = await queuedEvent(timeoutReview);
    await waitForDispatch(timeoutReview);
    h.timers.fireTimeouts();
    const timedOut = await timeoutReview.reader.event("error");
    assert.equal((timedOut.data as Record<string, unknown>)["code"], "review_timeout");
    assert.equal(h.server.store.review(timeoutQueued.request_id).status, "interrupted");

    const cancellable = await startReview(h, reviewBody());
    open.push(cancellable);
    const cancelQueued = await queuedEvent(cancellable);
    await waitForDispatch(cancellable);
    const cancelLines: string[] = [];
    await runCli(["cancel", "--request-id", cancelQueued.request_id, "--state-dir", h.stateDir], {
      stdout: (line) => cancelLines.push(line),
      stderr: (line) => cancelLines.push(line),
    });
    assert.ok(!cancelLines.join("\n").includes(h.mcpSecret));
    const cancelled = await cancellable.reader.event("cancelled");
    assert.equal((cancelled.data as Record<string, unknown>)["request_id"], cancelQueued.request_id);
    assert.equal(h.server.store.review(cancelQueued.request_id).status, "cancelled");

    h.receiver.failNext(413);
    const tooLargeReview = await startReview(h, reviewBody());
    open.push(tooLargeReview);
    const tooLargeQueued = await queuedEvent(tooLargeReview);
    const tooLargeFrame = await tooLargeReview.reader.event("error");
    assert.equal((tooLargeFrame.data as Record<string, unknown>)["code"], "payload_too_large");
    assert.equal(h.server.store.review(tooLargeQueued.request_id).status, "payload_too_large");

    h.receiver.failNext(410);
    const disabledReview = await startReview(h, reviewBody());
    open.push(disabledReview);
    const disabledError = await disabledReview.reader.event("error");
    assert.equal((disabledError.data as Record<string, unknown>)["code"], "subscription_disabled");
    const disabledUrl = "https://example.invalid/failures";
    const disabledRow = h.server.store.subscription(
      deriveRunId(disabledUrl, WEBHOOK_SECRET, "review.requested", {}),
      disabledUrl,
    );
    assert.equal(disabledRow?.state, "disabled", "the 410 transition is persisted through setSubscriptionState");
    const statusReply = await httpOnce(h.port, { method: "GET", path: "/bridge/status", headers: ipcHeaders(h) });
    const status = JSON.parse(statusReply.body) as Record<string, unknown>;
    assert.equal(status["state"], "subscription_disabled");
    assert.equal(status["lastErrorCode"], "subscription_disabled");
    const resubscribe = await rpc(h, "events/subscribe", {
      name: "review.requested",
      arguments: {},
      delivery: { mode: "webhook", url: "https://example.invalid/failures", secret: WEBHOOK_SECRET },
      cursor: null,
    });
    assert.equal(resubscribe.status, 409);
    assert.equal(mcpError(resubscribe)["message"], "subscription_disabled");

    const noSubscription = await startReview(h, reviewBody());
    open.push(noSubscription);
    const noSubFrame = await noSubscription.reader.event("error");
    assert.equal((noSubFrame.data as Record<string, unknown>)["code"], "no_active_subscription");

    const secondPair = await httpOnce(h.port, { method: "POST", path: "/bridge/pair", headers: ipcHeaders(h), body: JSON.stringify({ windowMs: 60_000 }) });
    assert.equal(secondPair.status, 200);
    assert.ok(!secondPair.body.includes(h.mcpSecret));
  } finally {
    for (const stream of open) stream.destroy();
    await h.close();
  }
});

test("a long-lived daemon sweeps retention through its injected timer and clears it on close", async () => {
  const h = await createHarness("retention-sweep");
  try {
    assert.equal(h.timers.intervals.size, 1, "createBridgeServer must arm exactly one retention interval");
    const seed = storeReviewSeed();
    h.server.store.createReview(seed);
    h.server.store.finalizeReview(seed.requestId, '{"verdict":"OKAY"}');

    h.clock.advance(25 * 60 * 60 * 1000);
    h.timers.fireIntervals();
    const afterRaw = h.server.store.review(seed.requestId);
    assert.equal(afterRaw.payloadJson, null, "a raw payload past 24h must be purged by the running sweep");
    assert.equal(afterRaw.resultJson, null, "a raw result past 24h must be purged by the running sweep");
    assert.equal(afterRaw.status, "completed");

    h.clock.advance(7 * 24 * 60 * 60 * 1000);
    h.timers.fireIntervals();
    assert.throws(
      () => h.server.store.review(seed.requestId),
      (error: unknown) => error instanceof Problem && error.status === 404 && error.code === "unknown_review",
    );
  } finally {
    await h.close();
  }
  assert.equal(h.timers.intervals.size, 0, "server.close() must clear the retention interval");
});

test("a restart after tool_calls interrupts the parent and refuses a citationless child final", { timeout: 120_000 }, async () => {
  const first = await createHarness("restart-first");
  let second: Harness | undefined;
  try {
    await openPairing(first);
    await subscribe(first, "restart");
    const review = await startReview(
      first,
      reviewBody({ require_citations: true, tools: [READ_TOOL], tool_choice: "auto" }),
    );
    const { requestId, nonce } = await reviewIdAndNonce(first, review);
    await fetchAll(first, requestId, nonce);
    const calls = await tool(first, "submit_review", {
      request_id: requestId,
      nonce,
      action: "tool_calls",
      tool_calls: [{ id: "call-restart-1", name: "read", arguments: { path: "src/restart.ts" } }],
    });
    assert.equal(calls.isError, false, JSON.stringify(calls.payload));
    assert.equal(first.server.store.review(requestId).status, "tool_use");

    await first.close();
    second = await createHarness("restart-second", { stateDir: first.stateDir });
    assert.equal(second.server.store.review(requestId).status, "interrupted");
    assert.equal(second.server.store.reviewsByStatus("tool_use").length, 0);

    const childBody = reviewBody({
      turn_index: 1,
      parent_request_id: requestId,
      require_citations: true,
      tools: [READ_TOOL],
      tool_choice: "auto",
      messages: [{ role: "user", content: "Answer without naming any file." }],
      tool_results: [{ tool_call_id: "call-restart-1", name: "read", text: "file text", is_error: false }],
    });
    const childReply = await httpOnce(second.port, {
      method: "POST",
      path: "/bridge/reviews",
      headers: bridgeHeaders(second),
      body: JSON.stringify(childBody),
    });
    assert.equal(childReply.status, 409, childReply.body);
    const childError = JSON.parse(childReply.body) as { error: { code: string } };
    assert.equal(childError.error.code, "parent_not_ready");

    const final = await tool(second, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text: "The change is coherent and nothing blocks it.",
      verdict: "OKAY",
    });
    assert.equal(final.isError, true);
    assert.equal(final.payload["code"], "review_closed");
    assert.equal(second.server.store.review(requestId).status, "interrupted", "no citationless final may complete a restarted tool turn");
  } finally {
    await first.close();
    await second?.close();
  }
});

test("a dispatch failure is captured as lastError and the queue keeps draining", async () => {
  const h = await createHarness("drain-error");
  try {
    const vanished = h.server.store.createReview(storeReviewSeed());
    h.clock.advance(8 * 24 * 60 * 60 * 1000);
    h.server.store.expire(h.clock.now());
    const survivor = h.server.store.createReview(storeReviewSeed());

    h.server.events.enqueue({
      reviewId: vanished.requestId,
      requestId: vanished.requestId,
      chainRootId: vanished.chainRootId,
      turnIndex: 0,
      nonce: vanished.nonce,
      payloadSha256: vanished.payloadSha256,
      hasTools: false,
    });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(h.server.events.lastErrorCode, "unknown_review", "the rejection must land in noteError");

    // Both entries are queued in one synchronous batch: the second enqueue
    // happens while the first dispatch is still in flight, so this proves the
    // loop itself continues after the throw (a later enqueue would restart it).
    h.server.events.enqueue({
      reviewId: vanished.requestId,
      requestId: vanished.requestId,
      chainRootId: vanished.chainRootId,
      turnIndex: 0,
      nonce: vanished.nonce,
      payloadSha256: vanished.payloadSha256,
      hasTools: false,
    });
    h.server.events.enqueue({
      reviewId: survivor.requestId,
      requestId: survivor.requestId,
      chainRootId: survivor.chainRootId,
      turnIndex: 0,
      nonce: survivor.nonce,
      payloadSha256: survivor.payloadSha256,
      hasTools: false,
    });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(h.server.store.review(survivor.requestId).status, "failed", "the dispatcher must continue after a throw");
    assert.equal(h.server.events.lastErrorCode, "no_active_subscription");
  } finally {
    await h.close();
  }
});

test("a missing ngrok binary surfaces a typed problem instead of an unhandled child error", { timeout: 30_000 }, async () => {
  let resolveProblem: (problem: Problem) => void = () => undefined;
  const problemPromise = new Promise<Problem>((resolve) => {
    resolveProblem = resolve;
  });
  const tunnel = startTunnel({
    mode: "ngrok",
    port: 50_000,
    ngrokCommand: "dots-reviewer-no-such-ngrok-binary-6f2e",
    onProblem: (problem) => resolveProblem(problem),
  });
  const deadline = setTimeout(
    () => resolveProblem(new Problem(504, "test_deadline_exceeded", "the ngrok error event never fired")),
    10_000,
  );
  try {
    const problem = await problemPromise;
    assert.equal(problem.status, 503);
    assert.equal(problem.code, "tunnel_start_failed");
  } finally {
    clearTimeout(deadline);
    await tunnel.stop();
  }
});

test("serve --port 0 rewrites bridge.lock with the actual bound port and releases it", { timeout: 120_000 }, async () => {
  const root = newRoot("serve-port-zero");
  const stateDir = join(root, "state");
  const lines: string[] = [];
  let resolveReady: (info: Record<string, unknown>) => void = () => undefined;
  const ready = new Promise<Record<string, unknown>>((resolve) => {
    resolveReady = resolve;
  });
  const io = {
    stdout: (line: string): void => {
      lines.push(line);
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        return;
      }
      if (parsed !== null && typeof parsed === "object" && Reflect.get(parsed, "ready") === true) {
        resolveReady(parsed as Record<string, unknown>);
      }
    },
    stderr: (line: string): void => {
      lines.push(line);
    },
  };
  const run = runCli(["serve", "--port", "0", "--state-dir", stateDir], io, process.env);
  void run.catch((error: unknown) => {
    resolveReady({ ready: "failed", error: error instanceof Error ? error.message : String(error) });
  });
  try {
    const info = await ready;
    assert.equal(info["ready"], true, lines.join("\n"));
    const port = info["port"];
    assert.ok(typeof port === "number" && Number.isSafeInteger(port) && port > 0, "serve must bind a real port");
    const lock = JSON.parse(readFileSync(join(stateDir, "bridge.lock"), "utf8")) as Record<string, unknown>;
    assert.equal(lock["port"], port, "bridge.lock must record the actual ephemeral port");
    assert.notEqual(lock["port"], 0);
    const hint = readBridgeJson(stateDir);
    assert.ok(hint !== null);
    assert.equal(hint.port, port);
  } finally {
    process.emit("SIGTERM");
    await run;
  }
  assert.equal(existsSync(join(stateDir, "bridge.lock")), false, "a clean shutdown must release the lock");
  assert.equal(existsSync(join(stateDir, "bridge.json")), false);
});

interface BuiltCliRun {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
}

/**
 * Run the built CLI as a real child process and await its `close` event. The
 * deadline is only a safety net that kills a hung child; the promise settles on
 * the exit itself, never on a fixed wait.
 */
function runBuiltCli(args: readonly string[], deadlineMs: number): Promise<BuiltCliRun> {
  const cli = fileURLToPath(new URL("../src/cli.js", import.meta.url));
  return new Promise<BuiltCliRun>((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    const deadline = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, deadlineMs);
    child.once("error", (error) => {
      clearTimeout(deadline);
      reject(error);
    });
    child.once("close", (code, signal) => {
      clearTimeout(deadline);
      resolve({ code, signal, stdout, stderr, timedOut });
    });
  });
}

test("a second real serve against a fresh live-pid lock exits non-zero with bridge_lock_contended", { timeout: 120_000 }, async () => {
  const root = newRoot("serve-contended");
  const stateDir = join(root, "state");
  privateState(stateDir);
  const lockPath = join(stateDir, "bridge.lock");
  const owner = { pid: process.pid, port: 5000, token: "c".repeat(64) };
  writeFileSync(lockPath, JSON.stringify(owner));
  utimesSync(lockPath, new Date(), new Date());

  const run = await runBuiltCli(["serve", "--state-dir", stateDir, "--port", "0"], 60_000);
  const detail = JSON.stringify(run);

  assert.equal(run.timedOut, false, `serve must exit instead of hanging: ${detail}`);
  assert.equal(run.code, 1, `a contended serve must exit 1: ${detail}`);
  assert.match(run.stderr, /"code":"bridge_lock_contended"/u, `serve must report the 409 lock problem: ${detail}`);
  assert.doesNotMatch(run.stdout, /"ready":true/u, `a contended serve must not announce a listener: ${detail}`);
  assert.equal(readFileSync(lockPath, "utf8"), JSON.stringify(owner), "the live owner's lock must stay untouched");
});

test("a failed bridge construction closes the Store instead of leaving its retention interval armed", async () => {
  const root = newRoot("construction-failure");
  const stateDir = join(root, "state");
  privateState(stateDir);
  const secretPath = join(stateDir, "bridge.secret");
  writeFileSync(secretPath, "malformed", { mode: 0o600 });
  const config = parseConfig({ port: 0, stateDir }, process.env);
  const timers = new ManualTimers();

  assert.throws(
    () => createBridgeServer({ config, clock: fakeClock().clock, timer: timers }),
    (error: unknown) => {
      assert.ok(error instanceof Problem, "a malformed bridge.secret must fail as a typed problem");
      assert.equal(error.status, 500);
      assert.equal(error.code, "invalid_bridge_secret");
      return true;
    },
  );
  assert.equal(timers.intervals.size, 0, "the ref'd retention interval must be cleared so a failed startup exits");

  // The same state directory must still construct once the secret is valid:
  // the failed attempt closed its Store instead of stranding the state.
  writeFileSync(secretPath, randomBytes(32).toString("hex"), { mode: 0o600 });
  const secondTimers = new ManualTimers();
  const server = createBridgeServer({ config, clock: fakeClock().clock, timer: secondTimers });
  assert.equal(secondTimers.intervals.size, 1, "a successful construction still arms the retention sweep");
  await server.close();
  assert.equal(secondTimers.intervals.size, 0, "close clears the retention sweep");
});

test("dots_tc_<request>_<turn>_<index> tool results resolve accepted tool paths for citation validation", async () => {
  const h = await createHarness("dots-tc-observed-paths");
  try {
    await openPairing(h);
    await subscribe(h, "sub", { channel: "dots-reviewer" });
    const s0 = await startReview(
      h,
      reviewBody({
        session_cwd: h.workDir,
        require_citations: true,
        messages: [{ role: "user", content: "Inspect the codebase." }],
      }),
    );
    const { requestId: req0, nonce: nonce0 } = await reviewIdAndNonce(h, s0);
    await fetchAll(h, req0, nonce0);
    const tcOut = await tool(h, "submit_review", {
      request_id: req0,
      nonce: nonce0,
      action: "tool_calls",
      tool_calls: [{ id: "dot_vm_call_0", name: "read", arguments: { path: "src/discovered-only.ts" } }],
    });
    assert.equal(tcOut.isError, false);
    const ev0 = await s0.reader.next();
    assert.equal(ev0.kind, "event");
    assert.equal(ev0.event, "tool_calls");
    s0.destroy();

    const s1 = await startReview(
      h,
      reviewBody({
        turn_index: 1,
        parent_request_id: req0,
        session_cwd: h.workDir,
        require_citations: true,
        messages: [{ role: "user", content: "Inspect the codebase." }],
        tool_results: [
          {
            tool_call_id: `dots_tc_${req0}_0_0`,
            name: "read",
            text: "export const ok = true;",
            is_error: false,
          },
        ],
      }),
    );
    const { requestId: req1, nonce: nonce1 } = await reviewIdAndNonce(h, s1);
    await fetchAll(h, req1, nonce1);
    const sub1 = await tool(h, "submit_review", {
      request_id: req1,
      nonce: nonce1,
      action: "final",
      verdict: "OKAY",
      text: "Verified discovered file.",
      cited_paths: ["src/discovered-only.ts"],
    });
    assert.equal(sub1.isError, false, JSON.stringify(sub1.payload));
    const observed = sub1.payload["observed_paths"] as string[];
    const cited = sub1.payload["cited_paths"] as string[];
    assert.ok(observed.some((p) => p.endsWith("src/discovered-only.ts")));
    assert.ok(cited.some((p) => p.endsWith("src/discovered-only.ts")));
    const ev1 = await s1.reader.next();
    assert.equal(ev1.kind, "event");
    assert.equal(ev1.event, "final");
    s1.destroy();
  } finally {
    await h.close();
  }
});

test("restarting the bridge over an existing stateDir hydrates active subscriptions and preserves unsubscribe", async () => {
  const h1 = await createHarness("rehydrate-subs");
  try {
    await openPairing(h1);
    await subscribe(h1, "durable", { channel: "dots-reviewer" });
    assert.equal(h1.server.events.subscriptionCounts().active, 1);
    await h1.close();

    const config = parseConfig({ port: 0, stateDir: h1.stateDir }, process.env);
    const server2 = createBridgeServer({ config, clock: h1.clock.clock, timer: new ManualTimers(), pid: 4243, version: "test" });
    try {
      assert.equal(server2.events.subscriptionCounts().active, 1);
      server2.events.unsubscribe({ name: "review.requested", arguments: { channel: "dots-reviewer" } });
      assert.equal(server2.events.subscriptionCounts().active, 0);
      await server2.close();

      const server3 = createBridgeServer({ config, clock: h1.clock.clock, timer: new ManualTimers(), pid: 4244, version: "test" });
      try {
        assert.equal(server3.events.subscriptionCounts().active, 0);
      } finally {
        await server3.close();
      }
    } finally {
      await server2.close();
    }
  } finally {
    await h1.close();
  }
});

test("startTunnel keeps explicit ngrokUrl when ngrok logs https://ngrok.com", async () => {
  const { EventEmitter } = await import("node:events");
  const { PassThrough } = await import("node:stream");
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const child = Object.assign(new EventEmitter(), { stdout, stderr, pid: 9999, exitCode: 0, signalCode: null });
  const observed: string[] = [];
  const tunnel = startTunnel({
    mode: "ngrok",
    port: 47399,
    ngrokUrl: "https://caregiver-backtrack-only.ngrok-free.dev",
    onPublicUrl: (u) => observed.push(u),
    spawnFn: (() => child) as unknown as typeof import("node:child_process").spawn,
    killTreeFn: () => undefined,
  });
  stdout.write("Update available: https://ngrok.com/download\n");
  stdout.write("Forwarding https://caregiver-backtrack-only.ngrok-free.dev -> http://localhost:47399\n");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(tunnel.publicUrl(), "https://caregiver-backtrack-only.ngrok-free.dev");
  assert.deepEqual(observed, ["https://caregiver-backtrack-only.ngrok-free.dev"]);
  await tunnel.stop();
});

test("submit_review normalizes bold/inline verdict headings to a standalone first-line token when prompt requests [OKAY]/[REJECT]", async () => {
  const h = await createHarness("verdict-first-line");
  try {
    await openPairing(h);
    await subscribe(h, "sub", { channel: "dots-reviewer" });
    const stream = await startReview(
      h,
      reviewBody({
        messages: [{ role: "user", content: "Reply with [OKAY] or [REJECT] on its own line." }],
      }),
    );
    const { requestId, nonce } = await reviewIdAndNonce(h, stream);
    await fetchAll(h, requestId, nonce);
    const sub = await tool(h, "submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      verdict: "REJECT",
      text: "**[REJECT]** Two blockers found.\n\n1. Fix foo.",
    });
    assert.equal(sub.isError, false, JSON.stringify(sub.payload));
    const text = String(sub.payload["text"] ?? "");
    const firstLine = text.split(/\r?\n/u)[0];
    assert.equal(firstLine, "[REJECT]");
    assert.ok(text.includes("**[REJECT]** Two blockers found."));
    stream.destroy();
  } finally {
    await h.close();
  }
});
