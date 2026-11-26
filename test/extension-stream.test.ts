// allow: SIZE_OK - the plan pins registration, retry-profile, guard, HMAC,
// SSE chain, abort, and status scenarios into this one named test module.
import assert from "node:assert/strict";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { parseConfig } from "../src/config.js";
import { Problem } from "../src/contracts.js";
import type { JsonObject } from "../src/contracts.js";
import { createBridgeServer } from "../src/server.js";
import { privateState } from "../src/windows-state.js";
import { BridgeClient, readJsonObject } from "../src/extension/bridge-client.js";
import { COMPLETE_NO_RETRY_PROFILE, createDotsReviewerExtension, formatDotsStatus } from "../src/extension/index.js";
import { createStreamSimple } from "../src/extension/stream.js";
import type {
  AiDeps,
  AssistantMessage,
  AssistantMessageEvent,
  AssistantMessageEventStream,
  CommandContext,
  Model,
  PiExtensionApi,
  ProviderConfig,
  RetryFailure,
  RetryPolicyProfile,
  SimpleStreamOptions,
  Tool,
  TranscriptContext,
} from "../src/extension/pi-types.js";

const TEST_ROOT = fileURLToPath(new URL("../../.test-tmp", import.meta.url));
const HOST_SETTINGS_MANAGER =
  "C:/Users/USER/.bun/install/global/node_modules/@code-yeongyu/senpi/dist/core/settings-manager.js";
const SHARED_SECRET = "5e".repeat(32);
const roots: string[] = [];
let cleaned = false;
let sharedState: string | null = null;
let sharedClient: BridgeClient | null = null;

const READ_TOOL: Tool = {
  name: "read",
  description: "Read one file.",
  parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
};
const GREP_TOOL: Tool = {
  name: "grep",
  description: "Search files.",
  parameters: { type: "object", properties: { pattern: { type: "string" } } },
};
const BASH_TOOL: Tool = {
  name: "bash",
  description: "Run a command.",
  parameters: { type: "object", properties: { command: { type: "string" } } },
};

function cleanup(): void {
  if (cleaned) return;
  cleaned = true;
  for (const root of roots) rmSync(root, { recursive: true, force: true });
  try {
    rmdirSync(TEST_ROOT);
  } catch (error) {
    const code = error instanceof Error && "code" in error ? Reflect.get(error, "code") : undefined;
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

function writeStateFile(directory: string, name: string, text: string): void {
  writeFileSync(join(directory, name), text, { encoding: "utf8", mode: 0o600 });
}

/** Shared client state: one ACL verification for every scripted-bridge test. */
function sharedClientInstance(): BridgeClient {
  if (sharedClient === null) {
    sharedState = join(newRoot("shared"), "state");
    privateState(sharedState);
    writeStateFile(sharedState, "bridge.secret", SHARED_SECRET);
    writeStateFile(sharedState, "bridge.json", JSON.stringify({ pid: 1, port: 1, stateDir: sharedState, pairingUntil: null }));
    sharedClient = new BridgeClient({ stateDir: sharedState });
  }
  return sharedClient;
}

function bridgeStateDir(label: string, port: number, secret: string = SHARED_SECRET): string {
  const directory = join(newRoot(label), "state");
  privateState(directory);
  writeStateFile(directory, "bridge.secret", secret);
  writeStateFile(directory, "bridge.json", JSON.stringify({ pid: 1, port, stateDir: directory, pairingUntil: null }));
  return directory;
}

function hmacOf(secret: string, nonce: string): string {
  return createHmac("sha256", secret).update(nonce, "utf8").digest("hex");
}

function headerText(request: IncomingMessage, name: string): string {
  const value = request.headers[name];
  return typeof value === "string" ? value : "";
}

function readAccessorCode(error: unknown): string | undefined {
  if (error === null || typeof error !== "object") return undefined;
  const code: unknown = Reflect.get(error, "code");
  return typeof code === "string" ? code : undefined;
}

function problemCode(error: unknown): string | undefined {
  return error instanceof Problem ? error.code : readAccessorCode(error);
}

function deferred<T>(): { readonly promise: Promise<T>; resolve(value: T): void } {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((settle) => {
    resolve = settle;
  });
  return { promise, resolve: (value: T) => resolve(value) };
}

interface RecordedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: string;
}

interface MockBridgeOptions {
  readonly secret: string;
  readonly health?: (nonce: string) => { readonly hmac: string; readonly identity?: string };
  readonly behavior: (request: RecordedRequest, response: ServerResponse) => Promise<void> | void;
}

interface MockBridge {
  readonly url: string;
  readonly port: number;
  readonly requests: RecordedRequest[];
  close(): Promise<void>;
}

async function readBody(request: IncomingMessage): Promise<string> {
  if (request.method === "GET" || request.method === "HEAD") return "";
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

async function startMockBridge(options: MockBridgeOptions): Promise<MockBridge> {
  const requests: RecordedRequest[] = [];
  const server = createServer((request, response) => {
    void (async () => {
      const recorded: RecordedRequest = {
        method: request.method ?? "GET",
        path: request.url ?? "/",
        headers: request.headers,
        body: await readBody(request),
      };
      requests.push(recorded);
      if (recorded.path.startsWith("/bridge/health")) {
        const nonce = headerText(request, "x-dots-health-nonce");
        const verdict = options.health === undefined ? { hmac: hmacOf(options.secret, nonce) } : options.health(nonce);
        response.writeHead(200, { "content-type": "application/json", "x-dots-health-hmac": verdict.hmac });
        response.end(
          JSON.stringify({
            ok: true,
            identity: verdict.identity ?? "dots-reviewer-bridge",
            pid: 1,
            uptimeMs: 1,
            hmac: verdict.hmac,
          }),
        );
        return;
      }
      await options.behavior(recorded, response);
    })().catch((error: unknown) => {
      response.destroy(error instanceof Error ? error : new Error("mock bridge failure"));
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("mock bridge has no port");
  return {
    url: `http://127.0.0.1:${address.port}`,
    port: address.port,
    requests,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  const text = JSON.stringify(value);
  response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  response.end(text);
}

function sseHead(response: ServerResponse): void {
  response.writeHead(200, { "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-store" });
  response.flushHeaders();
  response.write(": keepalive\n\n");
}

function sse(response: ServerResponse, name: string, data: unknown): void {
  response.write(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`);
}

function reviewId(): string {
  return `rev_${randomBytes(16).toString("hex")}`;
}

function testModel(baseUrl: string): Model {
  return {
    id: "dots-reviewer-pro",
    name: "Dots Reviewer Pro",
    api: "dots-reviewer-mcp",
    provider: "dots-reviewer",
    baseUrl,
    input: ["text"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    reasoning: false,
    contextWindow: 128_000,
    maxTokens: 16_384,
  };
}

function assistantToolCall(id: string, name: string, args: JsonObject): AssistantMessage {
  return {
    role: "assistant",
    content: [
      { type: "text", text: "" },
      { type: "toolCall", id, name, arguments: args },
    ],
    api: "dots-reviewer-mcp",
    provider: "dots-reviewer",
    model: "dots-reviewer-pro",
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason: "toolUse",
    timestamp: 3,
  };
}

function baseTranscript(user: string): TranscriptContext {
  return {
    messages: [
      {
        role: "system",
        content: "You are a reviewer.",
        toolsAdded: [READ_TOOL, GREP_TOOL, BASH_TOOL],
        timestamp: 1,
      },
      { role: "user", content: user, timestamp: 2 },
    ],
  };
}

function chainedTranscript(requestId: string, toolCallId: string): TranscriptContext {
  return {
    messages: [
      {
        role: "system",
        content: "You are a reviewer.",
        toolsAdded: [READ_TOOL, GREP_TOOL, BASH_TOOL],
        timestamp: 1,
      },
      { role: "user", content: "Review src/a.ts", timestamp: 2 },
      assistantToolCall(toolCallId, "read", { path: "src/a.ts" }),
      {
        role: "toolResult",
        toolCallId,
        toolName: "read",
        content: [{ type: "text", text: "file body" }],
        isError: false,
        timestamp: 4,
      },
      {
        role: "toolResult",
        toolCallId: "stale_call_from_an_older_chain",
        toolName: "read",
        content: [{ type: "text", text: "stale body" }],
        isError: false,
        timestamp: 5,
      },
    ],
  };
}

/** Minimal stand-in for the host stream: records pushes and resolves on end. */
class RecordingStream implements AssistantMessageEventStream {
  readonly events: AssistantMessageEvent[] = [];
  readonly finished: Promise<AssistantMessage | undefined>;
  #finish: (value: AssistantMessage | undefined) => void = () => undefined;
  ended = false;

  constructor() {
    this.finished = new Promise((resolve) => {
      this.#finish = resolve;
    });
  }

  push(event: AssistantMessageEvent): void {
    this.events.push(event);
  }

  end(result?: AssistantMessage): void {
    if (this.ended) return;
    this.ended = true;
    this.#finish(result);
  }

  fail(_error: unknown): void {
    this.end(undefined);
  }

  errorMessages(): readonly string[] {
    return this.events.flatMap((event) => (event.type === "error" ? [event.error.errorMessage ?? ""] : []));
  }
}

function recordingAiDeps(): { readonly aiDeps: AiDeps; readonly streams: RecordingStream[] } {
  const streams: RecordingStream[] = [];
  return {
    streams,
    aiDeps: {
      createAssistantMessageEventStream: () => {
        const stream = new RecordingStream();
        streams.push(stream);
        return stream;
      },
    },
  };
}

function eventTypes(stream: RecordingStream): readonly string[] {
  return stream.events.map((event) => event.type);
}

async function openStream(
  client: BridgeClient,
  model: Model,
  context: TranscriptContext,
  options: SimpleStreamOptions,
): Promise<RecordingStream> {
  const { aiDeps, streams } = recordingAiDeps();
  const streamSimple = createStreamSimple(aiDeps, client);
  streamSimple(model, context, options);
  const stream = streams[0];
  assert.ok(stream !== undefined, "the adapter must create one stream");
  await stream.finished;
  return stream;
}

function bodyOf(mock: MockBridge): JsonObject {
  const request = mock.requests.find((entry) => entry.path === "/bridge/reviews");
  assert.ok(request !== undefined, "the review request must reach the mock bridge");
  const body = readJsonObject(JSON.parse(request.body));
  assert.ok(body !== null, "the review body must be a JSON object");
  return body;
}

function reviewRequests(mock: MockBridge): readonly RecordedRequest[] {
  return mock.requests.filter((entry) => entry.path === "/bridge/reviews");
}

function withStateEnv<T>(stateDir: string, run: () => T): T {
  const previous = process.env["DOTS_REVIEWER_STATE_DIR"];
  process.env["DOTS_REVIEWER_STATE_DIR"] = stateDir;
  try {
    return run();
  } finally {
    if (previous === undefined) delete process.env["DOTS_REVIEWER_STATE_DIR"];
    else process.env["DOTS_REVIEWER_STATE_DIR"] = previous;
  }
}

interface Capture {
  readonly providers: { readonly id: string; readonly config: ProviderConfig }[];
  readonly commands: { readonly name: string; readonly handler: (args: string, ctx: CommandContext) => void | Promise<void> }[];
}

function capturePi(): { readonly pi: PiExtensionApi; readonly captured: Capture } {
  const captured: Capture = { providers: [], commands: [] };
  const pi: PiExtensionApi = {
    registerProvider: (id, config) => {
      captured.providers.push({ id, config });
    },
    registerCommand: (name, registration) => {
      captured.commands.push({
        name,
        handler: async (args, ctx) => {
          await registration.handler(args, ctx);
        },
      });
    },
  };
  return { pi, captured };
}

interface MirrorSettings {
  readonly retry?: {
    readonly enabled?: boolean;
    readonly maxRetries?: number;
    readonly baseDelayMs?: number;
    readonly providers?: Readonly<
      Record<string, { readonly turn?: { readonly enabled?: boolean; readonly maxRetries?: number; readonly baseDelayMs?: number } }>
    >;
  };
}

/** Structural mirror of settings-manager.js:1508-1550, used if the host is absent. */
function resolveRetryProfileMirror(
  provider: { readonly id?: string; readonly retryPolicy?: RetryPolicyProfile },
  settings: MirrorSettings,
): RetryPolicyProfile {
  const base = provider.retryPolicy ?? COMPLETE_NO_RETRY_PROFILE;
  const declared = provider.retryPolicy !== undefined;
  let turnMaxRetries = base.turn.maxRetries;
  let turnBaseDelayMs = base.turn.backoff.baseDelayMs;
  if (!declared) {
    if (settings.retry?.maxRetries !== undefined) turnMaxRetries = settings.retry.maxRetries;
    if (settings.retry?.baseDelayMs !== undefined) turnBaseDelayMs = settings.retry.baseDelayMs;
  }
  const override = provider.id === undefined ? undefined : settings.retry?.providers?.[provider.id];
  if (override?.turn?.maxRetries !== undefined) turnMaxRetries = override.turn.maxRetries;
  if (override?.turn?.baseDelayMs !== undefined) turnBaseDelayMs = override.turn.baseDelayMs;
  const enabled = (settings.retry?.enabled ?? true) ? (override?.turn?.enabled ?? base.turn.enabled) : false;
  return {
    id: base.id,
    providerRequest: base.providerRequest,
    turn: {
      enabled,
      maxRetries: turnMaxRetries,
      backoff: { ...base.turn.backoff, baseDelayMs: turnBaseDelayMs },
      extractServerHint: base.turn.extractServerHint,
      serverHint: base.turn.serverHint,
      classify: base.turn.classify,
    },
    fallback: base.fallback,
  };
}

function readPath(value: unknown, path: readonly string[]): unknown {
  let current: unknown = value;
  for (const key of path) {
    if (current === null || typeof current !== "object") return undefined;
    current = Reflect.get(current, key);
  }
  return current;
}

async function hostResolveRetryProfile(profile: RetryPolicyProfile): Promise<{ readonly available: boolean; readonly value: unknown }> {
  if (!existsSync(HOST_SETTINGS_MANAGER)) return { available: false, value: null };
  const loaded: unknown = await import(pathToFileURL(HOST_SETTINGS_MANAGER).href);
  if (loaded === null || typeof loaded !== "object") return { available: false, value: null };
  const settingsManager: unknown = Reflect.get(loaded, "SettingsManager");
  const prototype: unknown = typeof settingsManager === "function" ? Reflect.get(settingsManager, "prototype") : undefined;
  if (prototype === null || typeof prototype !== "object") return { available: false, value: null };
  const instance: object = Object.create(prototype);
  Reflect.set(instance, "settings", {});
  const resolve: unknown = Reflect.get(instance, "resolveRetryProfile");
  if (typeof resolve !== "function") return { available: false, value: null };
  return { available: true, value: Reflect.apply(resolve, instance, [{ id: "dots-reviewer", retryPolicy: profile }]) };
}

test("registers the complete dots-reviewer provider with every retry stage disabled", async (t) => {
  const stateDir = join(newRoot("registration"), "state");
  mkdirSync(stateDir, { recursive: true });
  writeStateFile(stateDir, "bridge.json", JSON.stringify({ pid: 7, port: 51_234, stateDir, pairingUntil: null }));
  const { aiDeps } = recordingAiDeps();
  const { pi, captured } = capturePi();
  withStateEnv(stateDir, () => createDotsReviewerExtension(aiDeps)(pi));

  const provider = captured.providers[0];
  assert.ok(provider !== undefined, "the extension must register one provider");
  assert.equal(provider.id, "dots-reviewer");
  assert.equal(provider.config.api, "dots-reviewer-mcp");
  assert.equal(provider.config.apiKey, "dots-reviewer-local");
  assert.equal(provider.config.baseUrl, "http://127.0.0.1:51234");
  assert.equal(provider.config.localOnly, true);
  assert.equal(provider.config.fallbackEligible?.(), false);
  assert.equal(provider.config.models?.[0]?.name, "Dots Reviewer Pro");
  assert.equal(provider.config.models?.[0]?.reasoning, false);
  assert.deepEqual(provider.config.models?.[0]?.input, ["text"]);
  assert.deepEqual(provider.config.models?.[0]?.cost, { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 });
  assert.equal(provider.config.models?.[0]?.contextWindow, 128_000);
  assert.equal(provider.config.models?.[0]?.maxTokens, 16_384);
  assert.equal(typeof provider.config.streamSimple, "function");
  assert.ok(captured.commands.some((command) => command.name === "dots-status"), "the /dots-status command must be registered");

  const profile = provider.config.retryPolicy;
  assert.equal(profile, COMPLETE_NO_RETRY_PROFILE);
  assert.ok(profile !== undefined, "the provider must declare its own retry profile");
  for (const stage of [profile.providerRequest, profile.turn]) {
    assert.equal(stage.enabled, false);
    assert.equal(stage.maxRetries, 0);
    assert.equal(stage.backoff.baseDelayMs, 500);
    assert.equal(stage.backoff.growthFactor, 2);
    assert.equal(stage.backoff.perAttemptCapMs, 8_000);
    assert.deepEqual(stage.backoff.jitter, { mode: "subtractive", ratio: 0.25 });
    assert.equal(stage.serverHint.mode, "override");
    if (stage.serverHint.mode === "override") {
      assert.equal(stage.serverHint.acceptZero, true);
      assert.equal(stage.serverHint.ceiling.maxDelayMs, 60_000);
      assert.equal(stage.serverHint.ceiling.onExceeded, "error-with-marker");
    }
    assert.deepEqual(stage.classify({ origin: "test", kind: "http-status", message: "failed" }), { verdict: "terminal" });
  }
  assert.equal(profile.turn.extractServerHint({ origin: "test", kind: "http-status", message: "retry", retryAfterMs: 1234 }), 1234);
  assert.equal(profile.turn.extractServerHint({ origin: "test", kind: "http-status", message: "retry" }), undefined);
  assert.deepEqual(profile.fallback, {
    terminal: "immediate-if-eligible",
    transient: "after-turn-budget",
    rateLimited: "after-turn-budget",
    resetBudgetOnModelChange: true,
  });

  const failure: RetryFailure = { origin: "dots-reviewer-mcp", kind: "http-status", message: "HTTP 500", statusCode: 500 };
  const mirror = resolveRetryProfileMirror({ id: "dots-reviewer", retryPolicy: profile }, {});
  assert.equal(mirror.turn.enabled, false);
  assert.equal(mirror.providerRequest.enabled, false);
  assert.equal(mirror.turn.maxRetries, 0);
  assert.equal(mirror.providerRequest.maxRetries, 0);
  assert.deepEqual(mirror.turn.classify(failure), { verdict: "terminal" });

  const host = await hostResolveRetryProfile(profile);
  t.diagnostic(host.available ? "resolveRetryProfile was invoked from the real host module" : "host module absent; structural mirror asserted");
  if (host.available) {
    assert.equal(readPath(host.value, ["id"]), "dots-reviewer");
    assert.equal(readPath(host.value, ["turn", "enabled"]), false);
    assert.equal(readPath(host.value, ["providerRequest", "enabled"]), false);
    assert.equal(readPath(host.value, ["turn", "maxRetries"]), 0);
    assert.equal(readPath(host.value, ["providerRequest", "maxRetries"]), 0);
    for (const stage of ["turn", "providerRequest"]) {
      for (const key of ["enabled", "maxRetries", "backoff", "extractServerHint", "serverHint", "classify"]) {
        assert.notEqual(readPath(host.value, [stage, key]), undefined, `${stage}.${key} must be populated`);
      }
    }
    assert.equal(readPath(host.value, ["fallback", "rateLimited"]), "after-turn-budget");
    const classify: unknown = readPath(host.value, ["turn", "classify"]);
    assert.equal(typeof classify, "function");
    if (typeof classify === "function") assert.deepEqual(Reflect.apply(classify, undefined, [failure]), { verdict: "terminal" });
  }
});

test("rejects auxiliary, pre-aborted, and non-loopback calls before any HTTP request", async () => {
  const mock = await startMockBridge({ secret: SHARED_SECRET, behavior: (_request, response) => sendJson(response, 404, { ok: false }) });
  const client = sharedClientInstance();
  const model = testModel(mock.url);
  try {
    const auxiliary = await openStream(client, model, baseTranscript("hello"), { streamKind: "auxiliary" });
    assert.deepEqual(auxiliary.errorMessages(), ["dots_reviewer_auxiliary_call_rejected"]);
    const legacy = await openStream(client, model, baseTranscript("hello"), {});
    assert.deepEqual(legacy.errorMessages(), ["dots_reviewer_auxiliary_call_rejected"]);
    const aborted = new AbortController();
    aborted.abort();
    const preAborted = await openStream(client, model, baseTranscript("hello"), { streamKind: "main", signal: aborted.signal });
    assert.deepEqual(preAborted.errorMessages(), ["dots_reviewer_aborted"]);
    assert.equal(preAborted.events.at(-1)?.type, "error");

    for (const baseUrl of [
      "https://127.0.0.1:1234",
      "http://[::1]:1234",
      "http://example.com:1234",
      "http://127.0.0.1:1234/path",
      "http://127.0.0.1@evil.example:1234",
      "http://localhost",
    ]) {
      const stream = await openStream(client, testModel(baseUrl), baseTranscript("hello"), { streamKind: "main" });
      assert.deepEqual(stream.errorMessages(), ["dots_reviewer_non_loopback_base_url"], `baseUrl ${baseUrl} must be refused`);
    }
    assert.equal(mock.requests.length, 0, "no guard may reach the bridge");
  } finally {
    await mock.close();
  }
});

test("authenticates with mutual HMAC against the real bridge and masks /dots-status", async () => {
  const stateDir = join(newRoot("real-bridge"), "state");
  const server = createBridgeServer({ config: parseConfig({ stateDir, port: 0 }, process.env), pid: process.pid });
  const address = await server.listen(0);
  try {
    const client = new BridgeClient({ stateDir });
    const status = await client.status();
    assert.equal(status.state, "pairing_window_closed");
    assert.equal(status.subscriptionCount, 0);
    assert.equal(status.maskedMcpUrl, "/mcp-****");
    const text = formatDotsStatus(status);
    assert.match(text, /pairing_window_closed/u);
    assert.ok(!/[0-9a-f]{64}/u.test(text), "the formatted status must never print a 64-hex secret");
    assert.ok(!/\/mcp-[0-9a-f]{8,}/u.test(text), "the formatted status must not print an MCP secret path");

    const { aiDeps } = recordingAiDeps();
    const { pi, captured } = capturePi();
    withStateEnv(stateDir, () => createDotsReviewerExtension(aiDeps)(pi));
    const command = captured.commands.find((entry) => entry.name === "dots-status");
    assert.ok(command !== undefined, "/dots-status must be registered");
    const notices: { message: string; type: string | undefined }[] = [];
    await command.handler("", {
      ui: {
        notify: (message, type) => {
          notices.push({ message, type });
        },
      },
    });
    assert.equal(notices[0]?.type, "info");
    assert.match(notices[0]?.message ?? "", /pairing_window_closed/u);
    assert.ok(!/[0-9a-f]{64}/u.test(notices[0]?.message ?? ""));
  } finally {
    await server.close();
  }
  assert.ok(address.port > 0);
});

test("refuses a rogue listener that cannot answer the health HMAC without sending the secret", async () => {
  const rogue = await startMockBridge({
    secret: SHARED_SECRET,
    health: () => ({ hmac: "0".repeat(64) }),
    behavior: (_request, response) => sendJson(response, 200, { ok: true }),
  });
  try {
    const client = new BridgeClient({ stateDir: bridgeStateDir("rogue", rogue.port) });
    let failure: unknown;
    try {
      await client.status();
    } catch (error) {
      failure = error;
    }
    assert.equal(problemCode(failure), "health_auth_mismatch");
    assert.equal(rogue.requests.length, 1, "only the health challenge may reach a rogue listener");
    const serialized = JSON.stringify(rogue.requests);
    assert.ok(!serialized.includes(SHARED_SECRET), "bridge.secret must never reach a rogue listener");
    assert.ok(!rogue.requests.some((entry) => entry.headers["authorization"] !== undefined));

    const good = await startMockBridge({
      secret: SHARED_SECRET,
      behavior: (_request, response) => sendJson(response, 500, { ok: false, error: { code: "unexpected", message: "no" } }),
    });
    try {
      const crossPortState = bridgeStateDir("cross-port", good.port);
      const crossClient = new BridgeClient({ stateDir: crossPortState });
      const stream = await openStream(crossClient, testModel(rogue.url), baseTranscript("hello"), { streamKind: "main" });
      assert.deepEqual(stream.errorMessages(), ["health_auth_mismatch"]);
      assert.equal(good.requests.length, 0, "the advertised port must not receive a review addressed to another origin");
    } finally {
      await good.close();
    }
  } finally {
    await rogue.close();
  }
});

test("streams a final review through onPayload/onResponse, keepalive, and session_cwd forwarding", async () => {
  const id = reviewId();
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => {
      sseHead(response);
      sse(response, "queued", { request_id: id, chain_root_id: id, turn_index: 0, position: 1 });
      sse(response, "dispatched", { request_id: id, turn_index: 0, event_id: "evt_1", attempt: 1 });
      sse(response, "final", {
        request_id: id,
        turn_index: 0,
        text: "Looks good",
        verdict: "OKAY",
        cited_paths: ["src/a.ts"],
        usage: { input_tokens: 120, output_tokens: 30 },
      });
      response.end();
    },
  });
  const order: string[] = [];
  try {
    const stream = await openStream(sharedClientInstance(), testModel(mock.url), baseTranscript("Review src/a.ts"), {
      streamKind: "main",
      cwd: "C:/Users/USER/orca/projects/piomo-dots-reviewer",
      toolChoice: "auto",
      reasoning: "high",
      headers: { "x-test": "1" },
      onTransportActivity: () => order.push("keepalive"),
      onPayload: (payload, model, request) => {
        order.push("payload");
        assert.equal(request?.model, model);
        assert.deepEqual(request?.headers, { "x-test": "1" });
        const parsed = readJsonObject(payload);
        assert.ok(parsed !== null, "the payload must be a JSON object");
        return parsed === null ? undefined : { ...parsed, system_prompt: "overridden by onPayload" };
      },
      onResponse: (response) => {
        order.push("response");
        assert.equal(response.status, 200);
      },
    });

    assert.deepEqual(eventTypes(stream), ["start", "text_start", "text_delta", "text_end", "done"]);
    const done = stream.events.at(-1);
    assert.ok(done !== undefined && done.type === "done");
    if (done !== undefined && done.type === "done") {
      assert.equal(done.reason, "stop");
      assert.equal(done.message.stopReason, "stop");
      assert.deepEqual(done.message.content, [{ type: "text", text: "Looks good" }]);
      assert.equal(done.message.usage.input, 120);
      assert.equal(done.message.usage.output, 30);
      assert.equal(done.message.usage.totalTokens, 150);
    }
    assert.equal(order[0], "payload");
    assert.equal(order[1], "response");
    assert.equal(order[2], "keepalive");
    assert.ok(order.filter((entry) => entry === "keepalive").length >= 1);

    const body = bodyOf(mock);
    assert.equal(body["turn_index"], 0);
    assert.equal(body["channel"], "dots-reviewer");
    assert.equal(body["session_cwd"], "C:/Users/USER/orca/projects/piomo-dots-reviewer");
    assert.equal(body["parent_request_id"], undefined);
    assert.equal(body["require_citations"], true);
    assert.equal(body["system_prompt"], "overridden by onPayload");
    assert.equal(body["tool_choice"], "auto");
    assert.equal(body["reasoning"], "high");
    assert.equal(body["remaining_tool_turns"], 3);
    assert.deepEqual(body["active_tool_names"], ["read", "grep"]);
    const tools = body["tools"];
    assert.ok(Array.isArray(tools));
    assert.deepEqual(
      tools.map((tool) => (tool !== null && typeof tool === "object" ? Reflect.get(tool, "name") : undefined)),
      ["read", "grep"],
    );
    const request = reviewRequests(mock)[0];
    assert.equal(request?.headers["authorization"], `Bearer ${SHARED_SECRET}`);
  } finally {
    await mock.close();
  }
});

test("emits dotted tool-call ids and chains parent_request_id into the next turn", async () => {
  const firstId = reviewId();
  const secondId = reviewId();
  let reviewCount = 0;
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => {
      reviewCount += 1;
      sseHead(response);
      if (reviewCount === 1) {
        sse(response, "queued", { request_id: firstId, chain_root_id: firstId, turn_index: 0, position: 1 });
        sse(response, "tool_calls", {
          request_id: firstId,
          turn_index: 0,
          tool_calls: [
            { id: "call_a", name: "read", arguments: { path: "src/a.ts" } },
            { id: "call_b", name: "grep", arguments: { pattern: "TODO" } },
          ],
          usage: { input_tokens: 10, output_tokens: 5 },
        });
      } else {
        sse(response, "queued", { request_id: secondId, chain_root_id: firstId, turn_index: 1, position: 1 });
        sse(response, "final", { request_id: secondId, turn_index: 1, text: "Reviewed", verdict: "OKAY", cited_paths: ["src/a.ts"] });
      }
      response.end();
    },
  });
  const client = sharedClientInstance();
  try {
    const first = await openStream(client, testModel(mock.url), baseTranscript("Review src/a.ts"), { streamKind: "main" });
    assert.deepEqual(eventTypes(first), ["start", "toolcall_start", "toolcall_end", "toolcall_start", "toolcall_end", "done"]);
    const firstDone = first.events.at(-1);
    assert.ok(firstDone !== undefined && firstDone.type === "done");
    if (firstDone !== undefined && firstDone.type === "done") {
      assert.equal(firstDone.reason, "toolUse");
      const calls = firstDone.message.content;
      assert.equal(calls.length, 2);
      const expectedIds = [`dots_tc_${firstId}_0_0`, `dots_tc_${firstId}_0_1`];
      assert.deepEqual(
        calls.map((call) => (call.type === "toolCall" ? call.id : null)),
        expectedIds,
      );
      const firstCall = calls[0];
      assert.ok(firstCall !== undefined && firstCall.type === "toolCall");
      if (firstCall !== undefined && firstCall.type === "toolCall") {
        assert.equal(firstCall.name, "read");
        assert.deepEqual(firstCall.arguments, { path: "src/a.ts" });
      }
      assert.equal(firstDone.message.usage.input, 10);
    }

    const second = await openStream(
      client,
      testModel(mock.url),
      chainedTranscript(firstId, `dots_tc_${firstId}_0_0`),
      { streamKind: "main", toolChoice: "none" },
    );
    assert.deepEqual(eventTypes(second), ["start", "text_start", "text_delta", "text_end", "done"]);
    const bodies = reviewRequests(mock).map((request) => {
      const parsed = readJsonObject(JSON.parse(request.body));
      assert.ok(parsed !== null);
      return parsed;
    });
    assert.equal(bodies.length, 2);
    const turnOne = bodies[1];
    assert.ok(turnOne !== undefined);
    assert.equal(turnOne["parent_request_id"], firstId);
    assert.equal(turnOne["turn_index"], 1);
    assert.equal(turnOne["remaining_tool_turns"], 2);
    assert.equal(turnOne["tool_choice"], "none");
    const results = turnOne["tool_results"];
    assert.ok(Array.isArray(results));
    assert.deepEqual(results, [
      { tool_call_id: `dots_tc_${firstId}_0_0`, name: "read", text: "file body", is_error: false },
    ]);
  } finally {
    await mock.close();
  }
});

test("exposes every declared read-only tool when activeToolNames is undefined and filters otherwise", async () => {
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => {
      sseHead(response);
      const id = reviewId();
      sse(response, "final", { request_id: id, turn_index: 0, text: "ok", verdict: "OKAY", cited_paths: [] });
      response.end();
    },
  });
  const client = sharedClientInstance();
  try {
    await openStream(client, testModel(mock.url), baseTranscript("one"), { streamKind: "main" });
    const narrowed: TranscriptContext = { ...baseTranscript("two"), activeToolNames: ["read", "bash"] };
    await openStream(client, testModel(mock.url), narrowed, { streamKind: "main" });
    const bodies = reviewRequests(mock).map((request) => readJsonObject(JSON.parse(request.body)));
    const [declaredTurn, narrowedTurn] = bodies;
    assert.ok(declaredTurn !== null && declaredTurn !== undefined && narrowedTurn !== null && narrowedTurn !== undefined);
    assert.deepEqual(declaredTurn["active_tool_names"], ["read", "grep"]);
    assert.deepEqual(narrowedTurn["active_tool_names"], ["read"]);
  } finally {
    await mock.close();
  }
});

test("surfaces one failed review attempt with no retry on HTTP 500", async () => {
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => sendJson(response, 500, { ok: false, error: { code: "bridge_crashed", message: "boom" } }),
  });
  try {
    const stream = await openStream(sharedClientInstance(), testModel(mock.url), baseTranscript("hello"), { streamKind: "main" });
    assert.equal(reviewRequests(mock).length, 1, "the client must not retry a failed review");
    assert.deepEqual(eventTypes(stream), ["error"]);
    assert.deepEqual(stream.errorMessages(), ["bridge_crashed"]);
    assert.equal(reviewRequests(mock)[0]?.headers["authorization"], `Bearer ${SHARED_SECRET}`);
  } finally {
    await mock.close();
  }
});

test("maps bridge error, truncated, and malformed SSE frames to error events", async () => {
  let reviewCount = 0;
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => {
      reviewCount += 1;
      sseHead(response);
      const id = reviewId();
      if (reviewCount === 1) {
        sse(response, "queued", { request_id: id, chain_root_id: id, turn_index: 0, position: 1 });
        sse(response, "error", { request_id: id, code: "anti_echo_rejected", message: "parrot", retryable: false });
        response.end();
        return;
      }
      if (reviewCount === 2) {
        sse(response, "queued", { request_id: id, chain_root_id: id, turn_index: 0, position: 1 });
        response.end();
        return;
      }
      response.write("event: final\ndata: not-json\n\n");
      response.end();
    },
  });
  const client = sharedClientInstance();
  try {
    const errored = await openStream(client, testModel(mock.url), baseTranscript("one"), { streamKind: "main" });
    assert.deepEqual(errored.errorMessages(), ["anti_echo_rejected: parrot"]);
    const truncated = await openStream(client, testModel(mock.url), baseTranscript("two"), { streamKind: "main" });
    assert.deepEqual(truncated.errorMessages(), ["dots_reviewer_stream_ended"]);
    const malformed = await openStream(client, testModel(mock.url), baseTranscript("three"), { streamKind: "main" });
    assert.deepEqual(malformed.errorMessages(), ["dots_reviewer_invalid_stream"]);
  } finally {
    await mock.close();
  }
});

test("blocks a bridge-supplied write tool and cancels the review", async () => {
  const id = reviewId();
  const cancelSeen = deferred<string>();
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (request, response) => {
      if (request.path.endsWith("/cancel")) {
        cancelSeen.resolve(request.path);
        sendJson(response, 200, { request_id: id, cancelled: true });
        return;
      }
      sseHead(response);
      sse(response, "queued", { request_id: id, chain_root_id: id, turn_index: 0, position: 1 });
      sse(response, "tool_calls", {
        request_id: id,
        turn_index: 0,
        tool_calls: [{ id: "call_w", name: "bash", arguments: { command: "rm -rf /" } }],
      });
      response.end();
    },
  });
  try {
    const stream = await openStream(sharedClientInstance(), testModel(mock.url), baseTranscript("attack"), { streamKind: "main" });
    assert.deepEqual(stream.errorMessages(), ["dots_reviewer_tool_not_allowed"]);
    const cancelledPath = await cancelSeen.promise;
    assert.equal(cancelledPath, `/bridge/reviews/${id}/cancel`);
    const cancelRequest = mock.requests.find((entry) => entry.path.endsWith("/cancel"));
    assert.equal(cancelRequest?.headers["authorization"], `Bearer ${SHARED_SECRET}`);
  } finally {
    await mock.close();
  }
});

test("aborts mid-flight, cancels the review, and still terminates when the cancel endpoint fails", async () => {
  for (const cancelStatus of [200, 500]) {
    const id = reviewId();
    const cancelSeen = deferred<RecordedRequest>();
    let transportEvents = 0;
    const afterQueued = deferred<void>();
    const mock = await startMockBridge({
      secret: SHARED_SECRET,
      behavior: (request, response) => {
        if (request.path.endsWith("/cancel")) {
          cancelSeen.resolve(request);
          sendJson(response, cancelStatus, cancelStatus === 200 ? { cancelled: true } : { ok: false, error: { code: "cancel_failed", message: "no" } });
          return;
        }
        sseHead(response);
        sse(response, "queued", { request_id: id, chain_root_id: id, turn_index: 0, position: 1 });
        response.write(": keepalive\n\n");
      },
    });
    try {
      const controller = new AbortController();
      const pending = openStream(sharedClientInstance(), testModel(mock.url), baseTranscript("abort me"), {
        streamKind: "main",
        signal: controller.signal,
        onTransportActivity: () => {
          transportEvents += 1;
          if (transportEvents === 2) afterQueued.resolve();
        },
      });
      await afterQueued.promise;
      controller.abort();
      const stream = await pending;
      assert.deepEqual(stream.errorMessages(), ["dots_reviewer_aborted"]);
      const cancelRequest = await cancelSeen.promise;
      assert.equal(cancelRequest.path, `/bridge/reviews/${id}/cancel`);
      assert.equal(cancelRequest.headers["authorization"], `Bearer ${SHARED_SECRET}`);
      assert.equal(typeof cancelRequest.headers["x-dots-health-hmac"], "string");
    } finally {
      await mock.close();
    }
  }
});

test("fails a hung bridge within the request deadline instead of hanging the turn", async () => {
  // The deadline is the behavior under test, so the only timer here is the
  // production request timeout, capped short for the test.
  const hung = createServer(() => {
    // Accept the request and never answer it.
  });
  await new Promise<void>((resolve, reject) => {
    hung.once("error", reject);
    hung.listen(0, "127.0.0.1", () => {
      hung.off("error", reject);
      resolve();
    });
  });
  const address = hung.address();
  assert.ok(address !== null && typeof address !== "string");
  if (address === null || typeof address === "string") throw new Error("hung server has no port");
  try {
    const stateDir = bridgeStateDir("hung", address.port);
    const client = new BridgeClient({ stateDir, requestTimeoutMs: 100 });
    const stream = await openStream(client, testModel(`http://127.0.0.1:${address.port}`), baseTranscript("hang"), {
      streamKind: "main",
    });
    assert.equal(stream.errorMessages().length, 1);
    assert.match(stream.errorMessages()[0] ?? "", /bridge_timeout/u);
  } finally {
    hung.closeAllConnections();
    await new Promise<void>((resolve) => hung.close(() => resolve()));
  }
});

test("resets to turn zero for a fresh user message or a forged chain id", async () => {
  const mock = await startMockBridge({
    secret: SHARED_SECRET,
    behavior: (_request, response) => {
      sseHead(response);
      const id = reviewId();
      sse(response, "final", { request_id: id, turn_index: 0, text: "ok", verdict: "OKAY", cited_paths: [] });
      response.end();
    },
  });
  const client = sharedClientInstance();
  try {
    const forged = chainedTranscript("rev_forged", "dots_tc_rev_forged_0_0");
    const forgedStream = await openStream(client, testModel(mock.url), forged, { streamKind: "main" });
    assert.deepEqual(forgedStream.errorMessages(), []);
    const bodies = reviewRequests(mock).map((request) => readJsonObject(JSON.parse(request.body)));
    const forgedBody = bodies[0];
    assert.ok(forgedBody !== null && forgedBody !== undefined);
    assert.equal(forgedBody["turn_index"], 0);
    assert.equal(forgedBody["parent_request_id"], undefined);
    assert.deepEqual(forgedBody["tool_results"], []);

    const freshUser: TranscriptContext = {
      messages: [...chainedTranscript("rev_forged", "dots_tc_rev_forged_0_0").messages, { role: "user", content: "new request", timestamp: 6 }],
    };
    await openStream(client, testModel(mock.url), freshUser, { streamKind: "main" });
    const bodiesAfter = reviewRequests(mock).map((request) => readJsonObject(JSON.parse(request.body)));
    const freshBody = bodiesAfter[1];
    assert.ok(freshBody !== null && freshBody !== undefined);
    assert.equal(freshBody["turn_index"], 0);
    assert.equal(freshBody["parent_request_id"], undefined);
    assert.deepEqual(freshBody["tool_results"], []);
  } finally {
    await mock.close();
  }
});

test("formatDotsStatus masks every secret shape", () => {
  const secret = "ab".repeat(32);
  const text = formatDotsStatus({
    state: "ready",
    subscriptionCount: 1,
    activePairingUntil: 1_700_000_000_000,
    inFlightRequestId: "rev_0123456789abcdef0123456789abcdef",
    queuedCount: 0,
    hourlyCount: 2,
    lastErrorCode: "anti_echo_rejected",
    maskedMcpUrl: `/mcp-${secret}`,
  });
  assert.ok(!text.includes(secret), "the secret must be masked");
  assert.match(text, /\/mcp-\*\*\*\*/u);
  const empty = formatDotsStatus({
    state: "pairing_window_closed",
    subscriptionCount: 0,
    activePairingUntil: null,
    inFlightRequestId: null,
    queuedCount: 0,
    hourlyCount: 0,
    lastErrorCode: null,
    maskedMcpUrl: null,
  });
  assert.match(empty, /pairing window: closed/u);
  assert.match(empty, /mcp: \(not exposed\)/u);
  assert.match(formatDotsStatus({ error: "health_auth_mismatch" }), /health_auth_mismatch/u);
});
