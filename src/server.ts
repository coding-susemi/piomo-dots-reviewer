// allow: SIZE_OK - the plan pins HTTP routing, Host/Origin defense, bridge
// secret handling, the MCP path gate, and server lifecycle into src/server.ts.
/**
 * HTTP composition root: one loopback listener serving the secret MCP path and
 * the `/bridge/*` IPC. Host and Origin are validated before routing, every
 * request body is capped at `maxRequestBytes`, and the server never prints or
 * returns the MCP secret path.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { join } from "node:path";

import { authorizeMcpPath, mcpPathSecret, PairingWindow } from "./auth.js";
import { createBridgeApi, headerText, readBoundedBody, sendJson } from "./bridge-api.js";
import type { BridgeApi } from "./bridge-api.js";
import type { Config } from "./config.js";
import { Problem } from "./contracts.js";
import type { Clock, Sleep, TimerPort, Transport } from "./contracts.js";
import { Events, ReviewEventHub } from "./events.js";
import { McpHandler } from "./mcp-handler.js";
import { ReviewService } from "./review-service.js";
import { Store } from "./store.js";
import { systemClock, systemSleep, systemTimerPort } from "./system.js";
import { DEFAULT_SENSITIVE_FILES, privateState } from "./windows-state.js";

const BRIDGE_SECRET_FILE = "bridge.secret";
const BRIDGE_JSON_FILE = "bridge.json";
const SECRET_TEXT = /^[A-Za-z0-9._~+/-]{16,256}$/u;
const OPENAI_ORIGIN_SUFFIXES = ["chatgpt.com", "openai.com"] as const;

export interface BridgeJsonRecord {
  readonly pid: number;
  readonly port: number;
  readonly stateDir: string;
  readonly pairingUntil: number | null;
}

export interface BridgeServerOptions {
  readonly config: Config;
  readonly clock?: Clock;
  readonly sleep?: Sleep;
  readonly timer?: TimerPort;
  readonly transport?: Transport;
  readonly pid?: number;
  readonly version?: string;
  readonly externalBaseUrl?: string;
  readonly publicHostnames?: readonly string[];
}

export interface BridgeServer {
  readonly server: Server;
  readonly store: Store;
  readonly events: Events;
  readonly reviews: ReviewService;
  readonly pairing: PairingWindow;
  getBridgeSecret(): string;
  getMcpSecret(): string;
  maskedMcpUrl(): string;
  /** Register a tunnel URL discovered after bind (ngrok without a fixed domain). */
  registerPublicUrl(url: string): void;
  listen(port?: number): Promise<{ readonly host: string; readonly port: number }>;
  address(): { readonly host: string; readonly port: number } | null;
  close(): Promise<void>;
}

function errorCodeOf(error: unknown): string | undefined {
  if (error instanceof Error && "code" in error) {
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function secretText(value: string): string {
  const trimmed = value.trim();
  if (!SECRET_TEXT.test(trimmed)) {
    throw new Problem(500, "invalid_bridge_secret", "bridge.secret must be 16-256 token characters");
  }
  return trimmed;
}

/** Load the persisted 256-bit bridge secret, creating it once per state dir. */
export function loadBridgeSecret(directory: string): string {
  const dir = privateState(directory, DEFAULT_SENSITIVE_FILES);
  const path = join(dir, BRIDGE_SECRET_FILE);
  if (existsSync(path)) return secretText(readFileSync(path, "utf8"));
  const secret = randomBytes(32).toString("hex");
  try {
    writeFileSync(path, secret, { encoding: "utf8", flag: "wx", mode: 0o600 });
    return secret;
  } catch (error) {
    if (errorCodeOf(error) === "EEXIST") return secretText(readFileSync(path, "utf8"));
    throw error;
  }
}

/** Replace `bridge.secret` atomically; live bearers of the old token stop working. */
export function rotateBridgeSecret(directory: string): string {
  const dir = privateState(directory, DEFAULT_SENSITIVE_FILES);
  const path = join(dir, BRIDGE_SECRET_FILE);
  const secret = randomBytes(32).toString("hex");
  const temp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  writeFileSync(temp, secret, { encoding: "utf8", mode: 0o600 });
  renameSync(temp, path);
  return secret;
}

/** Read `bridge.json` (pid/port/stateDir/pairingUntil only) or null. */
export function readBridgeJson(directory: string): BridgeJsonRecord | null {
  const path = join(directory, BRIDGE_JSON_FILE);
  if (!existsSync(path)) return null;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const record = parsed as Record<string, unknown>;
    const pid = record["pid"];
    const port = record["port"];
    const stateDir = record["stateDir"];
    const pairingUntil = record["pairingUntil"];
    if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) return null;
    if (typeof port !== "number" || !Number.isSafeInteger(port) || port < 0 || port > 65535) return null;
    if (typeof stateDir !== "string" || stateDir.length === 0) return null;
    if (pairingUntil !== null && (typeof pairingUntil !== "number" || !Number.isSafeInteger(pairingUntil))) return null;
    return { pid, port, stateDir, pairingUntil };
  } catch {
    return null;
  }
}

/** Persist the daemon hint file without secrets or the MCP path. */
export function writeBridgeJson(directory: string, record: BridgeJsonRecord): void {
  const dir = privateState(directory, DEFAULT_SENSITIVE_FILES);
  const path = join(dir, BRIDGE_JSON_FILE);
  const temp = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  writeFileSync(temp, JSON.stringify(record), { encoding: "utf8", mode: 0o600 });
  renameSync(temp, path);
}

/** Masked MCP URL safe for status output: never includes the 64-hex secret. */
export function maskedMcpUrlFor(externalBaseUrl: string | undefined): string {
  if (externalBaseUrl === undefined) return "/mcp-****";
  try {
    return `${new URL(externalBaseUrl).origin}/mcp-****`;
  } catch {
    return "/mcp-****";
  }
}

function hostnameOf(value: string): string {
  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase();
  } catch {
    return value.toLowerCase();
  }
}

function allowedPublicHosts(options: BridgeServerOptions): readonly string[] {
  const hosts: string[] = [];
  for (const value of options.publicHostnames ?? []) hosts.push(hostnameOf(value));
  if (options.externalBaseUrl !== undefined) hosts.push(hostnameOf(options.externalBaseUrl));
  return [...new Set(hosts.filter((host) => host.length > 0))];
}

function loopbackHosts(port: number): readonly string[] {
  return [`127.0.0.1:${port}`, `localhost:${port}`];
}

function originAllowed(origin: string, port: number, publicHosts: readonly string[]): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  const host = parsed.host.toLowerCase();
  if (loopbackHosts(port).includes(host)) return true;
  const hostname = parsed.hostname.toLowerCase();
  for (const suffix of OPENAI_ORIGIN_SUFFIXES) {
    if (hostname === suffix || hostname.endsWith(`.${suffix}`)) return true;
  }
  return publicHosts.some((allowed) => allowed === hostname || allowed === host);
}

function jsonRpcError(res: ServerResponse, status: number, code: number, message: string): void {
  sendJson(res, status, { jsonrpc: "2.0", id: null, error: { code, message } });
}

export function createBridgeServer(options: BridgeServerOptions): BridgeServer {
  const config = options.config;
  const clock = options.clock ?? systemClock;
  const sleep = options.sleep ?? systemSleep;
  const timer = options.timer ?? systemTimerPort;
  const pid = options.pid ?? process.pid;
  const version = options.version ?? "0.1.0";
  const startedAt = clock.now();
  const store = new Store(config.stateDir, {
    clock,
    timer,
    rawRetentionMs: config.rawRetentionMs,
    metaRetentionMs: config.metaRetentionMs,
  });
  try {
    store.reconcileOnStartup(clock.now());
    const publicHosts = [...allowedPublicHosts(options)];
    const pairing = new PairingWindow(clock, readBridgeJson(config.stateDir)?.pairingUntil ?? null);
    const hub = new ReviewEventHub();
    const events = new Events({
      store,
      clock,
      sleep,
      pairing,
      hub,
      maxReviewsPerHour: config.maxReviewsPerHour,
      ...(options.transport === undefined ? {} : { transport: options.transport }),
    });
    let bridgeSecret = loadBridgeSecret(config.stateDir);
    const reviews = new ReviewService({
      store,
      events,
      hub,
      config,
      timer,
      // Live source: a rotated bridge or MCP secret must scrub immediately.
      secrets: () => [bridgeSecret, store.getMcpSecret()],
    });
    let maskedUrl = maskedMcpUrlFor(options.externalBaseUrl);
    let currentPort: number | null = null;

    const persist = (until: number | null): void => {
      writeBridgeJson(config.stateDir, {
        pid,
        port: currentPort ?? config.port,
        stateDir: config.stateDir,
        pairingUntil: until,
      });
    };

    const api: BridgeApi = createBridgeApi({
      config,
      store,
      events,
      reviews,
      hub,
      pairing,
      clock,
      timer,
      pid,
      startedAt,
      bridgeSecret: () => bridgeSecret,
      rotateBridgeSecret: () => {
        bridgeSecret = rotateBridgeSecret(config.stateDir);
        return bridgeSecret;
      },
      persistPairingUntil: persist,
      maskedMcpUrl: () => maskedUrl,
    });
    const mcp = new McpHandler({ reviews, events, version });

    const route = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
      let isMcp = false;
      try {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        const localPort = req.socket.localPort ?? config.port;
        const host = headerText(req, "host");
        if (host === undefined) throw new Problem(403, "invalid_host", "the Host header is required");
        const normalizedHost = host.toLowerCase();
        const bridgeRoute = url.pathname.startsWith("/bridge/");
        const allowedHosts = bridgeRoute
          ? loopbackHosts(localPort)
          : [...loopbackHosts(localPort), ...publicHosts.flatMap((entry) => [entry, `${entry}:443`])];
        if (!allowedHosts.includes(normalizedHost)) throw new Problem(403, "invalid_host", "this Host is not allowed");
        const origin = headerText(req, "origin");
        if (origin !== undefined && !originAllowed(origin, localPort, publicHosts)) {
          throw new Problem(403, "invalid_origin", "this Origin is not allowed");
        }
        if (bridgeRoute) {
          await api.handle(req, res, url);
          return;
        }
        isMcp = mcpPathSecret(url.pathname) !== null || url.pathname.startsWith("/mcp-");
        if (!isMcp) {
          sendJson(res, 404, { ok: false, error: { code: "not_found", message: "unknown route" } });
          return;
        }
        authorizeMcpPath(url.pathname, store.getMcpSecret());
        if (req.method === "OPTIONS") {
          res.writeHead(204, { allow: "POST, DELETE, OPTIONS" });
          res.end();
          return;
        }
        if (req.method === "GET") {
          res.setHeader("allow", "POST, DELETE, OPTIONS");
          jsonRpcError(res, 405, -32000, "sse_not_supported");
          return;
        }
        if (req.method === "DELETE") {
          sendJson(res, 200, { ok: true });
          return;
        }
        if (req.method !== "POST") {
          res.setHeader("allow", "POST, DELETE, OPTIONS");
          jsonRpcError(res, 405, -32000, "method_not_allowed");
          return;
        }
        const type = headerText(req, "content-type") ?? "";
        if (!type.toLowerCase().includes("application/json")) {
          throw new Problem(415, "json_required", "send application/json");
        }
        let raw: Buffer;
        try {
          raw = await readBoundedBody(req, config.maxRequestBytes);
        } catch (error) {
          req.resume();
          throw error;
        }
        let parsed: unknown;
        try {
          parsed = raw.length === 0 ? undefined : JSON.parse(raw.toString("utf8"));
        } catch {
          jsonRpcError(res, 400, -32700, "parse_error");
          return;
        }
        const reply = await mcp.handle(parsed);
        if (reply.body === null) {
          res.writeHead(202, { "cache-control": "no-store" });
          res.end();
          return;
        }
        sendJson(res, reply.status, reply.body);
      } catch (error) {
        const problem = error instanceof Problem ? error : new Problem(500, "internal_error", "internal error");
        if (res.headersSent) {
          res.end();
          return;
        }
        if (isMcp) jsonRpcError(res, problem.status, -32000, problem.code);
        else sendJson(res, problem.status, { ok: false, error: { code: problem.code, message: problem.message } });
        req.resume();
      }
    };

    const server = createServer(
      { requestTimeout: 0, headersTimeout: 15_000, maxHeaderSize: 16_384, keepAliveTimeout: 65_000 },
      (req, res) => {
        void route(req, res);
      },
    );
    server.maxHeadersCount = 64;

    let closed = false;
    return {
      server,
      store,
      events,
      reviews,
      pairing,
      getBridgeSecret: () => bridgeSecret,
      getMcpSecret: () => store.getMcpSecret(),
      maskedMcpUrl: () => maskedUrl,
      registerPublicUrl: (url: string) => {
        const host = hostnameOf(url);
        if (host.length > 0 && !publicHosts.includes(host)) publicHosts.push(host);
        maskedUrl = maskedMcpUrlFor(url);
      },
      listen: async (port = config.port) => {
        await new Promise<void>((resolve, reject) => {
          const onError = (error: Error): void => reject(error);
          server.once("error", onError);
          server.listen(port, config.host, () => {
            server.off("error", onError);
            resolve();
          });
        });
        const address = server.address();
        if (address === null || typeof address === "string") throw new Problem(500, "listen_failed", "no bound address");
        currentPort = address.port;
        persist(pairing.allowSubscribeUntil);
        return { host: config.host, port: address.port };
      },
      address: () => {
        const address = server.address();
        if (address === null || typeof address === "string") return null;
        return { host: config.host, port: address.port };
      },
      close: async () => {
        if (closed) return;
        closed = true;
        reviews.stop();
        events.stop();
        if (server.listening) {
          server.closeAllConnections();
          await new Promise<void>((resolve) => server.close(() => resolve()));
        }
        store.close();
      },
    };
  } catch (error) {
    // A failed startup must not leave the ref'd retention interval or the
    // SQLite connection behind: `serve` would stay alive instead of exiting 1,
    // leaving a supervisor a live PID with no listener.
    store.close();
    throw error;
  }
}
