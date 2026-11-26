// allow: SIZE_OK - the plan pins six CLI commands, the loopback IPC client,
// and the singleton serve lifecycle into src/cli.ts.
/**
 * Owner-facing CLI. Every command except `serve` talks to a live daemon over
 * the authenticated `/bridge/*` IPC; `serve` owns the singleton lock, the
 * optional tunnel, and signal-driven teardown. No command ever prints
 * `/mcp-<secret>` or `bridge.secret`.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { IncomingHttpHeaders } from "node:http";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { HEALTH_HMAC_HEADER, HEALTH_NONCE_HEADER, authorizeHealthHmac, healthHmac } from "./auth.js";
import { scrubSecrets } from "./anti-echo.js";
import { parseConfig } from "./config.js";
import type { Config, ConfigEnvironment } from "./config.js";
import { Problem } from "./contracts.js";
import { createBridgeServer, readBridgeJson } from "./server.js";
import type { BridgeJsonRecord } from "./server.js";
import { acquireBridgeLock, Store, updateBridgeLockPort } from "./store.js";
import { systemClock, systemSleepKeepingAlive } from "./system.js";
import { startTunnel } from "./tunnel.js";
import type { Tunnel } from "./tunnel.js";
import { DEFAULT_SENSITIVE_FILES, privateState } from "./windows-state.js";

const SECRET_TEXT = /^[A-Za-z0-9._~+/-]{16,256}$/u;
const REQUEST_ID = /^[A-Za-z0-9_-]{1,128}$/u;
const BOOLEAN_FLAGS: ReadonlySet<string> = new Set(["bridge-secret", "help"]);

export interface CliIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
}

const defaultIo: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

interface ParsedArgs {
  readonly command: string;
  readonly flags: Readonly<Record<string, string | true>>;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  const words: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === undefined) continue;
    if (!token.startsWith("--")) {
      words.push(token);
      continue;
    }
    const key = token.slice(2);
    if (key.length === 0) throw new Problem(400, "invalid_cli_option", "empty flag name");
    if (flags[key] !== undefined) throw new Problem(400, "invalid_cli_option", `--${key} was given twice`);
    if (BOOLEAN_FLAGS.has(key)) {
      flags[key] = true;
      continue;
    }
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Problem(400, "invalid_cli_option", `--${key} requires a value`);
    }
    flags[key] = value;
    index += 1;
  }
  const command = words[0] ?? "help";
  if (words.length > 1) throw new Problem(400, "invalid_cli_option", "unexpected positional argument");
  return { command, flags };
}

function requireFlags(parsed: ParsedArgs, allowed: readonly string[]): void {
  for (const key of Object.keys(parsed.flags)) {
    if (!allowed.includes(key)) throw new Problem(400, "invalid_cli_option", `--${key} is not valid for ${parsed.command}`);
  }
}

function flagText(flags: Readonly<Record<string, string | true>>, key: string): string | undefined {
  const value = flags[key];
  if (value === undefined) return undefined;
  if (value === true) throw new Problem(400, "invalid_cli_option", `--${key} requires a value`);
  return value;
}

function configFor(parsed: ParsedArgs, environment: ConfigEnvironment): Config {
  const overrides: Record<string, unknown> = {};
  const stateDir = flagText(parsed.flags, "state-dir");
  if (stateDir !== undefined) overrides["stateDir"] = stateDir;
  const port = flagText(parsed.flags, "port");
  if (port !== undefined) overrides["port"] = Number(port);
  return parseConfig(overrides, environment);
}

function emit(io: CliIo, value: unknown): void {
  io.stdout(scrubSecrets(JSON.stringify(value)));
}

function bridgeInfo(stateDir: string): BridgeJsonRecord {
  const info = readBridgeJson(stateDir);
  if (info === null) {
    throw new Problem(409, "bridge_unreachable", "the bridge is not running; start `dots-reviewer serve` first");
  }
  return info;
}

function readSecret(stateDir: string): string {
  const dir = privateState(stateDir, DEFAULT_SENSITIVE_FILES);
  const file = join(dir, "bridge.secret");
  if (!existsSync(file)) throw new Problem(503, "bridge_unreachable", "bridge.secret is missing; start the bridge first");
  const secret = readFileSync(file, "utf8").trim();
  if (!SECRET_TEXT.test(secret)) throw new Problem(503, "invalid_bridge_secret", "bridge.secret is malformed");
  return secret;
}

function readSecretQuiet(stateDir: string): string | null {
  try {
    return readSecret(stateDir);
  } catch {
    return null;
  }
}

interface IpcReply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

interface IpcRequest {
  readonly method: "GET" | "POST";
  readonly secret?: string;
  readonly proof?: boolean;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

function ipc(port: number, path: string, request: IpcRequest): Promise<IpcReply> {
  const payload = request.body === undefined ? undefined : JSON.stringify(request.body);
  const headers: Record<string, string> = { accept: "application/json", ...request.headers };
  if (request.secret !== undefined) {
    headers["authorization"] = `Bearer ${request.secret}`;
    if (request.proof === true) {
      const nonce = randomBytes(18).toString("base64url");
      headers[HEALTH_NONCE_HEADER] = nonce;
      headers[HEALTH_HMAC_HEADER] = healthHmac(request.secret, nonce);
    }
  }
  if (payload !== undefined) {
    headers["content-type"] = "application/json";
    headers["content-length"] = String(Buffer.byteLength(payload, "utf8"));
  }
  return new Promise<IpcReply>((resolveReply, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path, method: request.method, headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size <= 2 * 1024 * 1024) chunks.push(chunk);
        });
        res.once("error", reject);
        res.once("end", () => {
          resolveReply({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.setTimeout(10_000, () => req.destroy(new Problem(504, "bridge_timeout", "the bridge did not answer in time")));
    req.once("error", (error: Error) => {
      reject(new Problem(503, "bridge_unreachable", "the bridge is not reachable", { cause: error }));
    });
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

function parseJsonReply(reply: IpcReply): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(reply.body);
  } catch (error) {
    throw new Problem(502, "bridge_protocol_error", "the bridge returned invalid JSON", { cause: error });
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Problem(502, "bridge_protocol_error", "the bridge returned a non-object reply");
  }
  return parsed as Record<string, unknown>;
}

/** Prove the daemon knows `bridge.secret` before trusting any other reply. */
async function requireHealthy(port: number, secret: string): Promise<Record<string, unknown>> {
  const nonce = randomBytes(18).toString("base64url");
  const reply = await ipc(port, "/bridge/health", { method: "GET", headers: { [HEALTH_NONCE_HEADER]: nonce } });
  if (reply.status !== 200) {
    const parsed = reply.body.length > 0 ? parseJsonReply(reply) : {};
    const error = parsed["error"];
    const code = error !== null && typeof error === "object" ? Reflect.get(error, "code") : "health_failed";
    throw new Problem(503, typeof code === "string" ? code : "health_failed", "the bridge health check failed");
  }
  const headerHmac = reply.headers[HEALTH_HMAC_HEADER];
  let presented = typeof headerHmac === "string" ? headerHmac : undefined;
  const body = parseJsonReply(reply);
  if (presented === undefined && typeof body["hmac"] === "string") presented = body["hmac"];
  try {
    authorizeHealthHmac(secret, nonce, presented);
  } catch (error) {
    throw new Problem(503, "health_auth_mismatch", "the bridge did not prove knowledge of bridge.secret", { cause: error });
  }
  return body;
}

async function ipcJson(port: number, path: string, request: IpcRequest): Promise<Record<string, unknown>> {
  const reply = await ipc(port, path, request);
  const parsed = reply.body.length > 0 ? parseJsonReply(reply) : {};
  if (reply.status < 200 || reply.status >= 300) {
    const error = parsed["error"];
    const code = error !== null && typeof error === "object" ? Reflect.get(error, "code") : "bridge_error";
    throw new Problem(reply.status, typeof code === "string" ? code : "bridge_error", `the bridge returned ${reply.status}`);
  }
  return parsed;
}

function parseDuration(text: string): number {
  const match = /^(?<amount>\d{1,7})(?<unit>ms|s|m|h)$/u.exec(text);
  if (match === null) throw new Problem(400, "invalid_duration", "duration must look like 30s, 5m, or 1h");
  const amount = Number(match.groups?.["amount"] ?? "0");
  const unit = match.groups?.["unit"];
  const factor = unit === "ms" ? 1 : unit === "s" ? 1_000 : unit === "m" ? 60_000 : 3_600_000;
  const ms = amount * factor;
  if (!Number.isSafeInteger(ms) || ms <= 0 || ms > 3_600_000) {
    throw new Problem(400, "invalid_duration", "the pairing window must be between 1ms and 1h");
  }
  return ms;
}

async function pair(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir", "window"]);
  const config = configFor(parsed, environment);
  const info = bridgeInfo(config.stateDir);
  const secret = readSecret(config.stateDir);
  await requireHealthy(info.port, secret);
  const windowMs = parseDuration(flagText(parsed.flags, "window") ?? "5m");
  const reply = await ipcJson(info.port, "/bridge/pair", {
    method: "POST",
    secret,
    proof: true,
    body: { windowMs },
  });
  const masked = typeof reply["maskedMcpUrl"] === "string" ? reply["maskedMcpUrl"] : "/mcp-****";
  emit(io, {
    activePairingUntil: reply["activePairingUntil"],
    maskedMcpUrl: masked,
    next: `register ${masked} as a No-auth MCP connector in chatgpt.com/plugins, then let Semi-dot call events/subscribe`,
  });
}

async function status(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir"]);
  const config = configFor(parsed, environment);
  const info = bridgeInfo(config.stateDir);
  const secret = readSecret(config.stateDir);
  await requireHealthy(info.port, secret);
  const reply = await ipcJson(info.port, "/bridge/status", { method: "GET", secret, proof: true });
  emit(io, { pid: info.pid, port: info.port, ...reply });
}

async function cancel(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir", "request-id"]);
  const config = configFor(parsed, environment);
  const requestId = flagText(parsed.flags, "request-id");
  if (requestId === undefined || !REQUEST_ID.test(requestId)) {
    throw new Problem(400, "invalid_request_id", "cancel requires --request-id <request id>");
  }
  const info = bridgeInfo(config.stateDir);
  const secret = readSecret(config.stateDir);
  await requireHealthy(info.port, secret);
  const reply = await ipcJson(info.port, `/bridge/reviews/${requestId}/cancel`, {
    method: "POST",
    secret,
    proof: true,
    body: {},
  });
  emit(io, reply);
}

async function rotate(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir", "bridge-secret"]);
  const config = configFor(parsed, environment);
  const info = bridgeInfo(config.stateDir);
  const secret = readSecret(config.stateDir);
  await requireHealthy(info.port, secret);
  const target = parsed.flags["bridge-secret"] === true ? "bridge" : "mcp";
  const reply = await ipcJson(info.port, "/bridge/rotate-secret", {
    method: "POST",
    secret,
    proof: true,
    body: { target },
  });
  emit(io, {
    ...reply,
    next:
      target === "mcp"
        ? "re-create the connector with the new masked path; the old URL is dead"
        : "local CLI commands now read the new bridge.secret from the state directory",
  });
}

async function doctor(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir"]);
  const config = configFor(parsed, environment);
  const dir = privateState(config.stateDir, DEFAULT_SENSITIVE_FILES);
  let sqlite = "PASS";
  let sqliteError: string | null = null;
  try {
    const store = new Store(config.stateDir, { clock: systemClock });
    store.close();
  } catch (error) {
    sqlite = "FAIL";
    sqliteError = error instanceof Problem ? error.code : "internal_error";
  }
  let bridge = "bridge_unreachable";
  const info = readBridgeJson(config.stateDir);
  if (info !== null) {
    const secret = readSecretQuiet(config.stateDir);
    if (secret !== null) {
      try {
        await requireHealthy(info.port, secret);
        bridge = "reachable";
      } catch (error) {
        bridge = error instanceof Problem ? error.code : "bridge_unreachable";
      }
    }
  }
  emit(io, {
    readiness: sqlite === "PASS" ? "LOCAL_CONFIG_AND_SQLITE_READY" : "NOT_READY",
    sqlite,
    sqliteError,
    windowsAcl: process.platform === "win32" ? "PASS" : "NOT_RUN",
    bridge,
    stateDir: dir,
    live: "NOT_RUN",
  });
}

function releaseLock(stateDir: string, token: string): void {
  try {
    const path = join(stateDir, "bridge.lock");
    if (existsSync(path)) {
      const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
      if (parsed !== null && typeof parsed === "object" && Reflect.get(parsed, "token") === token) {
        rmSync(path, { force: true });
      }
    }
    const hintPath = join(stateDir, "bridge.json");
    if (existsSync(hintPath)) {
      const hint: unknown = JSON.parse(readFileSync(hintPath, "utf8"));
      if (hint !== null && typeof hint === "object" && Reflect.get(hint, "pid") === process.pid) {
        rmSync(hintPath, { force: true });
      }
    }
  } catch { // no-excuse-ok: catch - shutdown cleanup must never mask the exit
    // A shutdown that cannot remove its hint files still leaves only stale
    // pointers; the next boot's health probe decides whether they are live.
  }
}

async function serve(parsed: ParsedArgs, io: CliIo, environment: ConfigEnvironment): Promise<void> {
  requireFlags(parsed, ["state-dir", "port", "tunnel", "ngrok-url", "external-url"]);
  const config = configFor(parsed, environment);
  const tunnelFlag = flagText(parsed.flags, "tunnel");
  if (tunnelFlag !== undefined && tunnelFlag !== "ngrok" && tunnelFlag !== "external") {
    throw new Problem(400, "invalid_tunnel", '--tunnel must be "ngrok" or "external"');
  }
  if (tunnelFlag === undefined && (parsed.flags["ngrok-url"] !== undefined || parsed.flags["external-url"] !== undefined)) {
    throw new Problem(400, "invalid_tunnel", "--ngrok-url/--external-url require --tunnel");
  }
  if (tunnelFlag === "external" && flagText(parsed.flags, "external-url") === undefined) {
    throw new Problem(400, "invalid_tunnel", "--tunnel external requires --external-url");
  }
  const token = randomBytes(16).toString("hex");
  const lock = await acquireBridgeLock(
    config.stateDir,
    { pid: process.pid, port: config.port, token },
    {
      probeHealth: async (probe) => {
        const secret = readSecretQuiet(config.stateDir);
        if (secret === null) return false;
        try {
          await requireHealthy(probe.port, secret);
          return true;
        } catch {
          return false;
        }
      },
      // No listener exists yet, so this wait must hold the event loop open:
      // an unref'd sleep would exit 0 mid-backoff instead of reporting
      // bridge_lock_contended.
      sleep: systemSleepKeepingAlive,
      clock: systemClock,
    },
  );
  if (lock.kind === "existing") {
    emit(io, { alreadyRunning: true, pid: lock.lock.pid, port: lock.lock.port });
    return;
  }
  try {
    const ngrokUrl = flagText(parsed.flags, "ngrok-url");
    const externalUrl = flagText(parsed.flags, "external-url");
    const configuredBase =
      tunnelFlag === "external" ? externalUrl : ngrokUrl !== undefined && ngrokUrl.startsWith("https://") ? ngrokUrl : undefined;
    const server = createBridgeServer({
      config,
      ...(configuredBase === undefined ? {} : { externalBaseUrl: configuredBase }),
    });
    let tunnel: Tunnel | null = null;
    let stopSession: (() => void) | null = null;
    let stopEarly = false;
    const requestShutdown = (): void => {
      if (stopSession === null) {
        stopEarly = true;
        return;
      }
      stopSession();
    };
    try {
      const address = await server.listen(config.port);
      // `--port 0` only learns its port from listen(); publish that actual port
      // so the next singleton probe targets the listener instead of port 0.
      updateBridgeLockPort(config.stateDir, token, address.port);
      if (tunnelFlag !== undefined) {
        tunnel = startTunnel({
          mode: tunnelFlag === "ngrok" ? "ngrok" : "external_https",
          port: address.port,
          ...(ngrokUrl === undefined ? {} : { ngrokUrl }),
          ...(externalUrl === undefined ? {} : { externalUrl }),
          onPublicUrl: (url) => {
            server.registerPublicUrl(url);
            emit(io, { publicUrl: new URL(url).origin, maskedMcpUrl: server.maskedMcpUrl() });
          },
          onProblem: (problem) => {
            io.stderr(scrubSecrets(JSON.stringify({ ok: false, code: problem.code, message: problem.message })));
            requestShutdown();
          },
        });
      }
      emit(io, {
        ready: true,
        pid: process.pid,
        port: address.port,
        maskedMcpUrl: server.maskedMcpUrl(),
        tunnel: tunnel?.publicUrl() ?? null,
      });
      const onSignal = (): void => requestShutdown();
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);
      try {
        await new Promise<void>((resolveSignal) => {
          stopSession = resolveSignal;
          if (stopEarly) resolveSignal();
        });
      } finally {
        process.removeListener("SIGINT", onSignal);
        process.removeListener("SIGTERM", onSignal);
      }
    } finally {
      await tunnel?.stop();
      await server.close();
    }
  } finally {
    releaseLock(config.stateDir, token);
  }
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = defaultIo,
  environment: ConfigEnvironment = process.env,
): Promise<void> {
  const parsed = parseArgs(argv);
  if (parsed.command === "help" || parsed.flags["help"] === true) {
    emit(io, {
      usage: [
        "dots-reviewer serve [--port <n>] [--state-dir <path>] [--tunnel ngrok|external] [--ngrok-url <domain>] [--external-url <https-url>]",
        "dots-reviewer pair [--window 5m] [--state-dir <path>]",
        "dots-reviewer rotate-secret [--bridge-secret] [--state-dir <path>]",
        "dots-reviewer doctor [--state-dir <path>]",
        "dots-reviewer status [--state-dir <path>]",
        "dots-reviewer cancel --request-id <id> [--state-dir <path>]",
      ],
    });
    return;
  }
  switch (parsed.command) {
    case "serve":
      return serve(parsed, io, environment);
    case "pair":
      return pair(parsed, io, environment);
    case "rotate-secret":
      return rotate(parsed, io, environment);
    case "doctor":
      return doctor(parsed, io, environment);
    case "status":
      return status(parsed, io, environment);
    case "cancel":
      return cancel(parsed, io, environment);
    default:
      throw new Problem(400, "unknown_cli_command", `unknown command: ${parsed.command}`);
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  try {
    await runCli(argv);
  } catch (error) {
    const problem = error instanceof Problem ? error : new Problem(500, "internal_error", "internal error");
    process.stderr.write(`${scrubSecrets(JSON.stringify({ ok: false, code: problem.code, message: problem.message }))}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  void main();
}
