import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { Problem } from "./contracts.js";

/** v1 connector authentication is the 256-bit secret path only. */
export type AuthMode = "secret_path";

/** Public exposure is either the verified local ngrok tunnel or a static HTTPS URL. */
export type TunnelMode = "ngrok" | "external_https";

export interface AuthConfig {
  readonly mode: AuthMode;
}

export interface TunnelConfig {
  readonly mode: TunnelMode;
}

export interface Config {
  readonly stateDir: string;
  readonly host: "127.0.0.1";
  readonly port: number;
  readonly auth: AuthConfig;
  readonly tunnel: TunnelConfig;
  readonly maxInFlight: 1;
  readonly maxToolTurns: number;
  readonly maxToolCallsPerTurn: number;
  readonly maxChunkBytes: number;
  readonly maxRequestBytes: number;
  readonly keepaliveIntervalMs: number;
  readonly maxReviewsPerHour: number;
  readonly reviewTimeoutMs: number;
  readonly rawRetentionMs: number;
  readonly metaRetentionMs: number;
}

/** Injectable environment so tests never read the live shell. */
export type ConfigEnvironment = Readonly<Record<string, string | undefined>>;

export const DEFAULT_CONFIG: Omit<Config, "stateDir" | "host"> = {
  port: 47399,
  auth: { mode: "secret_path" },
  tunnel: { mode: "ngrok" },
  maxInFlight: 1,
  maxToolTurns: 4,
  maxToolCallsPerTurn: 8,
  maxChunkBytes: 32768,
  maxRequestBytes: 1048576,
  keepaliveIntervalMs: 15000,
  maxReviewsPerHour: 30,
  reviewTimeoutMs: 600000,
  rawRetentionMs: 86400000,
  metaRetentionMs: 604800000,
};

const OVERRIDE_KEYS: ReadonlySet<string> = new Set([
  "stateDir",
  "host",
  "port",
  "auth",
  "tunnel",
  "maxInFlight",
  "maxToolTurns",
  "maxToolCallsPerTurn",
  "maxChunkBytes",
  "maxRequestBytes",
  "keepaliveIntervalMs",
  "maxReviewsPerHour",
  "reviewTimeoutMs",
  "rawRetentionMs",
  "metaRetentionMs",
]);

const LIVE_HOME_DIRECTORIES = [".omo-stable-500", ".omo", ".somo"] as const;

function homeDirectories(environment: ConfigEnvironment): readonly string[] {
  const candidates: string[] = [];
  const push = (value: string | undefined): void => {
    if (value !== undefined && value.trim().length > 0) candidates.push(value);
  };
  if (process.platform === "win32") {
    // A sandboxed shell can point USERPROFILE at ~/.omo-stable-500/home, so the
    // real profile is resolved from HOMEDRIVE+HOMEPATH first.
    const drive = environment["HOMEDRIVE"];
    const profilePath = environment["HOMEPATH"];
    if (drive !== undefined && profilePath !== undefined) push(`${drive}${profilePath}`);
    push(environment["USERPROFILE"]);
  } else {
    push(environment["HOME"]);
    push(environment["USERPROFILE"]);
  }
  push(homedir());
  return candidates;
}

function homeDirectory(environment: ConfigEnvironment): string {
  const [primary] = homeDirectories(environment);
  return primary ?? homedir();
}

function comparablePath(value: string): string {
  const forward = resolve(value).replaceAll("\\", "/").replace(/\/+$/u, "");
  return process.platform === "win32" ? forward.toLowerCase() : forward;
}

function forbiddenStateRoots(environment: ConfigEnvironment): readonly string[] {
  const roots: string[] = [];
  for (const home of homeDirectories(environment)) {
    for (const name of LIVE_HOME_DIRECTORIES) roots.push(join(home, name));
  }
  const liveHome = environment["LIVEHOME"];
  if (liveHome !== undefined && liveHome.trim().length > 0) roots.push(liveHome);
  return roots;
}

function assertAllowedStateDir(value: string, environment: ConfigEnvironment): string {
  const resolved = resolve(value);
  const candidate = comparablePath(resolved);
  for (const root of forbiddenStateRoots(environment)) {
    const normalizedRoot = comparablePath(root);
    if (candidate === normalizedRoot || candidate.startsWith(`${normalizedRoot}/`)) {
      throw new Problem(400, "live_home_forbidden", `state directory must not live under ${root}`);
    }
  }
  return resolved;
}

function stateText(value: unknown): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > 4096 || value.includes("\0")) {
    throw new Problem(400, "invalid_state_dir", "stateDir must be a non-empty path");
  }
  return value;
}

/**
 * Default state directory: `DOTS_REVIEWER_STATE_DIR`, else
 * `%LOCALAPPDATA%\\dots-reviewer` on win32, else `~/.dots-reviewer`.
 * Paths under a live OmO home or `LIVEHOME` are refused before any file exists.
 */
export function defaultStateDir(environment: ConfigEnvironment = process.env): string {
  const fromEnvironment = environment["DOTS_REVIEWER_STATE_DIR"];
  if (fromEnvironment !== undefined && fromEnvironment.trim().length > 0) {
    return assertAllowedStateDir(stateText(fromEnvironment), environment);
  }
  const localAppData = environment["LOCALAPPDATA"];
  const candidate =
    process.platform === "win32" && localAppData !== undefined && localAppData.trim().length > 0
      ? join(localAppData, "dots-reviewer")
      : join(homeDirectory(environment), ".dots-reviewer");
  return assertAllowedStateDir(candidate, environment);
}

function overrideRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_config", "config overrides must be an object");
  }
  const record = value as Record<string, unknown>;
  const unknownKeys = Object.keys(record).filter((key) => !OVERRIDE_KEYS.has(key));
  if (unknownKeys.length > 0) {
    throw new Problem(400, "unknown_field", `unknown config field: ${unknownKeys.join(", ")}`);
  }
  return record;
}

function loopbackHost(value: unknown): "127.0.0.1" {
  if (value === undefined) return "127.0.0.1";
  if (value !== "127.0.0.1") {
    throw new Problem(400, "loopback_required", 'host must be "127.0.0.1"');
  }
  return "127.0.0.1";
}

function portNumber(value: unknown): number {
  if (value === undefined) return DEFAULT_CONFIG.port;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 65535) {
    throw new Problem(400, "invalid_port", "port must be an integer between 0 and 65535");
  }
  return value;
}

function modeField(value: unknown, label: string, code: string): string {
  if (typeof value === "string") return value;
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, code, `${label} must be a mode string or an object with a mode field`);
  }
  const record = value as Record<string, unknown>;
  const unknownKeys = Object.keys(record).filter((key) => key !== "mode");
  if (unknownKeys.length > 0) {
    throw new Problem(400, "unknown_field", `unknown ${label} field: ${unknownKeys.join(", ")}`);
  }
  const mode = record["mode"];
  if (typeof mode !== "string") {
    throw new Problem(400, code, `${label}.mode must be a string`);
  }
  return mode;
}

function authMode(value: unknown): AuthMode {
  const mode = value === undefined ? DEFAULT_CONFIG.auth.mode : modeField(value, "auth", "invalid_auth_mode");
  if (mode !== "secret_path") {
    throw new Problem(400, "invalid_auth_mode", 'auth.mode must be "secret_path" (the sole v1 connector auth)');
  }
  return "secret_path";
}

function tunnelMode(value: unknown): TunnelMode {
  const mode = value === undefined ? DEFAULT_CONFIG.tunnel.mode : modeField(value, "tunnel", "invalid_tunnel_mode");
  if (mode !== "ngrok" && mode !== "external_https") {
    throw new Problem(400, "invalid_tunnel_mode", 'tunnel.mode must be "ngrok" or "external_https"');
  }
  return mode;
}

function maxInFlight(value: unknown): 1 {
  if (value !== undefined && value !== 1) {
    throw new Problem(400, "max_in_flight_must_be_one", "maxInFlight must be 1 (one review is dispatched at a time)");
  }
  return 1;
}

function positiveInteger(value: unknown, field: string, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new Problem(400, `invalid_${field}`, `${field} must be a positive integer`);
  }
  return value;
}

/**
 * Parse and validate configuration from untrusted overrides plus the
 * environment. Invalid input throws `Problem(400, ...)` and touches no file:
 * only `privateState` creates the state directory.
 */
export function parseConfig(overrides: unknown = {}, environment: ConfigEnvironment = process.env): Config {
  const record = overrideRecord(overrides);
  const stateDir =
    record["stateDir"] === undefined
      ? defaultStateDir(environment)
      : assertAllowedStateDir(stateText(record["stateDir"]), environment);
  return {
    stateDir,
    host: loopbackHost(record["host"]),
    port: portNumber(record["port"]),
    auth: { mode: authMode(record["auth"]) },
    tunnel: { mode: tunnelMode(record["tunnel"]) },
    maxInFlight: maxInFlight(record["maxInFlight"]),
    maxToolTurns: positiveInteger(record["maxToolTurns"], "maxToolTurns", DEFAULT_CONFIG.maxToolTurns),
    maxToolCallsPerTurn: positiveInteger(
      record["maxToolCallsPerTurn"],
      "maxToolCallsPerTurn",
      DEFAULT_CONFIG.maxToolCallsPerTurn,
    ),
    maxChunkBytes: positiveInteger(record["maxChunkBytes"], "maxChunkBytes", DEFAULT_CONFIG.maxChunkBytes),
    maxRequestBytes: positiveInteger(record["maxRequestBytes"], "maxRequestBytes", DEFAULT_CONFIG.maxRequestBytes),
    keepaliveIntervalMs: positiveInteger(
      record["keepaliveIntervalMs"],
      "keepaliveIntervalMs",
      DEFAULT_CONFIG.keepaliveIntervalMs,
    ),
    maxReviewsPerHour: positiveInteger(
      record["maxReviewsPerHour"],
      "maxReviewsPerHour",
      DEFAULT_CONFIG.maxReviewsPerHour,
    ),
    reviewTimeoutMs: positiveInteger(record["reviewTimeoutMs"], "reviewTimeoutMs", DEFAULT_CONFIG.reviewTimeoutMs),
    rawRetentionMs: positiveInteger(record["rawRetentionMs"], "rawRetentionMs", DEFAULT_CONFIG.rawRetentionMs),
    metaRetentionMs: positiveInteger(record["metaRetentionMs"], "metaRetentionMs", DEFAULT_CONFIG.metaRetentionMs),
  };
}
