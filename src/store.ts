// allow: SIZE_OK - Todo 2 pins the durable SQLite store and the singleton
// bridge lock into src/store.ts; splitting would add files outside the scope.
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { DEFAULT_CONFIG } from "./config.js";
import { Problem } from "./contracts.js";
import type { Clock, ReviewStatus, Sleep, TimerHandle, TimerPort } from "./contracts.js";
import { DEFAULT_SENSITIVE_FILES, enforcePrivateDatabase, privateState } from "./windows-state.js";

const DATABASE_FILE = "probe.sqlite";
const MCP_SECRET_KEY = "mcp.secret";
const LOCK_FILE = "bridge.lock";
const MCP_SECRET_HEX = /^[0-9a-f]{64}$/u;
const PAYLOAD_SHA256_HEX = /^[0-9a-f]{64}$/u;
const MAX_DELIVERY_ATTEMPTS = 3;
const LOCK_MAX_ATTEMPTS = 5;
const LOCK_BACKOFF_MS = 25;
const LOCK_GRACE_MS = 5_000;
/**
 * Upper bound on the background retention sweep. The effective interval is
 * `min(this, rawRetentionMs, metaRetentionMs)` so a short retention window is
 * never outlived by the sweep; the cap keeps a long window from running the
 * sweep less than once an hour.
 */
const RETENTION_SWEEP_MAX_MS = 3_600_000;

const SCHEMA = `
PRAGMA journal_mode=DELETE;
PRAGMA synchronous=FULL;
PRAGMA secure_delete=ON;
PRAGMA busy_timeout=2000;
CREATE TABLE IF NOT EXISTS subscriptions(
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  owner TEXT NOT NULL,
  url TEXT NOT NULL,
  secret TEXT NOT NULL,
  state TEXT NOT NULL,
  generation INTEGER NOT NULL,
  verification_deadline INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(run_id, url)
);
CREATE TABLE IF NOT EXISTS reviews(
  request_id TEXT PRIMARY KEY,
  chain_root_id TEXT NOT NULL,
  parent_request_id TEXT,
  turn_index INTEGER NOT NULL,
  nonce TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  payload_json TEXT,
  observed_paths_json TEXT NOT NULL,
  fetched_parts_json TEXT NOT NULL,
  fetched_turn INTEGER NOT NULL,
  require_citations INTEGER NOT NULL,
  status TEXT NOT NULL,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  meta_expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries(
  event_id TEXT NOT NULL,
  review_id TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  status TEXT NOT NULL,
  claimed_generation INTEGER NOT NULL,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  response_status INTEGER,
  PRIMARY KEY(event_id, attempt)
);
CREATE TABLE IF NOT EXISTS bridge_meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
`;

export type SubscriptionState = "checking" | "active" | "disabled";

export interface SubscriptionRecord {
  readonly id: string;
  readonly runId: string;
  readonly owner: string;
  readonly url: string;
  readonly secret: string;
  readonly state: SubscriptionState;
  readonly generation: number;
  readonly verificationDeadline: number;
  readonly expiresAt: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/** Everything `refreshBefore` needs; `id` is used only when no row exists yet. */
export interface SubscriptionSeed {
  readonly id: string;
  readonly runId: string;
  readonly owner: string;
  readonly url: string;
  readonly secret: string;
  readonly expiresAt: number;
}

/** Per-turn chunk record: which parts of `turn` have been fetched. */
export interface FetchedParts {
  readonly turn: number;
  readonly parts: readonly number[];
}

export interface ReviewRecord {
  readonly requestId: string;
  readonly chainRootId: string;
  readonly parentRequestId: string | null;
  readonly turnIndex: number;
  readonly nonce: string;
  readonly payloadSha256: string;
  readonly payloadJson: string | null;
  readonly observedPaths: readonly string[];
  readonly fetchedParts: FetchedParts;
  readonly fetchedTurn: number;
  readonly requireCitations: boolean;
  readonly status: ReviewStatus;
  readonly resultJson: string | null;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly metaExpiresAt: number;
}

export interface ReviewSeed {
  readonly requestId: string;
  readonly chainRootId: string;
  readonly parentRequestId?: string;
  readonly turnIndex: number;
  readonly nonce: string;
  readonly payloadSha256: string;
  readonly payloadJson?: string;
  readonly observedPaths: readonly string[];
  readonly requireCitations: boolean;
  readonly status?: ReviewStatus;
  readonly fetchedParts?: FetchedParts;
}

export type DeliveryStatus = "in_flight" | "delivered" | "failed";

export interface DeliveryRecord {
  readonly eventId: string;
  readonly reviewId: string;
  readonly attempt: number;
  readonly status: DeliveryStatus;
  readonly claimedGeneration: number;
  readonly startedAt: number;
  readonly finishedAt: number | null;
  readonly responseStatus: number | null;
}

export interface AttemptOutcome {
  readonly status: "delivered" | "failed";
  readonly responseStatus?: number;
}

export interface ExpireResult {
  readonly payloadsPurged: number;
  readonly resultsPurged: number;
  readonly deliveriesDeleted: number;
  readonly reviewsDeleted: number;
}

export interface StoreOptions {
  readonly clock: Clock;
  /** Injected periodic timer; when present a retention sweep is armed. */
  readonly timer?: TimerPort;
  readonly rawRetentionMs?: number;
  readonly metaRetentionMs?: number;
}

interface LockProbe {
  readonly port: number;
  readonly token: string;
}

export interface BridgeLockRecord {
  readonly pid: number;
  readonly port: number;
  readonly token: string;
}

export interface BridgeLockOptions {
  readonly probeHealth: (probe: LockProbe) => Promise<boolean>;
  readonly sleep: Sleep;
  readonly maxAttempts?: number;
  readonly backoffMs?: number;
  /** A live owner younger than this must never have its lock reclaimed. */
  readonly graceMs?: number;
  readonly clock?: Clock;
  /** Injected process-liveness check; production uses signal 0. */
  readonly pidAlive?: (pid: number) => boolean;
}

export type BridgeLockResult =
  | { readonly kind: "acquired"; readonly lock: BridgeLockRecord }
  | { readonly kind: "existing"; readonly lock: BridgeLockRecord };

type SqlRow = unknown;

function errorCode(error: unknown): string | undefined {
  if (error instanceof Error && "code" in error) {
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function column(row: SqlRow, name: string): unknown {
  if (row === null || typeof row !== "object") {
    throw new Problem(500, "corrupt_store", "stored row is not an object");
  }
  const value: unknown = Reflect.get(row, name);
  return value;
}

function textColumn(row: SqlRow, name: string): string {
  const value = column(row, name);
  if (typeof value !== "string") throw new Problem(500, "corrupt_store", `stored ${name} is not text`);
  return value;
}

function nullableTextColumn(row: SqlRow, name: string): string | null {
  const value = column(row, name);
  if (value === null) return null;
  if (typeof value !== "string") throw new Problem(500, "corrupt_store", `stored ${name} is not text`);
  return value;
}

function intColumn(row: SqlRow, name: string): number {
  const value = column(row, name);
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Problem(500, "corrupt_store", `stored ${name} is not an integer`);
  }
  return value;
}

function nullableIntColumn(row: SqlRow, name: string): number | null {
  const value = column(row, name);
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new Problem(500, "corrupt_store", `stored ${name} is not an integer`);
  }
  return value;
}

function changed(result: { readonly changes: number | bigint }): number {
  return typeof result.changes === "bigint" ? Number(result.changes) : result.changes;
}

function requireText(value: unknown, field: string, maxLength = 4096): string {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength || value.includes("\0")) {
    throw new Problem(400, `invalid_${field}`, `${field} must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}

function requireInteger(value: unknown, field: string, minimum = 0, maximum = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Problem(400, `invalid_${field}`, `${field} must be a safe integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function reviewStatus(value: unknown): ReviewStatus {
  switch (value) {
    case "queued":
    case "awaiting_review":
    case "tool_use":
    case "completed":
    case "cancelled":
    case "interrupted":
    case "failed":
    case "rate_limited":
    case "payload_too_large":
      return value;
    default:
      throw new Problem(400, "invalid_review_status", "review status is not part of the contract");
  }
}

function storedReviewStatus(value: unknown): ReviewStatus {
  try {
    return reviewStatus(value);
  } catch (error) {
    throw new Problem(500, "corrupt_store", "stored review status is invalid", { cause: error });
  }
}

function subscriptionState(value: unknown): SubscriptionState {
  switch (value) {
    case "checking":
    case "active":
    case "disabled":
      return value;
    default:
      throw new Problem(500, "corrupt_store", "stored subscription state is invalid");
  }
}

function deliveryStatus(value: unknown): DeliveryStatus {
  switch (value) {
    case "in_flight":
    case "delivered":
    case "failed":
      return value;
    default:
      throw new Problem(500, "corrupt_store", "stored delivery status is invalid");
  }
}

function parseJson(text: string, field: string): unknown {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Problem(500, "corrupt_store", `${field} is not valid JSON`, { cause: error });
  }
}

function textArray(text: string, field: string): readonly string[] {
  const parsed = parseJson(text, field);
  if (!Array.isArray(parsed)) throw new Problem(500, "corrupt_store", `${field} is not a JSON array`);
  const values: string[] = [];
  for (const value of parsed) {
    if (typeof value !== "string") throw new Problem(500, "corrupt_store", `${field} contains a non-string`);
    values.push(value);
  }
  return values;
}

function parseFetchedParts(value: unknown, field: string): FetchedParts {
  const turn = column(value, "turn");
  const parts = column(value, "parts");
  if (typeof turn !== "number" || !Number.isSafeInteger(turn) || turn < 0) {
    throw new Problem(500, "corrupt_store", `${field}.turn is not a non-negative integer`);
  }
  if (!Array.isArray(parts)) throw new Problem(500, "corrupt_store", `${field}.parts is not an array`);
  const chunks: number[] = [];
  for (const part of parts) {
    if (typeof part !== "number" || !Number.isSafeInteger(part) || part < 1) {
      throw new Problem(500, "corrupt_store", `${field}.parts contains an invalid part number`);
    }
    chunks.push(part);
  }
  return { turn, parts: chunks };
}

function fetchedPartsInput(value: unknown): FetchedParts {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_fetched_parts", "fetched parts must be { turn, parts }");
  }
  const turn = column(value, "turn");
  const parts = column(value, "parts");
  if (typeof turn !== "number" || !Number.isSafeInteger(turn) || turn < 0) {
    throw new Problem(400, "invalid_fetched_parts", "fetched parts turn must be a non-negative integer");
  }
  if (!Array.isArray(parts)) throw new Problem(400, "invalid_fetched_parts", "fetched parts must be an array");
  const chunks: number[] = [];
  for (const part of parts) {
    if (typeof part !== "number" || !Number.isSafeInteger(part) || part < 1) {
      throw new Problem(400, "invalid_fetched_parts", "fetched part numbers must be positive integers");
    }
    chunks.push(part);
  }
  return { turn, parts: chunks };
}

function parseSubscription(row: SqlRow): SubscriptionRecord {
  return {
    id: textColumn(row, "id"),
    runId: textColumn(row, "run_id"),
    owner: textColumn(row, "owner"),
    url: textColumn(row, "url"),
    secret: textColumn(row, "secret"),
    state: subscriptionState(column(row, "state")),
    generation: intColumn(row, "generation"),
    verificationDeadline: intColumn(row, "verification_deadline"),
    expiresAt: intColumn(row, "expires_at"),
    createdAt: intColumn(row, "created_at"),
    updatedAt: intColumn(row, "updated_at"),
  };
}

function parseReview(row: SqlRow): ReviewRecord {
  const requireCitations = intColumn(row, "require_citations");
  if (requireCitations !== 0 && requireCitations !== 1) {
    throw new Problem(500, "corrupt_store", "require_citations is not a boolean");
  }
  return {
    requestId: textColumn(row, "request_id"),
    chainRootId: textColumn(row, "chain_root_id"),
    parentRequestId: nullableTextColumn(row, "parent_request_id"),
    turnIndex: intColumn(row, "turn_index"),
    nonce: textColumn(row, "nonce"),
    payloadSha256: textColumn(row, "payload_sha256"),
    payloadJson: nullableTextColumn(row, "payload_json"),
    observedPaths: textArray(textColumn(row, "observed_paths_json"), "observed_paths_json"),
    fetchedParts: parseFetchedParts(parseJson(textColumn(row, "fetched_parts_json"), "fetched_parts_json"), "fetched_parts_json"),
    fetchedTurn: intColumn(row, "fetched_turn"),
    requireCitations: requireCitations === 1,
    status: storedReviewStatus(column(row, "status")),
    resultJson: nullableTextColumn(row, "result_json"),
    createdAt: intColumn(row, "created_at"),
    expiresAt: intColumn(row, "expires_at"),
    metaExpiresAt: intColumn(row, "meta_expires_at"),
  };
}

function parseDelivery(row: SqlRow): DeliveryRecord {
  return {
    eventId: textColumn(row, "event_id"),
    reviewId: textColumn(row, "review_id"),
    attempt: intColumn(row, "attempt"),
    status: deliveryStatus(column(row, "status")),
    claimedGeneration: intColumn(row, "claimed_generation"),
    startedAt: intColumn(row, "started_at"),
    finishedAt: nullableIntColumn(row, "finished_at"),
    responseStatus: nullableIntColumn(row, "response_status"),
  };
}

function parseLock(value: unknown): BridgeLockRecord | null {
  try {
    const pid = column(value, "pid");
    const port = column(value, "port");
    const token = column(value, "token");
    if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) return null;
    if (typeof port !== "number" || !Number.isSafeInteger(port) || port < 0 || port > 65535) return null;
    if (typeof token !== "string" || token.length === 0 || token.length > 256 || token.includes("\0")) return null;
    return { pid, port, token };
  } catch {
    return null;
  }
}

function readLockFile(path: string): BridgeLockRecord | null {
  try {
    return parseLock(parseJson(readFileSync(path, "utf8"), "bridge.lock"));
  } catch {
    // Missing, unreadable, or malformed locks are stale by definition; liveness
    // is decided by the injected probe before anything is renamed.
    return null;
  }
}

function createLockFile(path: string, lock: BridgeLockRecord): "created" | "exists" {
  try {
    writeFileSync(path, JSON.stringify(lock), { encoding: "utf8", flag: "wx", mode: 0o600 });
    return "created";
  } catch (error) {
    if (errorCode(error) === "EEXIST") return "exists";
    throw error;
  }
}

const defaultLockClock: Clock = { now: () => Date.now() };

/** A process exists when signal 0 succeeds or is refused for lack of rights. */
function defaultPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = errorCode(error);
    if (code === "ESRCH") return false;
    if (code === "EPERM") return true;
    throw error;
  }
}

/**
 * Age of the lock file, or 0 when it cannot be read. A missing stat is treated
 * as fresh so a live owner is given the grace window instead of being stolen.
 */
function lockFileAgeMs(path: string, now: number): number {
  try {
    return Math.max(0, now - statSync(path).mtimeMs);
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT" || code === "ENOTDIR") return 0;
    throw error;
  }
}

/**
 * Replace the `port` of a lock we still own after `listen()` returned an
 * ephemeral port. `bridge.lock` is written before listen, so `--port 0` cannot
 * know the bound port yet; this atomic rewrite publishes it for every later
 * probe. A lock whose token no longer matches is refused: another process has
 * taken ownership and this daemon must not serve split state.
 */
export function updateBridgeLockPort(directory: string, token: string, port: number): BridgeLockRecord {
  const expectedToken = requireText(token, "lock_token", 256);
  const boundPort = requireInteger(port, "port", 1, 65535);
  const dir = privateState(directory, DEFAULT_SENSITIVE_FILES);
  const lockPath = join(dir, LOCK_FILE);
  const current = readLockFile(lockPath);
  if (current === null || current.token !== expectedToken) {
    throw new Problem(409, "bridge_lock_lost", "the bridge lock is owned by another process");
  }
  const next: BridgeLockRecord = { pid: current.pid, port: boundPort, token: current.token };
  const temp = `${lockPath}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temp, JSON.stringify(next), { encoding: "utf8", mode: 0o600, flag: "wx" });
    renameSync(temp, lockPath);
  } catch (error) {
    rmSync(temp, { force: true });
    throw error;
  }
  return next;
}

/**
 * Atomically claim `<stateDir>/bridge.lock`. A healthy existing daemon is
 * returned as `{ kind: "existing" }`; a dead owner's lock is renamed to
 * `bridge.lock.stale.<uuid>` and re-created. The function never signals or
 * kills another process: liveness is decided only by the injected probe.
 */
export async function acquireBridgeLock(
  directory: string,
  candidate: BridgeLockRecord,
  options: BridgeLockOptions,
): Promise<BridgeLockResult> {
  const pid = requireInteger(candidate.pid, "pid", 1);
  const port = requireInteger(candidate.port, "port", 0, 65535);
  const token = requireText(candidate.token, "lock_token", 256);
  const lock: BridgeLockRecord = { pid, port, token };
  const dir = privateState(directory, DEFAULT_SENSITIVE_FILES);
  const lockPath = join(dir, LOCK_FILE);
  const maxAttempts = options.maxAttempts ?? LOCK_MAX_ATTEMPTS;
  const backoffMs = options.backoffMs ?? LOCK_BACKOFF_MS;
  const graceMs = options.graceMs ?? LOCK_GRACE_MS;
  const clock = options.clock ?? defaultLockClock;
  const pidAlive = options.pidAlive ?? defaultPidAlive;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    if (createLockFile(lockPath, lock) === "created") {
      const published = readLockFile(lockPath);
      if (published !== null && published.token === lock.token) return { kind: "acquired", lock: published };
      await options.sleep.sleep(backoffMs);
      continue;
    }

    const observed = readLockFile(lockPath);
    if (observed !== null && (await options.probeHealth({ port: observed.port, token: observed.token }))) {
      return { kind: "existing", lock: observed };
    }

    // A live owner that is still starting up has no listener yet. Never take
    // its lock inside the grace window: sleep and re-probe (the next loop
    // iteration probes again) so a slow privateState/ACL/SQLite boot wins the
    // race instead of two daemons sharing one state directory. A dead pid, or
    // a live pid whose lock is older than the grace window, is reclaimable.
    if (observed !== null && pidAlive(observed.pid) && lockFileAgeMs(lockPath, clock.now()) < graceMs) {
      await options.sleep.sleep(backoffMs);
      continue;
    }
    // The probe says the owner is gone. Move the exact file we probed aside so
    // a fresh lock can be created; restore it if another process already won
    // the slot and we grabbed its brand-new lock instead.
    const stalePath = `${lockPath}.stale.${randomUUID()}`;
    try {
      renameSync(lockPath, stalePath);
    } catch (error) {
      if (errorCode(error) !== "ENOENT") throw error;
      await options.sleep.sleep(backoffMs);
      continue;
    }

    const moved = readLockFile(stalePath);
    if (observed === null || moved === null || moved.token !== observed.token) {
      try {
        if (!existsSync(lockPath)) renameSync(stalePath, lockPath);
      } catch (error) {
        const code = errorCode(error);
        if (code !== "EEXIST" && code !== "ENOENT" && code !== "EPERM") throw error;
      }
      await options.sleep.sleep(backoffMs);
      continue;
    }

    if (createLockFile(lockPath, lock) === "created") {
      const published = readLockFile(lockPath);
      if (published !== null && published.token === lock.token) return { kind: "acquired", lock: published };
    }
    await options.sleep.sleep(backoffMs);
  }

  throw new Problem(
    409,
    "bridge_lock_contended",
    "another bridge process still owns the lock; retry once it is listening",
  );
}

export class Store {
  private readonly db: DatabaseSync;
  private readonly clock: Clock;
  private readonly timer: TimerPort | null;
  private readonly rawRetentionMs: number;
  private readonly metaRetentionMs: number;
  private mcpSecretValue: string;
  private sweep: TimerHandle | null = null;
  private closed = false;

  constructor(directory: string, options: StoreOptions) {
    this.clock = options.clock;
    this.timer = options.timer ?? null;
    this.rawRetentionMs = requireInteger(options.rawRetentionMs ?? DEFAULT_CONFIG.rawRetentionMs, "raw_retention_ms", 1);
    this.metaRetentionMs = requireInteger(options.metaRetentionMs ?? DEFAULT_CONFIG.metaRetentionMs, "meta_retention_ms", 1);
    const stateDir = privateState(directory, DEFAULT_SENSITIVE_FILES);
    this.db = new DatabaseSync(join(stateDir, DATABASE_FILE), { timeout: 2000 });
    try {
      enforcePrivateDatabase(stateDir, DATABASE_FILE);
      this.db.exec(SCHEMA);
      // DDL may create/remove journal or WAL sidecars; re-tighten whatever SQLite
      // left behind before any review data is written.
      enforcePrivateDatabase(stateDir, DATABASE_FILE);
      this.mcpSecretValue = this.loadOrCreateMcpSecret();
      this.expire(this.clock.now());
      this.#armRetentionSweep();
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  close(): void {
    if (this.closed) return;
    try {
      this.expire(this.clock.now());
    } finally {
      if (this.sweep !== null && this.timer !== null) this.timer.clearInterval(this.sweep);
      this.sweep = null;
      this.db.close();
      this.closed = true;
    }
  }

  /**
   * Arm the daemon-lifetime retention sweep. The interval is the smallest of
   * one hour, the raw window, and the metadata window, so neither TTL can be
   * outlived by the sweep even when a test or deployment shortens retention.
   */
  #armRetentionSweep(): void {
    if (this.timer === null) return;
    const intervalMs = Math.min(RETENTION_SWEEP_MAX_MS, this.rawRetentionMs, this.metaRetentionMs);
    this.sweep = this.timer.setInterval(intervalMs, () => {
      try {
        this.expire(this.clock.now());
      } catch { // no-excuse-ok: catch - a background maintenance timer must never crash
        // the daemon; the next request's write-path expire() surfaces a
        // persistent store failure where a caller can act on it.
      }
    });
  }

  private transaction<T>(work: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    let result: T;
    try {
      result = work();
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
    this.db.exec("COMMIT");
    return result;
  }

  private loadOrCreateMcpSecret(): string {
    const now = this.clock.now();
    this.db
      .prepare("INSERT OR IGNORE INTO bridge_meta(key, value, updated_at) VALUES(?, ?, ?)")
      .run(MCP_SECRET_KEY, randomBytes(32).toString("hex"), now);
    const row = this.db.prepare("SELECT value FROM bridge_meta WHERE key=?").get(MCP_SECRET_KEY);
    const secret = textColumn(row, "value");
    if (!MCP_SECRET_HEX.test(secret)) {
      throw new Problem(500, "invalid_mcp_secret", "stored mcpSecret is not 64 lowercase hex characters");
    }
    return secret;
  }

  getMcpSecret(): string {
    return this.mcpSecretValue;
  }

  rotateMcpSecret(): string {
    const secret = randomBytes(32).toString("hex");
    this.db
      .prepare(
        `INSERT INTO bridge_meta(key, value, updated_at) VALUES(?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
      )
      .run(MCP_SECRET_KEY, secret, this.clock.now());
    this.mcpSecretValue = secret;
    return secret;
  }

  subscription(runId: string, url: string): SubscriptionRecord | undefined {
    const row = this.db
      .prepare("SELECT * FROM subscriptions WHERE run_id=? AND url=?")
      .get(requireText(runId, "run_id"), requireText(url, "url", 8192));
    return row === undefined ? undefined : parseSubscription(row);
  }

  listSubscriptions(owner?: string): readonly SubscriptionRecord[] {
    const rows =
      owner === undefined
        ? this.db.prepare("SELECT * FROM subscriptions ORDER BY created_at ASC").all()
        : this.db.prepare("SELECT * FROM subscriptions WHERE owner=? ORDER BY created_at ASC").all(requireText(owner, "owner"));
    return rows.map((row) => parseSubscription(row));
  }

  deleteSubscription(id: string): boolean {
    const result = this.db.prepare("DELETE FROM subscriptions WHERE id=?").run(requireText(id, "subscription_id"));
    return changed(result) > 0;
  }

  /**
   * Idempotently refresh an existing active `(run_id, url, secret)` row, or
   * insert it on first sight. Queued `reviews` rows are never touched, and the
   * subscription id stays stable across refreshes.
   */
  refreshBefore(seed: SubscriptionSeed): SubscriptionRecord {
    const id = requireText(seed.id, "subscription_id");
    const runId = requireText(seed.runId, "run_id");
    const owner = requireText(seed.owner, "owner");
    const url = requireText(seed.url, "url", 8192);
    const secret = requireText(seed.secret, "subscription_secret", 512);
    const expiresAt = requireInteger(seed.expiresAt, "expires_at", 1);

    return this.transaction(() => {
      const now = this.clock.now();
      const existingRow = this.db.prepare("SELECT * FROM subscriptions WHERE run_id=? AND url=?").get(runId, url);
      if (existingRow === undefined) {
        this.db
          .prepare(
            `INSERT INTO subscriptions(
               id, run_id, owner, url, secret, state, generation,
               verification_deadline, expires_at, created_at, updated_at
             ) VALUES(?, ?, ?, ?, ?, 'active', 1, 0, ?, ?, ?)`,
          )
          .run(id, runId, owner, url, secret, expiresAt, now, now);
        return {
          id,
          runId,
          owner,
          url,
          secret,
          state: "active",
          generation: 1,
          verificationDeadline: 0,
          expiresAt,
          createdAt: now,
          updatedAt: now,
        } satisfies SubscriptionRecord;
      }

      const existing = parseSubscription(existingRow);
      if (existing.owner !== owner || existing.secret !== secret) {
        throw new Problem(409, "subscription_replacement_requires_unsubscribe");
      }
      if (existing.state === "disabled") throw new Problem(409, "subscription_disabled");
      const generation = existing.generation + 1;
      const nextExpiry = Math.max(existing.expiresAt, expiresAt);
      this.db
        .prepare(
          `UPDATE subscriptions
              SET state='active', generation=?, verification_deadline=0, expires_at=?, updated_at=?
            WHERE id=?`,
        )
        .run(generation, nextExpiry, now, existing.id);
      return {
        ...existing,
        state: "active",
        generation,
        verificationDeadline: 0,
        expiresAt: nextExpiry,
        updatedAt: now,
      } satisfies SubscriptionRecord;
    });
  }

  createReview(seed: ReviewSeed): ReviewRecord {
    const requestId = requireText(seed.requestId, "request_id");
    const chainRootId = requireText(seed.chainRootId, "chain_root_id");
    const parentRequestId = seed.parentRequestId === undefined ? null : requireText(seed.parentRequestId, "parent_request_id");
    const turnIndex = requireInteger(seed.turnIndex, "turn_index");
    const nonce = requireText(seed.nonce, "nonce", 256);
    const payloadSha256 = requireText(seed.payloadSha256, "payload_sha256", 64);
    if (!PAYLOAD_SHA256_HEX.test(payloadSha256)) {
      throw new Problem(400, "invalid_payload_sha256", "payload_sha256 must be 64 lowercase hex characters");
    }
    const payloadJson = seed.payloadJson === undefined ? null : requireText(seed.payloadJson, "payload_json", 4 * 1024 * 1024);
    const observedPaths = seed.observedPaths;
    if (!Array.isArray(observedPaths) || observedPaths.some((path) => typeof path !== "string")) {
      throw new Problem(400, "invalid_observed_paths", "observed paths must be strings");
    }
    if (typeof seed.requireCitations !== "boolean") {
      throw new Problem(400, "invalid_require_citations", "require_citations must be a boolean");
    }
    const status = reviewStatus(seed.status ?? "queued");
    const fetchedParts = seed.fetchedParts === undefined ? { turn: 0, parts: [] } : fetchedPartsInput(seed.fetchedParts);

    this.expire(this.clock.now());
    return this.transaction(() => {
      const now = this.clock.now();
      if (this.db.prepare("SELECT 1 AS present FROM reviews WHERE request_id=?").get(requestId) !== undefined) {
        throw new Problem(409, "review_exists", "a review with this request_id already exists");
      }
      const expiresAt = now + this.rawRetentionMs;
      const metaExpiresAt = now + this.metaRetentionMs;
      this.db
        .prepare(
          `INSERT INTO reviews(
             request_id, chain_root_id, parent_request_id, turn_index, nonce, payload_sha256,
             payload_json, observed_paths_json, fetched_parts_json, fetched_turn,
             require_citations, status, result_json, created_at, expires_at, meta_expires_at
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`,
        )
        .run(
          requestId,
          chainRootId,
          parentRequestId,
          turnIndex,
          nonce,
          payloadSha256,
          payloadJson,
          JSON.stringify(observedPaths),
          JSON.stringify(fetchedParts),
          fetchedParts.turn,
          seed.requireCitations ? 1 : 0,
          status,
          now,
          expiresAt,
          metaExpiresAt,
        );
      return {
        requestId,
        chainRootId,
        parentRequestId,
        turnIndex,
        nonce,
        payloadSha256,
        payloadJson,
        observedPaths: [...observedPaths],
        fetchedParts,
        fetchedTurn: fetchedParts.turn,
        requireCitations: seed.requireCitations,
        status,
        resultJson: null,
        createdAt: now,
        expiresAt,
        metaExpiresAt,
      } satisfies ReviewRecord;
    });
  }

  review(requestId: string): ReviewRecord {
    return this.readReview(requireText(requestId, "request_id"));
  }

  private readReview(requestId: string): ReviewRecord {
    const row = this.db.prepare("SELECT * FROM reviews WHERE request_id=?").get(requestId);
    if (row === undefined) throw new Problem(404, "unknown_review", "review does not exist");
    return parseReview(row);
  }

  reviewsByStatus(status: ReviewStatus): readonly ReviewRecord[] {
    const wanted = reviewStatus(status);
    return this.db.prepare("SELECT * FROM reviews WHERE status=? ORDER BY created_at, request_id").all(wanted).map(parseReview);
  }

  recordFetchedParts(requestId: string, fetchedParts: FetchedParts): ReviewRecord {
    const id = requireText(requestId, "request_id");
    const parts = fetchedPartsInput(fetchedParts);
    return this.transaction(() => {
      const current = this.readReview(id);
      this.db
        .prepare("UPDATE reviews SET fetched_parts_json=?, fetched_turn=? WHERE request_id=?")
        .run(JSON.stringify(parts), parts.turn, id);
      return { ...current, fetchedParts: parts, fetchedTurn: parts.turn } satisfies ReviewRecord;
    });
  }

  /**
   * Additive Todo 4 helper (declared scope deviation): persist a subscription
   * state transition, used when a callback answers 410 and the endpoint must be
   * marked `subscription_disabled` without deleting its audit row.
   */
  setSubscriptionState(subscriptionId: string, state: SubscriptionState): SubscriptionRecord {
    const id = requireText(subscriptionId, "subscription_id");
    if (state !== "checking" && state !== "active" && state !== "disabled") {
      throw new Problem(400, "invalid_subscription_state", "subscription state must be checking, active, or disabled");
    }
    return this.transaction(() => {
      const row = this.db.prepare("SELECT * FROM subscriptions WHERE id=?").get(id);
      if (row === undefined) throw new Problem(404, "unknown_subscription", "subscription does not exist");
      const current = parseSubscription(row);
      const now = this.clock.now();
      this.db.prepare("UPDATE subscriptions SET state=?, updated_at=? WHERE id=?").run(state, now, id);
      return { ...current, state, updatedAt: now } satisfies SubscriptionRecord;
    });
  }

  setReviewStatus(requestId: string, status: ReviewStatus): ReviewRecord {
    const id = requireText(requestId, "request_id");
    const next = reviewStatus(status);
    return this.transaction(() => {
      const current = this.readReview(id);
      this.db.prepare("UPDATE reviews SET status=? WHERE request_id=?").run(next, id);
      return { ...current, status: next } satisfies ReviewRecord;
    });
  }

  finalizeReview(requestId: string, resultJson: string): ReviewRecord {
    const id = requireText(requestId, "request_id");
    const result = requireText(resultJson, "result_json", 8 * 1024 * 1024);
    this.expire(this.clock.now());
    return this.transaction(() => {
      const current = this.readReview(id);
      this.db.prepare("UPDATE reviews SET status='completed', result_json=? WHERE request_id=?").run(result, id);
      return { ...current, status: "completed", resultJson: result } satisfies ReviewRecord;
    });
  }

  /**
   * Claim one delivery attempt. Only one `in_flight` row may exist per
   * `event_id`; attempts 1..3 are allowed once the previous attempt finished,
   * so transient 5xx retries reuse the same event without a one-shot guard.
   */
  // allow: PARAMS_OK - the plan pins beginAttempt(eventId, reviewId, attempt, generation).
  beginAttempt(eventId: string, reviewId: string, attempt: number, generation: number): DeliveryRecord {
    const event = requireText(eventId, "event_id");
    const review = requireText(reviewId, "review_id");
    const number = requireInteger(attempt, "attempt", 1, MAX_DELIVERY_ATTEMPTS);
    const claimedGeneration = requireInteger(generation, "generation");
    this.expire(this.clock.now());
    return this.transaction(() => {
      const target = this.readReview(review);
      if (target.status === "completed" || target.status === "cancelled") {
        throw new Problem(409, "review_not_dispatchable", "review is already terminal");
      }
      const inFlight = this.db
        .prepare("SELECT attempt FROM deliveries WHERE event_id=? AND status='in_flight'")
        .get(event);
      if (inFlight !== undefined) throw new Problem(409, "delivery_in_flight", "another attempt is in flight");
      const recorded = this.db.prepare("SELECT attempt FROM deliveries WHERE event_id=? AND attempt=?").get(event, number);
      if (recorded !== undefined) throw new Problem(409, "attempt_already_recorded", "attempt was already recorded");
      const startedAt = this.clock.now();
      this.db
        .prepare(
          `INSERT INTO deliveries(event_id, review_id, attempt, status, claimed_generation, started_at, finished_at, response_status)
           VALUES(?, ?, ?, 'in_flight', ?, ?, NULL, NULL)`,
        )
        .run(event, review, number, claimedGeneration, startedAt);
      return {
        eventId: event,
        reviewId: review,
        attempt: number,
        status: "in_flight",
        claimedGeneration,
        startedAt,
        finishedAt: null,
        responseStatus: null,
      } satisfies DeliveryRecord;
    });
  }

  finishAttempt(eventId: string, attempt: number, outcome: AttemptOutcome): DeliveryRecord {
    const event = requireText(eventId, "event_id");
    const number = requireInteger(attempt, "attempt", 1, MAX_DELIVERY_ATTEMPTS);
    if (outcome.status !== "delivered" && outcome.status !== "failed") {
      throw new Problem(400, "invalid_delivery_status", 'outcome status must be "delivered" or "failed"');
    }
    const responseStatus =
      outcome.responseStatus === undefined ? null : requireInteger(outcome.responseStatus, "response_status", 100, 599);
    this.expire(this.clock.now());
    return this.transaction(() => {
      const row = this.db.prepare("SELECT * FROM deliveries WHERE event_id=? AND attempt=?").get(event, number);
      if (row === undefined) throw new Problem(404, "unknown_attempt", "delivery attempt does not exist");
      const current = parseDelivery(row);
      if (current.status !== "in_flight") throw new Problem(409, "attempt_already_finished", "attempt already finished");
      const finishedAt = this.clock.now();
      this.db
        .prepare("UPDATE deliveries SET status=?, finished_at=?, response_status=? WHERE event_id=? AND attempt=?")
        .run(outcome.status, finishedAt, responseStatus, event, number);
      return { ...current, status: outcome.status, finishedAt, responseStatus } satisfies DeliveryRecord;
    });
  }

  deliveryAttempts(eventId: string): readonly DeliveryRecord[] {
    return this.db
      .prepare("SELECT * FROM deliveries WHERE event_id=? ORDER BY attempt")
      .all(requireText(eventId, "event_id"))
      .map(parseDelivery);
  }

  /**
   * Mark every non-terminal in-progress row from a previous daemon boot as
   * `interrupted`. A fresh boot calls this once before serving requests; the
   * `created_at <= now` bound keeps rows created after boot untouched.
   *
   * `tool_use` is included on purpose: the accepted read-only calls of a tool
   * turn live only in `ReviewService` memory, so after a restart the bridge
   * cannot tell which tool results were authorized. Interrupting the parent
   * makes the child turn fail closed (`parent_not_ready`) instead of accepting
   * a citationless final.
   */
  reconcileOnStartup(now: number): number {
    const stamp = requireInteger(now, "now");
    return this.transaction(() => {
      const result = this.db
        .prepare(
          "UPDATE reviews SET status='interrupted' WHERE status IN ('queued', 'awaiting_review', 'tool_use') AND created_at <= ?",
        )
        .run(stamp);
      return changed(result);
    });
  }

  /**
   * Purge raw bodies past `expires_at` and delete reviews past
   * `meta_expires_at` (plus their delivery receipts). Idempotent.
   */
  expire(now: number): ExpireResult {
    const stamp = requireInteger(now, "now");
    return this.transaction(() => {
      const payloads = this.db
        .prepare("UPDATE reviews SET payload_json=NULL WHERE payload_json IS NOT NULL AND expires_at <= ?")
        .run(stamp);
      const results = this.db
        .prepare("UPDATE reviews SET result_json=NULL WHERE result_json IS NOT NULL AND expires_at <= ?")
        .run(stamp);
      const deliveries = this.db
        .prepare("DELETE FROM deliveries WHERE review_id IN (SELECT request_id FROM reviews WHERE meta_expires_at <= ?)")
        .run(stamp);
      const reviews = this.db.prepare("DELETE FROM reviews WHERE meta_expires_at <= ?").run(stamp);
      return {
        payloadsPurged: changed(payloads),
        resultsPurged: changed(results),
        deliveriesDeleted: changed(deliveries),
        reviewsDeleted: changed(reviews),
      } satisfies ExpireResult;
    });
  }
}
