// allow: SIZE_OK - Todo 2 pins the store, lock, retention, and POSIX mode
// coverage into test/store.test.ts; the shared setup keeps one temp root.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync, readdirSync, readFileSync, rmdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { Problem } from "../src/contracts.js";
import type { Clock, Sleep, TimerHandle, TimerPort } from "../src/contracts.js";
import { acquireBridgeLock, Store, updateBridgeLockPort } from "../src/store.js";
import type { BridgeLockOptions, ReviewSeed } from "../src/store.js";
import { enforcePrivateDatabase, privateState } from "../src/windows-state.js";

const TEST_ROOT = fileURLToPath(new URL("../../.test-tmp", import.meta.url));
const roots: string[] = [];
let cleaned = false;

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

function newRoot(): string {
  const root = join(TEST_ROOT, `store-${randomUUID()}`);
  roots.push(root);
  return root;
}

function stateDir(): string {
  return join(newRoot(), "state");
}

interface FakeClock {
  readonly clock: Clock;
  advance(ms: number): void;
}

function fakeClock(start = 1_700_000_000_000): FakeClock {
  let now = start;
  return {
    clock: { now: () => now },
    advance(ms: number): void {
      now += ms;
    },
  };
}

function recordingSleep(): { readonly sleep: Sleep; readonly delays: number[] } {
  const delays: number[] = [];
  return {
    delays,
    sleep: {
      sleep: async (ms: number): Promise<void> => {
        delays.push(ms);
      },
    },
  };
}

class ManualIntervalTimers implements TimerPort {
  #next = 0;
  readonly intervals = new Map<number, { readonly delay: number; readonly handler: () => void }>();

  setTimeout(_ms: number, _handler: () => void): TimerHandle {
    throw new Error("the store must only arm an interval");
  }

  clearTimeout(_handle: TimerHandle): void {}

  setInterval(delay: number, handler: () => void): TimerHandle {
    this.#next += 1;
    this.intervals.set(this.#next, { delay, handler });
    return this.#next;
  }

  clearInterval(handle: TimerHandle): void {
    this.intervals.delete(Number(handle));
  }

  fire(): void {
    for (const entry of [...this.intervals.values()]) entry.handler();
  }

  get count(): number {
    return this.intervals.size;
  }

  get delays(): readonly number[] {
    return [...this.intervals.values()].map((entry) => entry.delay);
  }
}

function expectProblem(run: () => unknown, status: number, code: string): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.status, status);
    assert.equal(error.code, code);
    return true;
  });
}

function reviewSeed(overrides: Partial<ReviewSeed> = {}): ReviewSeed {
  return {
    requestId: randomUUID(),
    chainRootId: randomUUID(),
    turnIndex: 0,
    nonce: randomUUID().replaceAll("-", ""),
    payloadSha256: "a".repeat(64),
    payloadJson: '{"system":"sys","messages":[]}',
    observedPaths: ["src/a.ts"],
    requireCitations: true,
    ...overrides,
  };
}

function lockToken(path: string): unknown {
  const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
  return parsed !== null && typeof parsed === "object" ? Reflect.get(parsed, "token") : undefined;
}

test("compiled sibling suites are present so a vanished file cannot pass green", () => {
  const compiledDir = dirname(fileURLToPath(import.meta.url));
  for (const name of ["contracts.test.js", "store.test.js", "windows-acl.test.js"]) {
    assert.equal(existsSync(join(compiledDir, name)), true, `${name} missing from ${compiledDir}`);
  }
});

test("store pins the ACL database schema and DELETE journal mode", () => {
  const directory = stateDir();
  const store = new Store(directory, { clock: fakeClock().clock });
  const db = new DatabaseSync(join(directory, "probe.sqlite"), { readOnly: true });
  try {
    const names = (table: string): unknown[] => db.prepare("SELECT name FROM pragma_table_info(?)").all(table).map((row) => row["name"]);
    assert.deepEqual(names("subscriptions"), [
      "id",
      "run_id",
      "owner",
      "url",
      "secret",
      "state",
      "generation",
      "verification_deadline",
      "expires_at",
      "created_at",
      "updated_at",
    ]);
    assert.deepEqual(names("reviews"), [
      "request_id",
      "chain_root_id",
      "parent_request_id",
      "turn_index",
      "nonce",
      "payload_sha256",
      "payload_json",
      "observed_paths_json",
      "fetched_parts_json",
      "fetched_turn",
      "require_citations",
      "status",
      "result_json",
      "created_at",
      "expires_at",
      "meta_expires_at",
    ]);
    assert.deepEqual(names("deliveries"), [
      "event_id",
      "review_id",
      "attempt",
      "status",
      "claimed_generation",
      "started_at",
      "finished_at",
      "response_status",
    ]);
    assert.deepEqual(names("bridge_meta"), ["key", "value", "updated_at"]);

    const deliveryKeys = db
      .prepare("SELECT name FROM pragma_table_info(?) WHERE pk > 0 ORDER BY pk")
      .all("deliveries")
      .map((row) => row["name"]);
    assert.deepEqual(deliveryKeys, ["event_id", "attempt"]);

    const indexes = db.prepare("SELECT name FROM pragma_index_list(?) WHERE \"unique\" = 1").all("subscriptions");
    assert.ok(indexes.length >= 1);
    const uniqueColumns = indexes.map((index) =>
      db
        .prepare("SELECT name FROM pragma_index_info(?) ORDER BY seqno")
        .all(String(index["name"]))
        .map((row) => row["name"]),
    );
    assert.ok(
      uniqueColumns.some((columns) => columns.length === 2 && columns[0] === "run_id" && columns[1] === "url"),
      `missing UNIQUE(run_id, url): ${JSON.stringify(uniqueColumns)}`,
    );

    const journal = db.prepare("PRAGMA journal_mode").get();
    assert.equal(journal?.["journal_mode"], "delete");
  } finally {
    db.close();
    store.close();
  }
});

test("mcpSecret is created once, survives reopen, and changes only on rotation", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const first = new Store(directory, { clock: clock.clock });
  const original = first.getMcpSecret();
  assert.match(original, /^[0-9a-f]{64}$/u);
  first.close();

  const second = new Store(directory, { clock: clock.clock });
  assert.equal(second.getMcpSecret(), original);
  const rotated = second.rotateMcpSecret();
  assert.match(rotated, /^[0-9a-f]{64}$/u);
  assert.notEqual(rotated, original);
  second.close();

  const third = new Store(directory, { clock: clock.clock });
  assert.equal(third.getMcpSecret(), rotated);
  third.close();
});

test("persists review parts, final result, and mcpSecret across a restart", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const store = new Store(directory, { clock: clock.clock });
  const secret = store.getMcpSecret();
  const seed = reviewSeed();
  const created = store.createReview(seed);
  assert.equal(created.status, "queued");
  assert.deepEqual(created.fetchedParts, { turn: 0, parts: [] });

  const fetched = store.recordFetchedParts(seed.requestId, { turn: 0, parts: [1, 2] });
  assert.deepEqual(fetched.fetchedParts, { turn: 0, parts: [1, 2] });
  store.setReviewStatus(seed.requestId, "awaiting_review");
  const finalized = store.finalizeReview(seed.requestId, '{"verdict":"OKAY"}');
  assert.equal(finalized.status, "completed");
  store.close();

  const reopened = new Store(directory, { clock: clock.clock });
  try {
    assert.equal(reopened.getMcpSecret(), secret);
    const review = reopened.review(seed.requestId);
    assert.equal(review.status, "completed");
    assert.equal(review.resultJson, '{"verdict":"OKAY"}');
    assert.deepEqual(review.fetchedParts, { turn: 0, parts: [1, 2] });
    assert.deepEqual(review.observedPaths, seed.observedPaths);
  } finally {
    reopened.close();
  }
});

test("reconcileOnStartup interrupts every non-terminal in-progress row from before boot", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const store = new Store(directory, { clock: clock.clock });
  try {
    const awaiting = store.createReview(reviewSeed({ status: "awaiting_review" }));
    const queued = store.createReview(reviewSeed({ status: "queued" }));
    const toolUse = store.createReview(reviewSeed({ status: "tool_use" }));
    const completed = store.createReview(reviewSeed({ status: "completed" }));
    const bootTime = clock.clock.now();
    assert.equal(store.reconcileOnStartup(bootTime), 3);
    assert.equal(store.review(awaiting.requestId).status, "interrupted");
    assert.equal(store.review(queued.requestId).status, "interrupted");
    assert.equal(store.review(toolUse.requestId).status, "interrupted");
    assert.equal(store.review(completed.requestId).status, "completed");

    clock.advance(10);
    const afterBoot = store.createReview(reviewSeed({ status: "awaiting_review" }));
    assert.equal(store.reconcileOnStartup(bootTime), 0);
    assert.equal(store.review(afterBoot.requestId).status, "awaiting_review");
  } finally {
    store.close();
  }
});

test("expire purges raw JSON at 24h and deletes metadata at 7d", () => {
  const directory = stateDir();
  const clock = fakeClock();
  let store = new Store(directory, { clock: clock.clock });
  const seed = reviewSeed();
  try {
    store.createReview(seed);
    store.beginAttempt("event-1", seed.requestId, 1, 3);
    store.finishAttempt("event-1", 1, { status: "delivered", responseStatus: 200 });
    store.finalizeReview(seed.requestId, '{"verdict":"REJECT"}');
  } finally {
    store.close();
  }

  clock.advance(25 * 60 * 60 * 1000);
  store = new Store(directory, { clock: clock.clock });
  try {
    const afterRaw = store.review(seed.requestId);
    assert.equal(afterRaw.payloadJson, null);
    assert.equal(afterRaw.resultJson, null);
    assert.equal(afterRaw.status, "completed");
    assert.equal(store.deliveryAttempts("event-1").length, 1);
    assert.deepEqual(store.expire(clock.clock.now()), {
      payloadsPurged: 0,
      resultsPurged: 0,
      deliveriesDeleted: 0,
      reviewsDeleted: 0,
    });
  } finally {
    store.close();
  }

  clock.advance(7 * 24 * 60 * 60 * 1000);
  store = new Store(directory, { clock: clock.clock });
  try {
    assert.equal(store.reviewsByStatus("completed").length, 0);
    assert.equal(store.deliveryAttempts("event-1").length, 0);
    expectProblem(() => store.review(seed.requestId), 404, "unknown_review");
  } finally {
    store.close();
  }
});

test("a running store purges raw and metadata retention through the injected timer", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const timers = new ManualIntervalTimers();
  const store = new Store(directory, {
    clock: clock.clock,
    timer: timers,
    rawRetentionMs: 86_400_000,
    metaRetentionMs: 604_800_000,
  });
  try {
    const seed = reviewSeed();
    store.createReview(seed);
    store.beginAttempt("event-sweep", seed.requestId, 1, 1);
    store.finishAttempt("event-sweep", 1, { status: "delivered", responseStatus: 200 });
    store.finalizeReview(seed.requestId, '{"verdict":"OKAY"}');
    assert.equal(timers.count, 1, "the store must arm exactly one retention interval");
    assert.deepEqual(timers.delays, [3_600_000], "the sweep interval is capped at one hour");

    clock.advance(25 * 60 * 60 * 1000);
    timers.fire();
    const afterRaw = store.review(seed.requestId);
    assert.equal(afterRaw.payloadJson, null, "raw payload must be purged while the store stays open");
    assert.equal(afterRaw.resultJson, null, "raw result must be purged while the store stays open");
    assert.equal(store.deliveryAttempts("event-sweep").length, 1, "metadata survives the raw window");

    clock.advance(7 * 24 * 60 * 60 * 1000);
    timers.fire();
    expectProblem(() => store.review(seed.requestId), 404, "unknown_review");
    assert.equal(store.deliveryAttempts("event-sweep").length, 0);
  } finally {
    store.close();
  }
  assert.equal(timers.count, 0, "close must clear the retention interval");
});

test("expire runs before review writes so retention holds without the sweep", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const store = new Store(directory, { clock: clock.clock });
  try {
    const old = store.createReview(reviewSeed());
    store.finalizeReview(old.requestId, '{"verdict":"REJECT"}');
    clock.advance(25 * 60 * 60 * 1000);

    const fresh = store.createReview(reviewSeed());
    assert.equal(store.review(old.requestId).payloadJson, null, "createReview must purge the expired payload first");
    assert.equal(store.review(old.requestId).resultJson, null, "createReview must purge the expired result first");
    assert.notEqual(fresh.payloadJson, null);

    clock.advance(7 * 24 * 60 * 60 * 1000);
    store.createReview(reviewSeed());
    expectProblem(() => store.review(old.requestId), 404, "unknown_review");
  } finally {
    store.close();
  }
});

test("a fresh live-pid lock is never reclaimed inside the grace window", async () => {
  const directory = stateDir();
  privateState(directory);
  const clock = fakeClock();
  const lockPath = join(directory, "bridge.lock");
  const owner = { pid: 431_001, port: 6000, token: "e".repeat(64) };
  writeFileSync(lockPath, JSON.stringify(owner));
  utimesSync(lockPath, new Date(clock.clock.now()), new Date(clock.clock.now()));
  const recorder = recordingSleep();
  let probes = 0;
  await assert.rejects(
    acquireBridgeLock(
      directory,
      { pid: process.pid, port: 6001, token: "f".repeat(64) },
      {
        sleep: recorder.sleep,
        clock: clock.clock,
        graceMs: 5_000,
        maxAttempts: 3,
        pidAlive: () => true,
        probeHealth: async () => {
          probes += 1;
          return false;
        },
      },
    ),
    (error: unknown) => {
      assert.ok(error instanceof Problem);
      assert.equal(error.status, 409);
      assert.equal(error.code, "bridge_lock_contended");
      return true;
    },
  );
  assert.equal(probes, 3, "a live owner must be re-probed instead of stolen");
  assert.deepEqual(recorder.delays, [25, 25, 25]);
  assert.deepEqual(JSON.parse(readFileSync(lockPath, "utf8")), owner, "the live lock must stay byte-identical");
  assert.equal(readdirSync(directory).filter((name) => name.startsWith("bridge.lock.stale.")).length, 0);
});

test("a live pid whose lock outlived the grace window is reclaimed", async () => {
  const directory = stateDir();
  privateState(directory);
  const clock = fakeClock();
  const lockPath = join(directory, "bridge.lock");
  const stale = { pid: 431_002, port: 6002, token: "a".repeat(64) };
  writeFileSync(lockPath, JSON.stringify(stale));
  utimesSync(lockPath, new Date(clock.clock.now() - 6_000), new Date(clock.clock.now() - 6_000));
  const token = "b".repeat(64);
  const result = await acquireBridgeLock(
    directory,
    { pid: process.pid, port: 6003, token },
    {
      sleep: recordingSleep().sleep,
      clock: clock.clock,
      graceMs: 5_000,
      pidAlive: () => true,
      probeHealth: async () => false,
    },
  );
  assert.equal(result.kind, "acquired");
  assert.equal(JSON.parse(readFileSync(lockPath, "utf8")).token, token);
  assert.equal(readdirSync(directory).filter((name) => name.startsWith("bridge.lock.stale.")).length, 1);
});

test("updateBridgeLockPort publishes the actual bound port and refuses a foreign token", async () => {
  const directory = stateDir();
  privateState(directory);
  const token = "a".repeat(64);
  const acquired = await acquireBridgeLock(
    directory,
    { pid: process.pid, port: 0, token },
    { sleep: recordingSleep().sleep, probeHealth: async () => false },
  );
  assert.equal(acquired.kind, "acquired");

  const updated = updateBridgeLockPort(directory, token, 51_234);
  assert.deepEqual(updated, { pid: process.pid, port: 51_234, token });
  assert.deepEqual(JSON.parse(readFileSync(join(directory, "bridge.lock"), "utf8")), updated);

  expectProblem(() => updateBridgeLockPort(directory, "b".repeat(64), 51_235), 409, "bridge_lock_lost");
  assert.equal(JSON.parse(readFileSync(join(directory, "bridge.lock"), "utf8")).port, 51_234);
  expectProblem(() => updateBridgeLockPort(directory, token, 0), 400, "invalid_port");
});

test("enforcePrivateDatabase chmods the database and sidecars to 0600 on POSIX", () => {
  const directory = stateDir();
  const database = join(directory, "probe.sqlite");
  const journal = `${database}-journal`;
  const wal = `${database}-wal`;
  const modes = new Map<string, number>([
    [database, 0o644],
    [journal, 0o600],
    [wal, 0o666],
  ]);
  const chmods: Array<readonly [string, number]> = [];
  const ops = {
    lstat: (path: string) => {
      const mode = modes.get(path);
      if (mode === undefined) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
      return { mode, nlink: 1, isFile: () => true, isSymbolicLink: () => false };
    },
    chmod: (path: string, mode: number) => {
      chmods.push([path, mode]);
      modes.set(path, mode);
    },
  };
  enforcePrivateDatabase(directory, "probe.sqlite", { platform: "linux", ops });
  assert.deepEqual(chmods, [
    [database, 0o600],
    [wal, 0o600],
  ]);
  assert.equal(modes.get(database), 0o600);
  assert.equal(modes.get(journal), 0o600);
  assert.equal(modes.get(wal), 0o600);
});

test("enforcePrivateDatabase fails closed when POSIX permissions stay unsafe", () => {
  const directory = stateDir();
  const worldReadable = {
    lstat: () => ({ mode: 0o644, nlink: 1, isFile: () => true, isSymbolicLink: () => false }),
    chmod: () => undefined,
  };
  expectProblem(
    () => enforcePrivateDatabase(directory, "probe.sqlite", { platform: "linux", ops: worldReadable }),
    503,
    "unsafe_state_permissions",
  );
  const linked = {
    lstat: () => ({ mode: 0o600, nlink: 1, isFile: () => true, isSymbolicLink: () => true }),
    chmod: () => undefined,
  };
  expectProblem(
    () => enforcePrivateDatabase(directory, "probe.sqlite", { platform: "linux", ops: linked }),
    503,
    "state_symlink",
  );
  const hardlinked = {
    lstat: () => ({ mode: 0o600, nlink: 2, isFile: () => true, isSymbolicLink: () => false }),
    chmod: () => undefined,
  };
  expectProblem(
    () => enforcePrivateDatabase(directory, "probe.sqlite", { platform: "linux", ops: hardlinked }),
    503,
    "state_hardlink",
  );
});

test("enforcePrivateDatabase is a documented no-op on Windows", () => {
  let calls = 0;
  const ops = {
    lstat: () => {
      calls += 1;
      throw new Error("the Windows branch must not touch POSIX modes");
    },
    chmod: () => {
      calls += 1;
    },
  };
  enforcePrivateDatabase(stateDir(), "probe.sqlite", { platform: "win32", ops });
  assert.equal(calls, 0);
});

test("beginAttempt allows sequential attempts but rejects concurrent in_flight claims", () => {
  const directory = stateDir();
  const clock = fakeClock();
  const writer = new Store(directory, { clock: clock.clock });
  const reader = new Store(directory, { clock: clock.clock });
  try {
    const seed = reviewSeed();
    writer.createReview(seed);
    const first = writer.beginAttempt("event-1", seed.requestId, 1, 9);
    assert.equal(first.status, "in_flight");
    expectProblem(() => reader.beginAttempt("event-1", seed.requestId, 2, 9), 409, "delivery_in_flight");
    expectProblem(() => writer.beginAttempt("event-1", seed.requestId, 1, 9), 409, "delivery_in_flight");

    writer.finishAttempt("event-1", 1, { status: "failed", responseStatus: 500 });
    expectProblem(() => writer.beginAttempt("event-1", seed.requestId, 1, 9), 409, "attempt_already_recorded");

    const second = reader.beginAttempt("event-1", seed.requestId, 2, 9);
    assert.equal(second.attempt, 2);
    reader.finishAttempt("event-1", 2, { status: "delivered", responseStatus: 200 });
    const third = writer.beginAttempt("event-1", seed.requestId, 3, 9);
    assert.equal(third.attempt, 3);
    assert.equal(writer.beginAttempt("event-2", seed.requestId, 1, 9).status, "in_flight");
    assert.deepEqual(writer.deliveryAttempts("event-1").map((row) => row.attempt), [1, 2, 3]);
  } finally {
    writer.close();
    reader.close();
  }
});

test("refreshBefore keeps queued reviews and advances generation and expiry", () => {
  const directory = stateDir();
  const clock = fakeClock(10_000);
  const store = new Store(directory, { clock: clock.clock });
  try {
    const seed = {
      id: randomUUID(),
      runId: "run-1",
      owner: "owner-1",
      url: "https://example.test/hook",
      secret: "s".repeat(32),
      expiresAt: clock.clock.now() + 60_000,
    };
    const first = store.refreshBefore(seed);
    assert.equal(first.generation, 1);
    const queued = store.createReview(reviewSeed({ status: "queued" }));

    clock.advance(1000);
    const refreshed = store.refreshBefore({ ...seed, expiresAt: clock.clock.now() + 120_000 });
    assert.equal(refreshed.id, seed.id);
    assert.equal(refreshed.generation, 2);
    assert.ok(refreshed.expiresAt > first.expiresAt);
    assert.equal(store.review(queued.requestId).status, "queued");

    const again = store.refreshBefore({ ...seed, id: randomUUID(), expiresAt: clock.clock.now() + 180_000 });
    assert.equal(again.id, seed.id);
    assert.equal(again.generation, 3);
    assert.equal(store.review(queued.requestId).status, "queued");
    const row = store.subscription(seed.runId, seed.url);
    assert.ok(row !== undefined);
    assert.equal(row.generation, 3);

    expectProblem(
      () => store.refreshBefore({ ...seed, secret: "x".repeat(32) }),
      409,
      "subscription_replacement_requires_unsubscribe",
    );
  } finally {
    store.close();
  }
});

test("acquireBridgeLock publishes its own token and reclaims a stale lock", async () => {
  const directory = stateDir();
  privateState(directory);
  const stale = { pid: 424242, port: 5010, token: "a".repeat(64) };
  writeFileSync(join(directory, "bridge.lock"), JSON.stringify(stale));
  const recorder = recordingSleep();
  const probes: string[] = [];
  const options: BridgeLockOptions = {
    sleep: recorder.sleep,
    pidAlive: () => false,
    probeHealth: async (probe) => {
      probes.push(probe.token);
      return false;
    },
  };
  const candidate = { pid: process.pid, port: 5011, token: "b".repeat(64) };
  const result = await acquireBridgeLock(directory, candidate, options);
  assert.equal(result.kind, "acquired");
  assert.equal(result.lock.token, candidate.token);
  assert.deepEqual(probes, [stale.token]);
  assert.equal(lockToken(join(directory, "bridge.lock")), candidate.token);
  const staleFiles = readdirSync(directory).filter((name) => name.startsWith("bridge.lock.stale."));
  assert.equal(staleFiles.length, 1);
  assert.equal(recorder.delays.length, 0);
});

test("acquireBridgeLock reports a healthy existing daemon without touching its lock", async () => {
  const directory = stateDir();
  privateState(directory);
  const existing = { pid: 424243, port: 5012, token: "c".repeat(64) };
  const lockPath = join(directory, "bridge.lock");
  writeFileSync(lockPath, JSON.stringify(existing));
  const recorder = recordingSleep();
  let probed: unknown;
  const result = await acquireBridgeLock(
    directory,
    { pid: process.pid, port: 5013, token: "d".repeat(64) },
    {
      sleep: recorder.sleep,
      probeHealth: async (probe) => {
        probed = probe;
        return true;
      },
    },
  );
  assert.equal(result.kind, "existing");
  assert.equal(result.lock.token, existing.token);
  assert.deepEqual(probed, { port: existing.port, token: existing.token });
  assert.equal(lockToken(lockPath), existing.token);
  assert.equal(recorder.delays.length, 0);
});

test("two concurrent reclaimers over a stale lock yield exactly one winner", async () => {
  const directory = stateDir();
  privateState(directory);
  const staleToken = "a".repeat(64);
  writeFileSync(join(directory, "bridge.lock"), JSON.stringify({ pid: 424244, port: 5014, token: staleToken }));

  let firstWave = 0;
  let release = (): void => {
    throw new Error("barrier not armed");
  };
  const barrier = new Promise<void>((resolveBarrier) => {
    release = resolveBarrier;
  });
  const probes: string[] = [];
  const options: BridgeLockOptions = {
    sleep: recordingSleep().sleep,
    pidAlive: () => false,
    probeHealth: async (probe) => {
      probes.push(probe.token);
      if (probe.token === staleToken) {
        firstWave += 1;
        if (firstWave === 2) release();
        await barrier;
        return false;
      }
      return true;
    },
  };
  const results = await Promise.all([
    acquireBridgeLock(directory, { pid: process.pid, port: 5020, token: "b".repeat(64) }, options),
    acquireBridgeLock(directory, { pid: process.pid, port: 5021, token: "c".repeat(64) }, options),
  ]);
  const acquired = results.filter((result) => result.kind === "acquired");
  const existing = results.filter((result) => result.kind === "existing");
  assert.equal(acquired.length, 1);
  assert.equal(existing.length, 1);
  const winner = acquired[0];
  assert.ok(winner !== undefined && winner.kind === "acquired");
  assert.equal(lockToken(join(directory, "bridge.lock")), winner.lock.token);
  assert.ok(probes.filter((token) => token === staleToken).length >= 2);
});

test("store rejects malformed boundary input with Problem(400)", () => {
  const store = new Store(stateDir(), { clock: fakeClock().clock });
  try {
    expectProblem(() => store.createReview(reviewSeed({ turnIndex: -1 })), 400, "invalid_turn_index");
    expectProblem(() => store.createReview(reviewSeed({ payloadSha256: "zz" })), 400, "invalid_payload_sha256");
    expectProblem(() => store.createReview(reviewSeed({ nonce: "" })), 400, "invalid_nonce");
    expectProblem(() => store.createReview(reviewSeed({ fetchedParts: { turn: -1, parts: [] } })), 400, "invalid_fetched_parts");

    const seed = reviewSeed();
    const created = store.createReview(seed);
    expectProblem(() => store.createReview(seed), 409, "review_exists");
    expectProblem(() => store.beginAttempt("event", created.requestId, 0, 1), 400, "invalid_attempt");
    expectProblem(() => store.beginAttempt("event", created.requestId, 4, 1), 400, "invalid_attempt");
    expectProblem(() => store.expire(Number.NaN), 400, "invalid_now");
    expectProblem(() => store.reconcileOnStartup(-1), 400, "invalid_now");
    expectProblem(
      () => store.refreshBefore({ id: "", runId: "r", owner: "o", url: "u", secret: "s", expiresAt: 1 }),
      400,
      "invalid_subscription_id",
    );
  } finally {
    store.close();
  }
});
