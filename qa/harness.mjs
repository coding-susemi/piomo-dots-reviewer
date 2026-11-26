// allow: SIZE_OK - the harness owns isolation (private temp root, env capture,
// live-root refusal), the ephemeral-port bridge with injected Clock/Sleep/
// TimerPort/Transport, and one place to close every artifact it created.
/**
 * Isolated QA harness for the PiOMO dots-reviewer extension.
 *
 * Isolation rules:
 * - the state directory is a fresh private directory inside `os.tmpdir()`;
 * - `TEMP`/`TMP` point at a private root created with the same ACL verifier the
 *   product uses, because the machine's shared `%TEMP%` grants Modify to a
 *   non-owner principal (the product refuses such a parent, correctly);
 * - `LIVEHOME`, `~/.omo-stable-500`, `~/.omo`, and `~/.somo` are refused in
 *   both slash spellings before anything is created.
 *
 * Determinism: the bridge receives a controllable `Clock`, an advancing
 * `Sleep`, manual `TimerPort`, and the test `Transport`; port is `0`.
 */
import { existsSync, mkdirSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

import { parseConfig } from "../dist/src/config.js";
import { runCli } from "../dist/src/cli.js";
import { createBridgeServer, readBridgeJson } from "../dist/src/server.js";
import { DEFAULT_SENSITIVE_FILES, privateState } from "../dist/src/windows-state.js";

export const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
export const EXTENSION_PATH = join(REPO_ROOT, "dist", "extension.js");
export const DEFAULT_PORT = 47399;
const QA_ROOT_NAME = "dots-reviewer-qa";

/** Real home directories, captured before the harness rewrites the env. */
function realHomes() {
  const homes = [];
  if (process.platform === "win32") {
    // A sandboxed shell can point USERPROFILE inside a live OmO home, so the
    // real profile comes from HOMEDRIVE+HOMEPATH first (same rule as config.ts).
    const drive = process.env.HOMEDRIVE;
    const profile = process.env.HOMEPATH;
    if (drive !== undefined && profile !== undefined) homes.push(resolve(`${drive}${profile}`));
  }
  homes.push(homedir());
  if (process.env.USERPROFILE !== undefined) homes.push(resolve(process.env.USERPROFILE));
  if (process.env.HOME !== undefined) homes.push(resolve(process.env.HOME));
  return [...new Set(homes.filter((value) => typeof value === "string" && value.length > 0))];
}

const REAL_HOMES = realHomes();

export class IsolatedPathRefused extends Error {
  constructor(message) {
    super(message);
    this.name = "IsolatedPathRefused";
    this.code = "ISOLATED_PATH_REFUSED";
  }
}

function comparablePath(value) {
  let current = resolve(value);
  const suffix = [];
  while (!existsSync(current)) {
    const parent = dirname(current);
    if (parent === current) break;
    suffix.unshift(basename(current));
    current = parent;
  }
  const real = suffix.length > 0 ? join(current, ...suffix) : current;
  const forward = real.replaceAll("\\", "/").replace(/\/+$/u, "");
  return process.platform === "win32" ? forward.toLowerCase() : forward;
}

function isUnder(candidate, root) {
  return candidate === root || candidate.startsWith(`${root}/`);
}

/** Live OmO homes this harness must never touch, as absolute paths. */
export function liveRoots() {
  const roots = [];
  for (const home of REAL_HOMES) {
    for (const name of [".omo-stable-500", ".omo", ".somo"]) roots.push(join(home, name));
  }
  const liveHome = process.env.LIVEHOME;
  if (typeof liveHome === "string" && liveHome.trim().length > 0) roots.push(resolve(liveHome));
  return [...new Set(roots)];
}

/**
 * Refuse anything that resolves under a live OmO home. Both separators and the
 * trailing-slash spelling collapse to the same comparable path, so a
 * `C:\Users\...\.omo-stable-500` request cannot slip through as forward slashes.
 */
export function assertIsolatedDir(directory, label = "directory") {
  if (typeof directory !== "string" || directory.trim().length === 0) {
    throw new IsolatedPathRefused(`invalid ${label}`);
  }
  if (!isAbsolute(directory)) {
    throw new IsolatedPathRefused(`${label} must be absolute: ${directory}`);
  }
  const candidate = comparablePath(directory);
  for (const root of liveRoots()) {
    if (isUnder(candidate, comparablePath(root))) {
      throw new IsolatedPathRefused(`live ${label} refused: ${directory} resolves under ${root}`);
    }
  }
  return resolve(directory);
}

/** The private temp root that becomes this process's `os.tmpdir()`. */
function createPrivateTempRoot() {
  const base = process.platform === "win32" ? process.env.LOCALAPPDATA : undefined;
  const parent = base !== undefined && base.trim().length > 0 ? join(base, QA_ROOT_NAME) : undefined;
  const root = parent === undefined ? join(tmpdir(), `${QA_ROOT_NAME}-${randomUUID()}`) : join(parent, randomUUID());
  assertIsolatedDir(root, "qa temp root");
  privateState(root, []);
  return root;
}

// One private temp root per test process: the SDK's jiti transform cache lives
// at `<tmpdir>/jiti` and is reused across extension loads, so the root must
// stay stable while scenarios come and go inside it. It is removed at exit.
let sharedTempRoot = null;
let sharedRootHooked = false;

function ensureSharedTempRoot(requested) {
  if (requested !== undefined) return privateState(assertIsolatedDir(requested, "qa temp root"), []);
  if (sharedTempRoot !== null) return sharedTempRoot;
  sharedTempRoot = createPrivateTempRoot();
  process.env.TEMP = sharedTempRoot;
  process.env.TMP = sharedTempRoot;
  if (!sharedRootHooked) {
    sharedRootHooked = true;
    process.once("exit", () => {
      try {
        rmSync(sharedTempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
        // Drop the container directory too when this run emptied it.
        rmdirSync(dirname(sharedTempRoot));
      } catch {
        // Exit-time cleanup must never mask the test result (ENOTEMPTY when a
        // crashed sibling run still owns a directory).
      }
    });
  }
  return sharedTempRoot;
}

function fakeClock(start = Date.now()) {
  let now = start;
  return {
    clock: { now: () => now },
    now: () => now,
    advance: (ms) => {
      now += ms;
    },
  };
}

/** Sleep advances the injected clock; nothing waits on the wall clock. */
function advancingSleep(clock) {
  return {
    sleep: async (ms) => {
      clock.advance(ms);
    },
  };
}

class ManualTimers {
  #next = 0;
  timeouts = new Map();
  intervals = new Map();

  setTimeout(_ms, handler) {
    this.#next += 1;
    this.timeouts.set(this.#next, handler);
    return this.#next;
  }

  clearTimeout(handle) {
    this.timeouts.delete(Number(handle));
  }

  setInterval(_ms, handler) {
    this.#next += 1;
    this.intervals.set(this.#next, handler);
    return this.#next;
  }

  clearInterval(handle) {
    this.intervals.delete(Number(handle));
  }

  fireTimeouts() {
    const pending = [...this.timeouts.entries()];
    this.timeouts.clear();
    for (const [, handler] of pending) handler();
  }

  fireIntervals() {
    for (const handler of [...this.intervals.values()]) handler();
  }

  get intervalCount() {
    return this.intervals.size;
  }
}

const CAPTURED_KEYS = [
  "TEMP",
  "TMP",
  "HOME",
  "USERPROFILE",
  "DOTS_REVIEWER_STATE_DIR",
  "OMO_CODING_AGENT_DIR",
  "SENPI_CODING_AGENT_DIR",
  "PI_CODING_AGENT_DIR",
  "OMO_CODING_AGENT_SESSION_DIR",
  "SENPI_CODING_AGENT_SESSION_DIR",
  "PI_CODING_AGENT_SESSION_DIR",
  "PI_OFFLINE",
  "DO_NOT_TRACK",
];

const SCRUBBED_KEY = /^(PI_SESSION_|PI_GOAL_|OMO_AGENT_TOOLKIT_|OMO_DAG_|OMO_HERDR_|SENPI_HOST_|PI_HOST_)/u;

function applyEnvironment(values) {
  for (const key of Object.keys(process.env)) {
    if (SCRUBBED_KEY.test(key)) delete process.env[key];
  }
  for (const [key, value] of Object.entries(values)) process.env[key] = value;
}

function restoreEnvironment(saved) {
  for (const [key, value] of saved) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

/**
 * Create the isolated directories and point the process at them. No bridge yet.
 */
export function createQaSandbox(options = {}) {
  const saved = new Map(CAPTURED_KEYS.map((key) => [key, process.env[key]]));
  const requestedRoot = options.root;
  const root = ensureSharedTempRoot(requestedRoot);
  process.env.TEMP = root;
  process.env.TMP = root;
  const sandboxTmp = tmpdir();
  if (comparablePath(sandboxTmp) !== comparablePath(root)) {
    throw new Error(`os.tmpdir() did not follow TEMP/TMP: ${sandboxTmp} != ${root}`);
  }

  const scenarioDir = requestedRoot === undefined ? join(sandboxTmp, `scenario-${randomUUID()}`) : sandboxTmp;
  if (requestedRoot === undefined) privateState(scenarioDir, []);
  const home = join(scenarioDir, "home");
  const agentDir = join(scenarioDir, "agent");
  const workDir = join(scenarioDir, "work");
  const sessionDir = join(scenarioDir, "sessions");
  const stateDir = join(scenarioDir, "state");
  for (const directory of [home, agentDir, workDir, sessionDir]) {
    mkdirSync(directory, { recursive: true });
  }
  // The state directory must be created by the product's own verifier: it is
  // the only creator that installs a protected (inheritance-off) DACL.
  privateState(stateDir, DEFAULT_SENSITIVE_FILES);

  applyEnvironment({
    TEMP: root,
    TMP: root,
    HOME: home,
    USERPROFILE: home,
    DOTS_REVIEWER_STATE_DIR: stateDir,
    OMO_CODING_AGENT_DIR: agentDir,
    SENPI_CODING_AGENT_DIR: agentDir,
    PI_CODING_AGENT_DIR: agentDir,
    OMO_CODING_AGENT_SESSION_DIR: sessionDir,
    SENPI_CODING_AGENT_SESSION_DIR: sessionDir,
    PI_CODING_AGENT_SESSION_DIR: sessionDir,
    PI_OFFLINE: "1",
    DO_NOT_TRACK: "1",
  });

  const config = parseConfig({
    port: 0,
    ...(options.maxChunkBytes === undefined ? {} : { maxChunkBytes: options.maxChunkBytes }),
    ...(options.keepaliveIntervalMs === undefined ? {} : { keepaliveIntervalMs: options.keepaliveIntervalMs }),
  });
  if (comparablePath(config.stateDir) !== comparablePath(stateDir)) {
    throw new Error("parseConfig did not honor DOTS_REVIEWER_STATE_DIR");
  }

  let cleaned = false;
  const sandbox = {
    root,
    scenarioDir,
    tmp: sandboxTmp,
    home,
    agentDir,
    workDir,
    sessionDir,
    stateDir: config.stateDir,
    config,
    clock: fakeClock(),
    timers: new ManualTimers(),
    writeFile(name, content) {
      const path = join(workDir, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, content, "utf8");
      return path;
    },
    async cleanup(extra) {
      if (cleaned) return sandbox.cleanupReport;
      cleaned = true;
      try {
        await extra?.();
      } finally {
        restoreEnvironment(saved);
        // The SDK writes its retry-fallback debug log asynchronously into the
        // agent dir; wait for its own settled signal before deleting, so a late
        // writer never races the removal.
        try {
          const { settledFallbackLoggers } = await import(
            "file:///C:/Users/USER/.bun/install/global/node_modules/@code-yeongyu/senpi/dist/core/retry-fallback/log.js"
          );
          await Promise.race([
            settledFallbackLoggers(),
            new Promise((done) => setTimeout(done, 5_000)),
          ]);
        } catch {
          // The SDK is not loadable in this environment; there is no log to drain.
        }
        await new Promise((done) => setImmediate(done));
        rmSync(scenarioDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 20 });
        sandbox.cleanupReport = {
          root: scenarioDir,
          removed: !existsSync(scenarioDir),
          stateDirRemoved: !existsSync(stateDir),
        };
        if (!sandbox.cleanupReport.removed) throw new Error(`qa scenario directory was not removed: ${scenarioDir}`);
      }
      return sandbox.cleanupReport;
    },
  };
  sandbox.sleep = advancingSleep(sandbox.clock);
  return sandbox;
}

class CountingReviewService {
  counters = { createTurn: 0, getPayload: 0, submit: 0, cancel: 0, cancelReasons: [] };
  #waiters = new Set();

  instrument(reviews) {
    const counters = this.counters;
    const original = {
      createTurn: reviews.createTurn.bind(reviews),
      getPayload: reviews.getPayload.bind(reviews),
      submit: reviews.submit.bind(reviews),
      cancel: reviews.cancel.bind(reviews),
    };
    reviews.createTurn = (body) => {
      counters.createTurn += 1;
      return original.createTurn(body);
    };
    reviews.getPayload = (args) => {
      counters.getPayload += 1;
      return original.getPayload(args);
    };
    reviews.submit = (args) => {
      counters.submit += 1;
      return original.submit(args);
    };
    reviews.cancel = (requestId, reason) => {
      counters.cancel += 1;
      counters.cancelReasons.push(reason);
      const outcome = original.cancel(requestId, reason);
      this.#notify();
      return outcome;
    };
    return reviews;
  }

  waitForCancel(deadlineMs = 15_000) {
    if (this.counters.cancel > 0) return Promise.resolve();
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(() => {
        this.#waiters.delete(check);
        reject(new Error("timed out waiting for a bridge cancel"));
      }, deadlineMs);
      const check = () => {
        clearTimeout(timer);
        this.#waiters.delete(check);
        resolvePromise();
      };
      this.#waiters.add(check);
    });
  }

  #notify() {
    for (const waiter of [...this.#waiters]) waiter();
  }
}

/**
 * Start the bridge on an ephemeral port with the QA test `Transport`.
 *
 * `production: true` omits the injected transport on purpose so the assertion
 * about `https://127.0.0.1` runs against the real SSRF-safe path.
 */
export async function startQaBridge(sandbox, options = {}) {
  if (!options.production && typeof options.transport !== "object") {
    throw new Error("startQaBridge requires the loopback test Transport (or production: true)");
  }
  const service = new CountingReviewService();
  const server = createBridgeServer({
    config: sandbox.config,
    clock: sandbox.clock.clock,
    sleep: sandbox.sleep,
    timer: sandbox.timers,
    pid: process.pid,
    ...(options.production ? {} : { transport: options.transport }),
  });
  service.instrument(server.reviews);
  const address = await server.listen(0);
  if (address.port === DEFAULT_PORT) throw new Error(`the QA bridge must not use the production port ${DEFAULT_PORT}`);
  if (address.port <= 0) throw new Error("the QA bridge did not bind an ephemeral port");

  const info = readBridgeJson(sandbox.stateDir);
  if (info === null || info.port !== address.port) {
    throw new Error("bridge.json does not advertise the bound ephemeral port");
  }
  const insideTmp = isUnder(comparablePath(sandbox.stateDir), comparablePath(tmpdir()));
  if (!insideTmp) throw new Error(`stateDir is not inside os.tmpdir(): ${sandbox.stateDir}`);

  const origin = `http://127.0.0.1:${address.port}`;
  const bridge = {
    ...sandbox,
    server,
    store: server.store,
    events: server.events,
    reviews: server.reviews,
    counters: service.counters,
    service,
    address,
    origin,
    port: address.port,
    bridgeJson: info,
    mcpSecret: server.getMcpSecret(),
    mcpPath: `/mcp-${server.getMcpSecret()}`,
    mcpUrl: `${origin}/mcp-${server.getMcpSecret()}`,
    stateDirInsideTmpdir: insideTmp,
    async pair(window = "5m") {
      const lines = [];
      await runCli(["pair", "--window", window, "--state-dir", sandbox.stateDir], {
        stdout: (line) => lines.push(line),
        stderr: (line) => lines.push(line),
      });
      const text = lines.join("\n");
      if (text.includes(server.getMcpSecret())) throw new Error("cli pair leaked the MCP secret");
      const parsed = JSON.parse(lines.at(-1) ?? "{}");
      return { parsed, text };
    },
    async status() {
      const lines = [];
      await runCli(["status", "--state-dir", sandbox.stateDir], {
        stdout: (line) => lines.push(line),
        stderr: (line) => lines.push(line),
      });
      return JSON.parse(lines.at(-1) ?? "{}");
    },
    async cancelReview(requestId) {
      const lines = [];
      await runCli(["cancel", "--request-id", requestId, "--state-dir", sandbox.stateDir], {
        stdout: (line) => lines.push(line),
        stderr: (line) => lines.push(line),
      });
      return JSON.parse(lines.at(-1) ?? "{}");
    },
    waitForCancel: (deadlineMs) => service.waitForCancel(deadlineMs),
    async close() {
      await server.close();
    },
  };
  return bridge;
}

/** Sandbox + ephemeral bridge in one call. */
export async function createQaHarness(options = {}) {
  const sandbox = createQaSandbox(options);
  try {
    const bridge = await startQaBridge(sandbox, options);
    return bridge;
  } catch (error) {
    await sandbox.cleanup();
    throw error;
  }
}

/** Read the durable row for one review without going through the HTTP surface. */
export function reviewRow(store, requestId) {
  return store.review(requestId);
}


