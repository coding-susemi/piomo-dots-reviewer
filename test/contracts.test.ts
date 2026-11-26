import assert from "node:assert/strict";
import { existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { DEFAULT_SENSITIVE_FILES, privateState } from "../src/windows-state.js";
import { defaultStateDir, parseConfig } from "../src/config.js";
import type { ConfigEnvironment } from "../src/config.js";
import { MCP_PROTOCOL_VERSION, Problem, READ_ONLY_TOOL_ALLOWLIST, REVIEW_CHANNEL } from "../src/contracts.js";

const FAKE_ENV: ConfigEnvironment = {
  USERPROFILE: "C:/Users/USER",
  HOME: "/home/user",
  LOCALAPPDATA: "C:/Users/USER/AppData/Local",
};

function expectProblem(run: () => unknown, status: number, code?: string): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.status, status);
    if (code !== undefined) assert.equal(error.code, code);
    return true;
  });
}

test("contracts pin the MCP revision, channel, and read-only allowlist", () => {
  assert.equal(MCP_PROTOCOL_VERSION, "2026-07-28");
  assert.equal(REVIEW_CHANNEL, "dots-reviewer");
  assert.deepEqual(
    [...READ_ONLY_TOOL_ALLOWLIST],
    ["read", "grep", "find", "ls", "lsp_diagnostics", "lsp_goto_definition", "lsp_find_references", "lsp_symbols"],
  );
  for (const tool of ["bash", "edit", "write"]) {
    assert.equal(READ_ONLY_TOOL_ALLOWLIST.has(tool), false);
  }
});

test("Problem carries HTTP status and machine code", () => {
  const problem = new Problem(400, "invalid_config", "bad config");
  assert.ok(problem instanceof Error);
  assert.equal(problem.name, "Problem");
  assert.equal(problem.status, 400);
  assert.equal(problem.code, "invalid_config");
  assert.equal(problem.message, "bad config");
  assert.equal(new Problem(400, "invalid_config").message, "invalid_config");
});

test("parseConfig({}) resolves the loopback and retention defaults", () => {
  const config = parseConfig({});
  assert.equal(config.host, "127.0.0.1");
  assert.equal(config.port, 47399);
  assert.equal(config.auth.mode, "secret_path");
  assert.equal(config.tunnel.mode, "ngrok");
  assert.equal(config.maxInFlight, 1);
  assert.equal(config.maxToolTurns, 4);
  assert.equal(config.maxToolCallsPerTurn, 8);
  assert.equal(config.maxChunkBytes, 32768);
  assert.equal(config.maxRequestBytes, 1048576);
  assert.equal(config.keepaliveIntervalMs, 15000);
  assert.equal(config.maxReviewsPerHour, 30);
  assert.equal(config.reviewTimeoutMs, 600000);
  assert.equal(config.rawRetentionMs, 86400000);
  assert.equal(config.metaRetentionMs, 604800000);
  assert.ok(isAbsolute(config.stateDir), `stateDir must be absolute: ${config.stateDir}`);
  assert.equal(basename(config.stateDir), process.platform === "win32" ? "dots-reviewer" : ".dots-reviewer");
});

test("defaultStateDir prefers DOTS_REVIEWER_STATE_DIR", () => {
  const dir = join(tmpdir(), `dots-reviewer-env-default-${process.pid}`);
  const config = parseConfig({}, { ...FAKE_ENV, DOTS_REVIEWER_STATE_DIR: dir.replaceAll("\\", "/") });
  assert.equal(config.stateDir, resolve(dir));
  assert.equal(defaultStateDir({ ...FAKE_ENV, DOTS_REVIEWER_STATE_DIR: dir }), resolve(dir));
});

test("defaultStateDir falls back to the OS default location", () => {
  const resolved = defaultStateDir(FAKE_ENV);
  if (process.platform === "win32") {
    assert.equal(resolved, resolve("C:/Users/USER/AppData/Local", "dots-reviewer"));
  } else {
    assert.equal(resolved, resolve("/home/user", ".dots-reviewer"));
  }
});

test("parseConfig accepts an explicit private stateDir", () => {
  const dir = join(tmpdir(), `dots-reviewer-explicit-${process.pid}`);
  const config = parseConfig({ stateDir: dir, port: 0, tunnel: { mode: "external_https" } }, FAKE_ENV);
  assert.equal(config.stateDir, resolve(dir));
  assert.equal(config.port, 0);
  assert.equal(config.tunnel.mode, "external_https");
  assert.equal(existsSync(dir), false, "parseConfig must not create the state directory");
});

test("parseConfig rejects non-loopback hosts", () => {
  for (const host of ["0.0.0.0", "::1", "localhost", "127.0.0.2"]) {
    expectProblem(() => parseConfig({ host }, FAKE_ENV), 400, "loopback_required");
  }
});

test("parseConfig rejects state directories under a live OmO home", () => {
  const home = process.platform === "win32" ? "C:/Users/USER" : "/home/user";
  for (const name of [".omo-stable-500", ".omo", ".somo"]) {
    expectProblem(() => parseConfig({ stateDir: `${home}/${name}/state` }, FAKE_ENV), 400, "live_home_forbidden");
  }
});

test(
  "parseConfig rejects backslash and case variants of live homes on win32",
  { skip: process.platform !== "win32" },
  () => {
    expectProblem(
      () => parseConfig({ stateDir: "c:\\users\\user\\.OMO-STABLE-500\\state" }, FAKE_ENV),
      400,
      "live_home_forbidden",
    );
    expectProblem(
      () => parseConfig({ stateDir: "C:\\Users\\USER\\.omo\\state" }, FAKE_ENV),
      400,
      "live_home_forbidden",
    );
  },
);

test(
  "parseConfig rejects the real profile live home when USERPROFILE is sandboxed",
  { skip: process.platform !== "win32" },
  () => {
    const sandboxed: ConfigEnvironment = {
      USERPROFILE: "C:\\Users\\USER\\.omo-stable-500\\home",
      HOME: "C:\\Users\\USER\\.omo-stable-500\\home",
      HOMEDRIVE: "C:",
      HOMEPATH: "\\Users\\USER",
      LOCALAPPDATA: "C:\\Users\\USER\\AppData\\Local",
    };
    expectProblem(() => parseConfig({ stateDir: "C:/Users/USER/.omo-stable-500/state" }, sandboxed), 400, "live_home_forbidden");
    expectProblem(() => parseConfig({ stateDir: "C:\\Users\\USER\\.omo\\state" }, sandboxed), 400, "live_home_forbidden");
    expectProblem(
      () => parseConfig({ stateDir: "C:\\Users\\USER\\.omo-stable-500\\home\\state" }, sandboxed),
      400,
      "live_home_forbidden",
    );
    assert.equal(defaultStateDir(sandboxed), resolve("C:\\Users\\USER\\AppData\\Local", "dots-reviewer"));
  },
);

test("parseConfig rejects state directories under LIVEHOME", () => {
  const liveHome = process.platform === "win32" ? "C:\\live-home" : "/live-home";
  expectProblem(() => parseConfig({ stateDir: join(liveHome, "state") }, { ...FAKE_ENV, LIVEHOME: liveHome }), 400, "live_home_forbidden");
  expectProblem(
    () => defaultStateDir({ ...FAKE_ENV, LIVEHOME: liveHome, DOTS_REVIEWER_STATE_DIR: join(liveHome, "nested") }),
    400,
    "live_home_forbidden",
  );
});

test("parseConfig rejects unsafe single-flight and size overrides", () => {
  expectProblem(() => parseConfig({ maxInFlight: 2 }, FAKE_ENV), 400, "max_in_flight_must_be_one");
  expectProblem(() => parseConfig({ maxChunkBytes: 0 }, FAKE_ENV), 400, "invalid_maxChunkBytes");
  expectProblem(() => parseConfig({ maxChunkBytes: -1 }, FAKE_ENV), 400, "invalid_maxChunkBytes");
  expectProblem(() => parseConfig({ maxRequestBytes: 0 }, FAKE_ENV), 400, "invalid_maxRequestBytes");
  expectProblem(() => parseConfig({ maxRequestBytes: 1.5 }, FAKE_ENV), 400, "invalid_maxRequestBytes");
  expectProblem(() => parseConfig({ maxToolTurns: Number.NaN }, FAKE_ENV), 400, "invalid_maxToolTurns");
});

test("parseConfig rejects invalid auth, tunnel, port, and unknown fields", () => {
  expectProblem(() => parseConfig({ auth: { mode: "oauth_jwt" } }, FAKE_ENV), 400, "invalid_auth_mode");
  expectProblem(() => parseConfig({ auth: "none" }, FAKE_ENV), 400, "invalid_auth_mode");
  expectProblem(() => parseConfig({ tunnel: { mode: "cloudflare" } }, FAKE_ENV), 400, "invalid_tunnel_mode");
  expectProblem(() => parseConfig({ tunnel: { mode: "ngrok", extra: true } }, FAKE_ENV), 400, "unknown_field");
  expectProblem(() => parseConfig({ port: 70000 }, FAKE_ENV), 400, "invalid_port");
  expectProblem(() => parseConfig({ port: "47399" }, FAKE_ENV), 400, "invalid_port");
  expectProblem(() => parseConfig({ bogus: true }, FAKE_ENV), 400, "unknown_field");
});

test("parseConfig rejects malformed input without creating files", () => {
  const probe = join(tmpdir(), `dots-reviewer-parse-probe-${process.pid}`);
  assert.equal(existsSync(probe), false);

  const malformed: readonly unknown[] = [null, "config", 42, []];
  for (const value of malformed) {
    expectProblem(() => parseConfig(value, FAKE_ENV), 400, "invalid_config");
  }
  expectProblem(() => parseConfig({ stateDir: "" }, FAKE_ENV), 400, "invalid_state_dir");
  expectProblem(() => parseConfig({ stateDir: join(probe, "nested"), maxRequestBytes: 0 }, FAKE_ENV), 400, "invalid_maxRequestBytes");

  assert.equal(existsSync(probe), false, "rejected config must not create the state directory");
});

test("privateState is parameterized by sensitive file names", () => {
  assert.deepEqual([...DEFAULT_SENSITIVE_FILES], ["probe.sqlite", "bridge.secret", "mcp.secret", "bridge.json"]);
  const probe = join(tmpdir(), `dots-reviewer-acl-probe-${process.pid}`);
  for (const name of ["../escape.secret", "nested/bridge.secret", "C:bridge.secret", "", ".."]) {
    expectProblem(() => privateState(probe, [name]), 400, "invalid_sensitive_file");
  }
  expectProblem(() => privateState("", ["bridge.secret"]), 400, "invalid_state_dir");
  assert.equal(existsSync(probe), false, "name validation must run before any directory is created");
});

test("dist/test contains at least one compiled test file", () => {
  const compiledDir = dirname(fileURLToPath(import.meta.url));
  const testFiles = readdirSync(compiledDir)
    .filter((name) => name.endsWith(".test.js"))
    .sort();
  assert.ok(testFiles.length > 0, `no compiled test files under ${compiledDir}`);
  assert.ok(testFiles.includes("contracts.test.js"), `contracts.test.js missing from ${testFiles.join(", ")}`);
});
