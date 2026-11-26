// allow: SIZE_OK - Todo 7 pins the installer dry-run, receipt gating, temp
// apply, and rollback scenarios into this one test module.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

// scripts/install-live.mjs is a standalone .mjs CLI, so this suite drives it as a black box.
const REPO = fileURLToPath(new URL("../..", import.meta.url));
const SCRIPT = join(REPO, "scripts", "install-live.mjs");
const REPO_PATH = REPO.replace(/\\/g, "/").replace(/\/+$/, "");
const AUTHORIZED_PLAN_SHA256 = "39a9c081e8461e6ad8af4e0f6f0dea9bb735b33ee0fce261d79c0ebb6da4f6cc";
const PLAN_PATH = "C:/Users/USER/orca/projects/기타 작업/.omo/plans/dots-reviewer-v1-20261126.md";
const PLAN_REVIEW_RECEIPT = "C:/Users/USER/orca/projects/기타 작업/.omo/handoffs/RESULT-dots-reviewer-v1-review-20261126.json";
const LIVE_TEST_DIR = join(homedir(), ".omo-stable-500", "dots-reviewer-install-test");

const SETTINGS_FIXTURE = `{
    "defaultProvider":  "fixture",
    "packages":  [
        "C:/fixtures/other-pkg"
    ]
}
`;

const JSONC_FIXTURE = `{
  // sanitized fixture: comments must survive the patch
  "profiles": {
    "native-cmd-glm-deepseek": {
      "[native]": {
        "agents": {
          "oracle": { "model": "anthropic-subscription/claude-opus-5-5-max" },
          "plan-reviewer": { "model": "sol-62-xhigh" },
          "omo-native-code-reviewer": { "model": "sol-62-medium" },
          "omo-native-gate-reviewer": { "model": "sol-62-medium" },
          "omo-native-qa-executor": { "model": "sol-62-medium" }
        }
      }
    }
  },
  /* the [native] registry */
  "[native]": {
    "models": {
      "sol-62-xhigh": { "model": "chatgpt-subscription/gpt-6.2-sol" },
      "sol-62-medium": { "model": "chatgpt-subscription/gpt-6.2-sol" }
    },
    "agents": {
      "oracle": { "model": "anthropic-subscription/claude-opus-5-5-max" },
      "plan-reviewer": { "model": "sol-62-xhigh" },
      "omo-native-code-reviewer": { "model": "sol-62-medium" },
      "omo-native-gate-reviewer": { "model": "sol-62-medium" },
      "omo-native-qa-executor": { "model": "sol-62-medium" }
    }
  }
}
`;

const workspaces: string[] = [];
after(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

function workspace(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `dots-reviewer-install-${prefix}-`));
  workspaces.push(dir);
  return dir;
}

function run(args: readonly string[]): { code: number; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], { cwd: REPO, encoding: "utf8" });
  return { code: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function writeFixture(path: string, content: string): string {
  writeFileSync(path, content, "utf8");
  return path;
}

function settingsFixture(dir: string): string {
  return writeFixture(join(dir, "settings.json"), SETTINGS_FIXTURE);
}

function omoFixture(dir: string): string {
  return writeFixture(join(dir, "omo.jsonc"), JSONC_FIXTURE);
}

function backupFiles(dir: string, target: string): string[] {
  return readdirSync(dir).filter((name) => name.startsWith(`${target}.bak-dots-reviewer-`));
}

function readJson(path: string): unknown {
  const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
  return parsed;
}

// Read-only JSONC parse for verification; the single cast sits behind the runtime assertion.
function asRecord(value: unknown, label: string): Record<string, unknown> {
  assert.ok(typeof value === "object" && value !== null && !Array.isArray(value), `${label} must be an object`);
  return value as Record<string, unknown>;
}

function asText(value: unknown, label: string): string {
  assert.ok(typeof value === "string", `${label} must be a string`);
  return value;
}

function step(value: unknown, key: string, label: string): unknown {
  const record = asRecord(value, label);
  assert.ok(Object.prototype.hasOwnProperty.call(record, key), `${label} is missing "${key}"`);
  return record[key];
}

function stripJsonc(text: string): string {
  let out = "";
  let index = 0;
  while (index < text.length) {
    const char = text.charAt(index);
    if (char === '"') {
      let cursor = index + 1;
      while (cursor < text.length) {
        const inner = text.charAt(cursor);
        if (inner === "\\") {
          cursor += 2;
          continue;
        }
        if (inner === '"') {
          cursor += 1;
          break;
        }
        cursor += 1;
      }
      out += text.slice(index, cursor);
      index = cursor;
      continue;
    }
    if (char === "/" && text.charAt(index + 1) === "/") {
      while (index < text.length && text.charAt(index) !== "\n") index += 1;
      continue;
    }
    if (char === "/" && text.charAt(index + 1) === "*") {
      const end = text.indexOf("*/", index + 2);
      index = end < 0 ? text.length : end + 2;
      continue;
    }
    if (char === ",") {
      let cursor = index + 1;
      while (/\s/.test(text.charAt(cursor))) cursor += 1;
      if (text.charAt(cursor) === "}" || text.charAt(cursor) === "]") {
        index += 1;
        continue;
      }
    }
    out += char;
    index += 1;
  }
  return out;
}

function parseJsonc(text: string): unknown {
  const parsed: unknown = JSON.parse(stripJsonc(text));
  return parsed;
}

function packages(value: unknown): readonly string[] {
  const entries = step(value, "packages", "settings");
  assert.ok(Array.isArray(entries), "settings.packages must be an array");
  return entries.map((entry: unknown) => asText(entry, "package entry"));
}

function agentPath(block: "profile" | "top"): readonly string[] {
  return block === "profile"
    ? ["profiles", "native-cmd-glm-deepseek", "[native]", "agents"]
    : ["[native]", "agents"];
}

function agentModel(doc: unknown, block: "profile" | "top", agent: string): string {
  let node: unknown = doc;
  for (const key of agentPath(block)) node = step(node, key, `agents path ${key}`);
  return asText(step(step(node, agent, `agent ${agent}`), "model", `${agent}.model`), `${agent}.model`);
}

function modelAlias(doc: unknown): string {
  const models = step(step(doc, "[native]", "root"), "models", "[native]");
  const alias = step(models, "dots-reviewer", "models");
  return asText(step(alias, "model", "dots-reviewer.model"), "dots-reviewer.model");
}

test("dry-run prints the planned hunks and writes nothing", () => {
  const dir = workspace("dry");
  const settings = settingsFixture(dir);
  const omo = omoFixture(dir);
  const before = { settings: sha256(settings), omo: sha256(omo) };
  const result = run(["--settings", settings, "--omo-jsonc", omo]);
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /\[DRY-RUN\] settings:/);
  assert.match(result.stdout, /\[DRY-RUN\] omo-jsonc:/);
  assert.ok(result.stdout.includes(`packages: appended ${REPO_PATH}`));
  assert.ok(result.stdout.includes('"[native]".models["dots-reviewer"]: added'));
  assert.ok(result.stdout.includes('"model": "dots-reviewer/dots-reviewer-pro"'));
  assert.ok(result.stdout.includes('profiles["native-cmd-glm-deepseek"]["[native]"].agents.plan-reviewer.model'));
  assert.match(result.stdout, /^\s*\+ /m);
  assert.equal(sha256(settings), before.settings);
  assert.equal(sha256(omo), before.omo);
  assert.deepEqual(readdirSync(dir).sort(), ["omo.jsonc", "settings.json"]);
});

test("--apply appends the forward-slash repo path and records a manifest", () => {
  const dir = workspace("apply-settings");
  const settings = settingsFixture(dir);
  const pre = sha256(settings);
  const result = run(["--settings", settings, "--apply"]);
  assert.equal(result.code, 0, result.stderr);
  const parsed = readJson(settings);
  assert.deepEqual(packages(parsed), ["C:/fixtures/other-pkg", REPO_PATH]);
  assert.equal(step(parsed, "defaultProvider", "settings"), "fixture");
  const post = sha256(settings);
  const backup = backupFiles(dir, "settings.json").at(0);
  assert.ok(backup !== undefined, "backup file missing");
  assert.equal(sha256(join(dir, backup)), pre);
  const manifest = readJson(`${settings}.dots-reviewer-manifest.json`);
  assert.equal(step(manifest, "target", "manifest"), settings);
  assert.equal(step(manifest, "preSha256", "manifest"), pre);
  assert.equal(step(manifest, "postSha256", "manifest"), post);
  assert.ok(result.stdout.includes(`pre-sha256=${pre}`));
  assert.ok(result.stdout.includes(`post-sha256=${post}`));
});

test("--apply is idempotent", () => {
  const dir = workspace("apply-twice");
  const settings = settingsFixture(dir);
  assert.equal(run(["--settings", settings, "--apply"]).code, 0);
  const applied = sha256(settings);
  const second = run(["--settings", settings, "--apply"]);
  assert.equal(second.code, 0, second.stderr);
  assert.match(second.stdout, /already applied/);
  assert.equal(sha256(settings), applied);
  assert.equal(backupFiles(dir, "settings.json").length, 1);
});

test("--apply-omo-jsonc updates the three reviewers in both blocks and preserves comments", () => {
  const dir = workspace("apply-jsonc");
  const omo = omoFixture(dir);
  const pre = sha256(omo);
  const result = run(["--omo-jsonc", omo, "--apply-omo-jsonc"]);
  assert.equal(result.code, 0, result.stderr);
  const patched = readFileSync(omo, "utf8");
  assert.ok(patched.includes("// sanitized fixture: comments must survive the patch"));
  assert.ok(patched.includes("/* the [native] registry */"));
  assert.equal(patched.split('"oracle": { "model": "anthropic-subscription/claude-opus-5-5-max" }').length - 1, 2);
  assert.equal(patched.split('"omo-native-qa-executor": { "model": "sol-62-medium" }').length - 1, 2);
  assert.ok(patched.includes('\n        "model": "dots-reviewer/dots-reviewer-pro"\n'));

  const doc = parseJsonc(patched);
  assert.equal(modelAlias(doc), "dots-reviewer/dots-reviewer-pro");
  for (const block of ["profile", "top"] as const) {
    for (const agent of ["plan-reviewer", "omo-native-code-reviewer", "omo-native-gate-reviewer"]) {
      assert.equal(agentModel(doc, block, agent), "dots-reviewer", `${block}.${agent}`);
    }
    assert.equal(agentModel(doc, block, "omo-native-qa-executor"), "sol-62-medium");
  }

  const manifest = readJson(`${omo}.dots-reviewer-manifest.json`);
  assert.equal(step(manifest, "preSha256", "manifest"), pre);
  assert.equal(step(manifest, "postSha256", "manifest"), sha256(omo));
});

test("--apply-omo-jsonc is idempotent", () => {
  const dir = workspace("jsonc-twice");
  const omo = omoFixture(dir);
  assert.equal(run(["--omo-jsonc", omo, "--apply-omo-jsonc"]).code, 0);
  const applied = sha256(omo);
  const second = run(["--omo-jsonc", omo, "--apply-omo-jsonc"]);
  assert.equal(second.code, 0, second.stderr);
  assert.match(second.stdout, /already applied/);
  assert.equal(sha256(omo), applied);
  assert.equal(backupFiles(dir, "omo.jsonc").length, 1);
});

test("malformed settings JSON fails closed without writing", () => {
  const dir = workspace("malformed-json");
  const settings = writeFixture(join(dir, "settings.json"), '{"packages": [}');
  const pre = sha256(settings);
  const result = run(["--settings", settings, "--apply"]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /invalid JSON/);
  assert.equal(sha256(settings), pre);
  assert.deepEqual(readdirSync(dir), ["settings.json"]);
});

test("malformed JSONC fails closed without writing", () => {
  const dir = workspace("malformed-jsonc");
  const omo = writeFixture(join(dir, "omo.jsonc"), '{ "[native]": { "models": { ');
  const pre = sha256(omo);
  const result = run(["--omo-jsonc", omo, "--apply-omo-jsonc"]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /invalid JSONC/);
  assert.equal(sha256(omo), pre);
  assert.deepEqual(readdirSync(dir), ["omo.jsonc"]);
});

test("a target inside a missing directory fails closed and creates nothing", () => {
  const dir = workspace("missing-dir");
  const missing = join(dir, "nested", "settings.json");
  const result = run(["--settings", missing, "--apply"]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /does not exist/);
  assert.equal(existsSync(join(dir, "nested")), false);
});

test("an omo.jsonc without the [native] block fails closed", () => {
  const dir = workspace("unmatched");
  const omo = writeFixture(join(dir, "omo.jsonc"), '{ "profiles": { "native-cmd-glm-deepseek": { "[native]": { "agents": {} } } } }\n');
  const pre = sha256(omo);
  const result = run(["--omo-jsonc", omo, "--apply-omo-jsonc"]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /missing "\[native\]"/);
  assert.equal(sha256(omo), pre);
  assert.deepEqual(readdirSync(dir), ["omo.jsonc"]);
});

test("--rollback with one target restores only that target", () => {
  const dir = workspace("partial-rollback");
  const settings = settingsFixture(dir);
  const omo = omoFixture(dir);
  const preSettings = sha256(settings);
  assert.equal(run(["--settings", settings, "--apply"]).code, 0);
  assert.equal(run(["--omo-jsonc", omo, "--apply-omo-jsonc"]).code, 0);
  const appliedOmo = sha256(omo);
  const result = run(["--settings", settings, "--rollback"]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(sha256(settings), preSettings);
  assert.equal(sha256(omo), appliedOmo);
  assert.equal(existsSync(`${settings}.dots-reviewer-manifest.json`), false);
  assert.equal(existsSync(`${omo}.dots-reviewer-manifest.json`), true);
  assert.ok(result.stdout.includes(`restored settings: ${settings}`));
});

test("--rollback with both targets restores both exact preSha256 values", () => {
  const dir = workspace("full-rollback");
  const settings = settingsFixture(dir);
  const omo = omoFixture(dir);
  const preSettings = sha256(settings);
  const preOmo = sha256(omo);
  assert.equal(run(["--settings", settings, "--apply"]).code, 0);
  assert.equal(run(["--omo-jsonc", omo, "--apply-omo-jsonc"]).code, 0);
  const result = run(["--settings", settings, "--omo-jsonc", omo, "--rollback"]);
  assert.equal(result.code, 0, result.stderr);
  assert.equal(sha256(settings), preSettings);
  assert.equal(sha256(omo), preOmo);
  assert.equal(existsSync(`${settings}.dots-reviewer-manifest.json`), false);
  assert.equal(existsSync(`${omo}.dots-reviewer-manifest.json`), false);
  assert.ok(result.stdout.includes(`sha256=${preSettings}`));
  assert.ok(result.stdout.includes(`sha256=${preOmo}`));
});

test("rollback refuses post-apply drift without --force and restores with it", () => {
  const dir = workspace("drift");
  const settings = settingsFixture(dir);
  const pre = sha256(settings);
  assert.equal(run(["--settings", settings, "--apply"]).code, 0);
  writeFileSync(settings, `${readFileSync(settings, "utf8")} `, "utf8");
  const drifted = sha256(settings);
  const refused = run(["--settings", settings, "--rollback"]);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /--force/);
  assert.equal(sha256(settings), drifted);
  assert.equal(existsSync(`${settings}.dots-reviewer-manifest.json`), true);
  const forced = run(["--settings", settings, "--rollback", "--force"]);
  assert.equal(forced.code, 0, forced.stderr);
  assert.equal(sha256(settings), pre);
  const preserved = backupFiles(dir, "settings.json").find((name) => name.includes("rollback"));
  assert.ok(preserved !== undefined, "drifted bytes must be preserved");
  assert.equal(sha256(join(dir, preserved)), drifted);
});

test("live targets are refused without --confirm-live and a receipt", () => {
  const live = join(LIVE_TEST_DIR, "settings.json");
  const refused = run(["--settings", live, "--apply"]);
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /refusing live target/);
  assert.match(refused.stderr, /--confirm-live/);

  const confirmed = run(["--settings", live, "--apply", "--confirm-live"]);
  assert.equal(confirmed.code, 1);
  assert.match(confirmed.stderr, /--gate-b-receipt/);

  const backslashed = `${homedir().replace(/\//g, "\\")}\\.OMO-STABLE-500\\dots-reviewer-install-test\\settings.json`;
  const guarded = run(["--settings", backslashed, "--apply"]);
  assert.equal(guarded.code, 1);
  assert.match(guarded.stderr, /refusing live target/);

  assert.equal(existsSync(LIVE_TEST_DIR), false);
});

test("live targets refuse missing, malformed, rejected, and mismatched Gate B receipts", () => {
  const dir = workspace("receipt");
  const live = join(LIVE_TEST_DIR, "settings.json");
  const base = ["--settings", live, "--apply", "--confirm-live"];

  const missing = run([...base, "--gate-b-receipt", join(dir, "absent.json")]);
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /does not exist/);

  const malformed = writeFixture(join(dir, "malformed.json"), "{ not json");
  const bad = run([...base, "--gate-b-receipt", malformed]);
  assert.equal(bad.code, 1);
  assert.match(bad.stderr, /not valid JSON/);

  const rejected = writeFixture(join(dir, "rejected.json"), JSON.stringify({ gate: "B", status: "rejected", planSha256: AUTHORIZED_PLAN_SHA256 }));
  const notApproved = run([...base, "--gate-b-receipt", rejected]);
  assert.equal(notApproved.code, 1);
  assert.match(notApproved.stderr, /not an approval/);

  const stale = writeFixture(join(dir, "stale.json"), JSON.stringify({ gate: "B", status: "approved", planSha256: "0".repeat(64) }));
  const mismatched = run([...base, "--gate-b-receipt", stale]);
  assert.equal(mismatched.code, 1);
  assert.match(mismatched.stderr, /does not match the authorized plan/);

  assert.equal(existsSync(LIVE_TEST_DIR), false);
});

test("the real plan-review receipt is not a Gate B receipt and is refused with zero writes", () => {
  const dir = workspace("receipt-plan-review");
  const settings = settingsFixture(dir);
  const pre = sha256(settings);
  const result = run(["--settings", settings, "--apply", "--gate-b-receipt", PLAN_REVIEW_RECEIPT]);
  assert.equal(result.code, 1);
  assert.match(result.stderr, /Gate B marker/);
  assert.match(result.stderr, /plan-review receipt is not a Gate B approval/);
  assert.equal(sha256(settings), pre);
  assert.equal(existsSync(`${settings}.dots-reviewer-manifest.json`), false);
  assert.deepEqual(readdirSync(dir), ["settings.json"]);
});

test("a synthetic Gate B receipt is accepted for a temp target and rollback restores the pre-sha", () => {
  const dir = workspace("receipt-gate-b");
  const settings = settingsFixture(dir);
  const pre = sha256(settings);
  const receipt = writeFixture(
    join(dir, "gate-b.json"),
    JSON.stringify({ gate: "B", status: "approved", planSha256: AUTHORIZED_PLAN_SHA256, planPath: PLAN_PATH }),
  );
  const applied = run(["--settings", settings, "--apply", "--gate-b-receipt", receipt]);
  assert.equal(applied.code, 0, applied.stderr);
  assert.deepEqual(packages(readJson(settings)), ["C:/fixtures/other-pkg", REPO_PATH]);
  const post = sha256(settings);
  const backup = backupFiles(dir, "settings.json").at(0);
  assert.ok(backup !== undefined, "backup file missing");
  assert.equal(sha256(join(dir, backup)), pre);
  const manifest = readJson(`${settings}.dots-reviewer-manifest.json`);
  assert.equal(step(manifest, "preSha256", "manifest"), pre);
  assert.equal(step(manifest, "postSha256", "manifest"), post);
  const rolledBack = run(["--settings", settings, "--rollback"]);
  assert.equal(rolledBack.code, 0, rolledBack.stderr);
  assert.equal(sha256(settings), pre);
});

const GATE_B_REFUSALS = [
  {
    name: "a missing gate marker",
    receipt: { status: "approved", planSha256: AUTHORIZED_PLAN_SHA256, planPath: PLAN_PATH },
    reason: /Gate B marker/,
  },
  {
    name: "a non-B gate marker",
    receipt: { gate: "A", status: "approved", planSha256: AUTHORIZED_PLAN_SHA256, planPath: PLAN_PATH },
    reason: /Gate B marker/,
  },
  {
    name: "a wrong plan pin",
    receipt: { gate: "B", status: "approved", planSha256: "0".repeat(64), planPath: PLAN_PATH },
    reason: /does not match the authorized plan/,
  },
  {
    name: "a missing planPath",
    receipt: { gate: "B", status: "approved", planSha256: AUTHORIZED_PLAN_SHA256 },
    reason: /planPath/,
  },
] as const;

for (const { name, receipt, reason } of GATE_B_REFUSALS) {
  test(`a Gate B receipt with ${name} is refused with zero writes`, () => {
    const dir = workspace("receipt-invalid");
    const settings = settingsFixture(dir);
    const pre = sha256(settings);
    const receiptPath = writeFixture(join(dir, "receipt.json"), JSON.stringify(receipt));
    const result = run(["--settings", settings, "--apply", "--gate-b-receipt", receiptPath]);
    assert.equal(result.code, 1);
    assert.match(result.stderr, reason);
    assert.equal(sha256(settings), pre);
    assert.deepEqual(readdirSync(dir).sort(), ["receipt.json", "settings.json"]);
    assert.equal(existsSync(`${settings}.dots-reviewer-manifest.json`), false);
  });
}

test("targets with spaces and backslash separators work", () => {
  const dir = workspace("path-with-space");
  const spaced = join(dir, "dir with space");
  mkdirSync(spaced);
  const settings = writeFixture(join(spaced, "settings.json"), SETTINGS_FIXTURE);
  const invocation = process.platform === "win32" ? settings.replace(/\//g, "\\") : settings;
  const result = run(["--settings", invocation, "--apply"]);
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(packages(readJson(settings)), ["C:/fixtures/other-pkg", REPO_PATH]);
  assert.equal(backupFiles(spaced, "settings.json").length, 1);
});
