#!/usr/bin/env node
// allow: SIZE_OK — the plan scopes the whole installer to this one entry point; the JSONC
// parser, text patcher, live gate, and manifest rollback share one manifest format and one CLI.
//
// Explicit-target installer for the dots-reviewer PiOMO provider (plan todo 7).
//
//   --dry-run (default)  print the exact diff plan; zero writes
//   --apply              append the repo path to the pure-JSON --settings "packages" array
//   --apply-omo-jsonc    comment-preserving text patch of --omo-jsonc (the file is never
//                        JSON.parse'd or re-serialized)
//   --rollback           restore the pre-apply bytes recorded in the manifest
//
// Live trees (~/.omo-stable-500, ~/.omo, ~/.somo, %LIVEHOME%) are never written without
// --confirm-live AND --gate-b-receipt <approved receipt>. The receipt must carry the dedicated
// Gate B marker gate === "B" (a plan-review receipt is not a Gate B approval), an approval
// status, the pinned AUTHORIZED_PLAN_SHA256, and the planPath of the plan it approves.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO_PATH = REPO_ROOT.replace(/\\/g, "/");
const PROVIDER_ALIAS = "dots-reviewer";
const PROVIDER_MODEL = "dots-reviewer/dots-reviewer-pro";
const REVIEWER_AGENTS = ["plan-reviewer", "omo-native-code-reviewer", "omo-native-gate-reviewer"];
const AUTHORIZED_PLAN_SHA256 = "39a9c081e8461e6ad8af4e0f6f0dea9bb735b33ee0fce261d79c0ebb6da4f6cc";
const MANIFEST_SUFFIX = ".dots-reviewer-manifest.json";
const LIVE_TREES = [".omo-stable-500", ".omo", ".somo"];
const USAGE = [
  "usage: node scripts/install-live.mjs [--dry-run | --apply | --apply-omo-jsonc | --rollback]",
  "         [--settings <settings.json>] [--omo-jsonc <omo.jsonc>] [--force] [--stage-only]",
  "         [--confirm-live --gate-b-receipt <approved-receipt.json>]",
].join("\n");

class InstallError extends Error {
  constructor(message) {
    super(message);
    this.name = "InstallError";
  }
}

const fail = (message) => {
  throw new InstallError(message);
};
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const manifestPath = (target) => `${target}${MANIFEST_SUFFIX}`;
const stamp = () => new Date().toISOString().replace(/[:.]/g, "-");

function skipTrivia(text, from) {
  let i = from;
  for (;;) {
    const char = text.charAt(i);
    if (/\s/.test(char)) {
      i += 1;
      continue;
    }
    if (char === "/" && text.charAt(i + 1) === "/") {
      while (i < text.length && text.charAt(i) !== "\n") i += 1;
      continue;
    }
    if (char === "/" && text.charAt(i + 1) === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
      continue;
    }
    return i;
  }
}

function indentOfLine(text, pos) {
  const lineStart = text.lastIndexOf("\n", pos - 1) + 1;
  const lead = text.slice(lineStart, pos);
  return /^[ \t]*$/.test(lead) ? lead : null;
}

function eolAt(text, pos) {
  const index = text.lastIndexOf("\n", pos);
  return index > 0 && text.charAt(index - 1) === "\r" ? "\r\n" : "\n";
}

// JSONC parser that records node offsets. It never re-serializes: the patcher rebuilds the
// document by splicing replacement text into the original bytes, so comments and formatting
// outside the edited tokens survive verbatim.
function parseJsonc(text, label) {
  let i = 0;
  const err = (message) => fail(`${label}: invalid JSONC at offset ${i}: ${message}`);
  const readString = () => {
    const start = i;
    i += 1;
    while (i < text.length) {
      const char = text.charAt(i);
      if (char === "\\") {
        i += 2;
        continue;
      }
      if (char === '"') {
        i += 1;
        try {
          return { type: "string", start, end: i, value: JSON.parse(text.slice(start, i)) };
        } catch {
          return err("bad string escape");
        }
      }
      if (char === "\n") break;
      i += 1;
    }
    return err("unterminated string");
  };
  const readObject = () => {
    const start = i;
    i += 1;
    const members = [];
    for (;;) {
      i = skipTrivia(text, i);
      if (text.charAt(i) === "}") {
        i += 1;
        return { type: "object", start, end: i, members };
      }
      if (text.charAt(i) !== '"') err("expected an object key");
      const key = readString();
      i = skipTrivia(text, i);
      if (text.charAt(i) !== ":") err('expected ":"');
      i += 1;
      const value = readValue();
      members.push({ key: key.value, keyStart: key.start, keyEnd: key.end, value });
      i = skipTrivia(text, i);
      if (text.charAt(i) === ",") {
        i += 1;
        continue;
      }
      if (text.charAt(i) !== "}") err('expected "," or "}"');
    }
  };
  const readArray = () => {
    const start = i;
    i += 1;
    const items = [];
    for (;;) {
      i = skipTrivia(text, i);
      if (text.charAt(i) === "]") {
        i += 1;
        return { type: "array", start, end: i, items };
      }
      items.push(readValue());
      i = skipTrivia(text, i);
      if (text.charAt(i) === ",") {
        i += 1;
        continue;
      }
      if (text.charAt(i) !== "]") err('expected "," or "]"');
    }
  };
  const readValue = () => {
    i = skipTrivia(text, i);
    const char = text.charAt(i);
    if (char === "{") return readObject();
    if (char === "[") return readArray();
    if (char === '"') return readString();
    const start = i;
    while (i < text.length && !/[\s,\]}]/.test(text.charAt(i))) i += 1;
    const raw = text.slice(start, i);
    if (!/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(raw)) {
      err(`unexpected token ${JSON.stringify(raw)}`);
    }
    return { type: "literal", start, end: i, value: raw };
  };
  const root = readValue();
  i = skipTrivia(text, i);
  if (i !== text.length) err("trailing content after the root value");
  return root;
}

const findMember = (objectNode, key) => objectNode.members.find((member) => member.key === key) ?? null;

function requireMember(objectNode, key, label) {
  const member = findMember(objectNode, key);
  if (!member) fail(`${label}: missing "${key}"`);
  return member.value;
}

function requireObject(objectNode, key, label) {
  const node = requireMember(objectNode, key, label);
  if (node.type !== "object") fail(`${label}: "${key}" must be an object`);
  return node;
}

// Builds the bytes for one new member, copying the object's own indentation, key separator,
// and line endings so the insertion matches its siblings.
function renderMember(text, objectNode, key, renderValue, label) {
  const last = objectNode.members[objectNode.members.length - 1];
  if (!last) fail(`${label}: cannot append to an empty object`);
  const closingIndent = indentOfLine(text, objectNode.end - 1);
  const memberIndent = indentOfLine(text, last.keyStart);
  if (closingIndent === null || memberIndent === null) fail(`${label}: expected a multi-line object`);
  const sepRaw = text.slice(last.keyEnd, last.value.start);
  const sep = /^:[ \t]+$/.test(sepRaw) ? sepRaw : ": ";
  const step = memberIndent.startsWith(closingIndent) && memberIndent.length > closingIndent.length
    ? memberIndent.slice(closingIndent.length)
    : "    ";
  const eol = eolAt(text, last.value.end);
  const after = skipTrivia(text, last.value.end);
  const hasComma = text.charAt(after) === ",";
  const at = hasComma ? after + 1 : last.value.end;
  const value = renderValue({ eol, sep, memberIndent, nestedIndent: memberIndent + step });
  return { at, fragment: `${hasComma ? "" : ","}${eol}${memberIndent}${JSON.stringify(key)}${sep}${value}` };
}

function planOmoJsonc(text) {
  const label = "omo.jsonc";
  const root = parseJsonc(text, label);
  if (root.type !== "object") fail(`${label}: the top level must be an object`);
  const nativeTop = requireObject(root, "[native]", label);
  const models = requireObject(nativeTop, "models", `${label} "[native]"`);
  const edits = [];
  const changes = [];

  const existing = findMember(models, PROVIDER_ALIAS);
  if (existing) {
    const model = existing.value.type === "object" ? findMember(existing.value, "model") : null;
    if (!model || model.value.type !== "string" || model.value.value !== PROVIDER_MODEL) {
      fail(`${label}: "[native]".models["${PROVIDER_ALIAS}"] already exists with a different value; refusing to overwrite it`);
    }
  } else {
    const insertion = renderMember(
      text,
      models,
      PROVIDER_ALIAS,
      ({ eol, sep, memberIndent, nestedIndent }) =>
        `{${eol}${nestedIndent}"model"${sep}${JSON.stringify(PROVIDER_MODEL)}${eol}${memberIndent}}`,
      `${label} "[native]".models`,
    );
    edits.push({ start: insertion.at, end: insertion.at, replacement: insertion.fragment });
    changes.push(`"[native]".models["${PROVIDER_ALIAS}"]: added { "model": "${PROVIDER_MODEL}" }`);
  }

  const patchAgents = (agents, blockLabel) => {
    for (const name of REVIEWER_AGENTS) {
      const agent = findMember(agents, name);
      if (!agent || agent.value.type !== "object") fail(`${blockLabel}: agent "${name}" is missing`);
      const model = findMember(agent.value, "model");
      if (!model || model.value.type !== "string") fail(`${blockLabel}.${name}: "model" is missing`);
      if (model.value.value === PROVIDER_ALIAS) continue;
      edits.push({ start: model.value.start, end: model.value.end, replacement: JSON.stringify(PROVIDER_ALIAS) });
      changes.push(`${blockLabel}.${name}.model: ${JSON.stringify(model.value.value)} -> "${PROVIDER_ALIAS}"`);
    }
  };

  const profiles = requireObject(root, "profiles", label);
  const profileNative = requireObject(
    requireObject(profiles, "native-cmd-glm-deepseek", `${label} "profiles"`),
    "[native]",
    `${label} "profiles"."native-cmd-glm-deepseek"`,
  );
  const profileLabel = `${label} "profiles"."native-cmd-glm-deepseek".[native]`;
  patchAgents(requireObject(profileNative, "agents", profileLabel), 'profiles["native-cmd-glm-deepseek"]["[native]"].agents');
  patchAgents(requireObject(nativeTop, "agents", `${label} "[native]"`), '"[native]".agents');

  let patched = text;
  for (const edit of [...edits].sort((left, right) => right.start - left.start)) {
    patched = patched.slice(0, edit.start) + edit.replacement + patched.slice(edit.end);
  }
  // A text patcher must prove its output still parses before anything touches disk.
  if (patched !== text) parseJsonc(patched, `${label} (patched)`);
  return { text: patched, changes };
}

function planSettings(text, repoPath) {
  let data;
  try {
    data = JSON.parse(text);
  } catch (error) {
    fail(`settings: invalid JSON: ${error.message}`);
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) fail("settings: the top level must be an object");
  const packages = data.packages ?? [];
  if (!Array.isArray(packages)) fail('settings: "packages" must be an array');
  const canonical = (value) => {
    const slashed = value.replace(/\\/g, "/").replace(/\/+$/, "");
    return process.platform === "win32" ? slashed.toLowerCase() : slashed;
  };
  if (packages.some((entry) => typeof entry === "string" && canonical(entry) === canonical(repoPath))) {
    return { text, changes: [] };
  }
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const patched = `${JSON.stringify({ ...data, packages: [...packages, repoPath] }, null, 2).split("\n").join(eol)}${eol}`;
  return { text: patched, changes: [`packages: appended ${repoPath}`] };
}

function atomicWrite(target, text) {
  const temp = join(dirname(target), `.${basename(target)}.dots-reviewer-tmp-${process.pid}-${Date.now()}`);
  writeFileSync(temp, text, { encoding: "utf8", flag: "wx" });
  try {
    renameSync(temp, target);
  } catch (error) {
    rmSync(temp, { force: true });
    throw error;
  }
}

function readTarget(kind, target) {
  if (!existsSync(target)) fail(`${kind}: target does not exist: ${target}`);
  if (!statSync(target).isFile()) fail(`${kind}: target is not a file: ${target}`);
  return readFileSync(target);
}

function normalizeForCompare(value) {
  const normalized = resolve(value).replace(/\\/g, "/").replace(/\/+$/, "");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

function isLiveTarget(target) {
  const candidate = normalizeForCompare(target);
  const roots = LIVE_TREES.map((tree) => normalizeForCompare(join(homedir(), tree)));
  if (process.env.LIVEHOME) roots.push(normalizeForCompare(process.env.LIVEHOME));
  if (roots.some((root) => `${candidate}/`.startsWith(`${root}/`))) return true;
  // HOME can itself sit inside a live tree (this workstation's is ~/.omo-stable-500/home), so a
  // live tree name anywhere in the path is treated as live too. Over-refusal is the safe side.
  return candidate.split("/").some((segment) => LIVE_TREES.includes(segment));
}

function validateGateBReceipt(receiptPath) {
  const path = resolve(receiptPath);
  if (!existsSync(path)) fail(`gate-b receipt does not exist: ${path}`);
  let receipt;
  try {
    receipt = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    fail(`gate-b receipt is not valid JSON: ${path}: ${error.message}`);
  }
  // The gate marker is the boundary: an approved plan-review receipt carries the same status
  // and plan pin, so only a receipt that explicitly declares Gate B may authorize live writes.
  if (receipt?.gate !== "B") {
    fail(`gate-b receipt is missing the required Gate B marker ("gate": "B", got gate=${JSON.stringify(receipt?.gate)}); a plan-review receipt is not a Gate B approval`);
  }
  const isApproval = receipt?.status === "approved" || receipt?.verdict === "OKAY";
  if (!isApproval) {
    fail(`gate-b receipt is not an approval (status=${JSON.stringify(receipt?.status)}, verdict=${JSON.stringify(receipt?.verdict)})`);
  }
  if (typeof receipt.planSha256 !== "string") fail("gate-b receipt must carry the pinned planSha256");
  if (receipt.planSha256 !== AUTHORIZED_PLAN_SHA256) {
    fail(`gate-b receipt planSha256 ${receipt.planSha256} does not match the authorized plan ${AUTHORIZED_PLAN_SHA256}`);
  }
  if (typeof receipt.planPath !== "string" || receipt.planPath.length === 0) {
    fail("gate-b receipt must carry planPath pointing at the plan it approves");
  }
  if (!existsSync(receipt.planPath)) fail(`gate-b receipt planPath does not exist: ${receipt.planPath}`);
  const onDisk = sha256(readFileSync(receipt.planPath));
  if (onDisk !== AUTHORIZED_PLAN_SHA256) {
    // The plan is a living document: its todo checkboxes change during execution, so a later
    // edit must not invalidate an owner approval. The receipt's pinned hash is the authority.
    console.log(`note: plan ${receipt.planPath} is now sha256 ${onDisk}; the receipt pins the approved revision ${AUTHORIZED_PLAN_SHA256}`);
  }
  return receipt;
}

function applyTarget(kind, target, opts) {
  const before = readTarget(kind, target);
  const text = before.toString("utf8");
  const plan = kind === "settings" ? planSettings(text, REPO_PATH) : planOmoJsonc(text);
  if (plan.text === text) {
    console.log(`unchanged ${kind}: ${target} (already applied)`);
    return;
  }
  if (kind === "settings" && !opts.stageOnly && !existsSync(join(REPO_ROOT, "dist", "extension.js"))) {
    fail("dist/extension.js is missing; run `npm run build` first or pass --stage-only");
  }
  const pre = sha256(before);
  const post = sha256(Buffer.from(plan.text, "utf8"));
  const backupPath = `${target}.bak-dots-reviewer-${stamp()}`;
  copyFileSync(target, backupPath);
  const manifest = { kind, target, backupPath, preSha256: pre, postSha256: post, appliedAt: new Date().toISOString() };
  atomicWrite(manifestPath(target), `${JSON.stringify(manifest, null, 2)}\n`);
  try {
    atomicWrite(target, plan.text);
  } catch (error) {
    rmSync(manifestPath(target), { force: true });
    fail(`write failed for ${target}: ${error.message} (the original file is intact)`);
  }
  console.log(`applied ${kind}: ${target}`);
  for (const change of plan.changes) console.log(`  * ${change}`);
  console.log(`  pre-sha256=${pre}`);
  console.log(`  post-sha256=${post}`);
  console.log(`  backup=${backupPath}`);
  console.log(`  manifest=${manifestPath(target)}`);
}

function rollbackTarget(kind, target, opts) {
  const manifestFile = manifestPath(target);
  if (!existsSync(manifestFile)) fail(`no manifest for ${target}: this installer has not applied it`);
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestFile, "utf8"));
  } catch (error) {
    fail(`manifest is not valid JSON: ${manifestFile}: ${error.message}`);
  }
  if (manifest.kind !== kind) fail(`manifest ${manifestFile} records kind ${JSON.stringify(manifest.kind)}, expected ${JSON.stringify(kind)}`);
  if (normalizeForCompare(manifest.target) !== normalizeForCompare(target)) {
    fail(`manifest ${manifestFile} records target ${manifest.target}, not ${target}`);
  }
  const current = readTarget(kind, target);
  const currentSha = sha256(current);
  if (currentSha !== manifest.postSha256 && !opts.force) {
    fail(`refusing to roll back ${target}: current sha256 ${currentSha} != applied postSha256 ${manifest.postSha256}; re-run with --force to discard the drift`);
  }
  if (!existsSync(manifest.backupPath)) fail(`backup is missing: ${manifest.backupPath}`);
  const backup = readFileSync(manifest.backupPath);
  const backupSha = sha256(backup);
  if (backupSha !== manifest.preSha256) fail(`backup ${manifest.backupPath} has sha256 ${backupSha}, expected ${manifest.preSha256}`);
  let preserved = null;
  if (currentSha !== manifest.postSha256) {
    preserved = `${target}.bak-dots-reviewer-rollback-${stamp()}`;
    copyFileSync(target, preserved);
  }
  atomicWrite(target, backup.toString("utf8"));
  rmSync(manifestFile, { force: true });
  console.log(`restored ${kind}: ${target}`);
  console.log(`  sha256=${manifest.preSha256}`);
  if (preserved) console.log(`  preserved-drift=${preserved}`);
}

// Myers shortest-edit-script over lines, so the dry-run shows only the hunks that change.
function renderDiff(before, after) {
  const left = before.split(/\r?\n/);
  const right = after.split(/\r?\n/);
  const max = left.length + right.length;
  if (max === 0) return [];
  const offset = max;
  const v = new Int32Array(2 * max + 2);
  const trace = [];
  for (let depth = 0; depth <= max; depth += 1) {
    trace.push(v.slice());
    for (let k = -depth; k <= depth; k += 2) {
      const slot = k + offset;
      let x = k === -depth || (k !== depth && v[slot - 1] < v[slot + 1]) ? v[slot + 1] : v[slot - 1] + 1;
      let y = x - k;
      while (x < left.length && y < right.length && left[x] === right[y]) {
        x += 1;
        y += 1;
      }
      v[slot] = x;
      if (x >= left.length && y >= right.length) return backtrack(trace, left, right, depth, offset);
    }
  }
  return [];
}

function backtrack(trace, left, right, depth, offset) {
  const lines = [];
  let x = left.length;
  let y = right.length;
  for (let step = depth; step >= 0; step -= 1) {
    const v = trace[step];
    const k = x - y;
    const prevK = k === -step || (k !== step && v[k - 1 + offset] < v[k + 1 + offset]) ? k + 1 : k - 1;
    const prevX = step === 0 ? 0 : v[prevK + offset];
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      lines.push({ kind: "equal", text: left[x - 1] });
      x -= 1;
      y -= 1;
    }
    if (step === 0) break;
    if (x === prevX) {
      lines.push({ kind: "insert", text: right[y - 1] });
      y -= 1;
    } else {
      lines.push({ kind: "delete", text: left[x - 1] });
      x -= 1;
    }
  }
  return lines.reverse();
}

// Keeps three lines of context around each change and collapses the rest, like a hunked diff.
function formatHunks(ops) {
  const nearChange = (index) => {
    for (let cursor = Math.max(0, index - 3); cursor < Math.min(ops.length, index + 4); cursor += 1) {
      if (ops[cursor].kind !== "equal") return true;
    }
    return false;
  };
  const lines = [];
  let skipping = false;
  for (let index = 0; index < ops.length; index += 1) {
    const op = ops[index];
    if (op.kind === "equal" && !nearChange(index)) {
      if (!skipping) lines.push("  ...");
      skipping = true;
      continue;
    }
    skipping = false;
    const marker = op.kind === "equal" ? " " : op.kind === "insert" ? "+" : "-";
    lines.push(`${marker} ${op.text}`);
  }
  return lines;
}

function dryRun(kind, target) {
  const before = readTarget(kind, target);
  const text = before.toString("utf8");
  const plan = kind === "settings" ? planSettings(text, REPO_PATH) : planOmoJsonc(text);
  console.log(`[DRY-RUN] ${kind}: ${target}`);
  console.log(`  live-target: ${isLiveTarget(target) ? "yes (writes require --confirm-live + --gate-b-receipt)" : "no"}`);
  console.log(`  pre-sha256=${sha256(before)}`);
  if (plan.text === text) {
    console.log("  changes: none (already applied)");
    console.log("  no files written");
    return;
  }
  console.log(`  post-sha256=${sha256(Buffer.from(plan.text, "utf8"))}`);
  for (const change of plan.changes) console.log(`  * ${change}`);
  console.log("  diff:");
  for (const line of formatHunks(renderDiff(text, plan.text))) console.log(line);
  console.log("  no files written");
}

function parseArgs(argv) {
  const opts = { mode: "dry-run", settings: null, omoJsonc: null, force: false, stageOnly: false, confirmLive: false, gateBReceipt: null };
  const modes = { "--dry-run": "dry-run", "--apply": "apply", "--apply-omo-jsonc": "apply-omo-jsonc", "--rollback": "rollback" };
  const seen = new Set();
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (Object.prototype.hasOwnProperty.call(modes, flag)) {
      seen.add(modes[flag]);
      continue;
    }
    if (flag === "--settings" || flag === "--omo-jsonc" || flag === "--gate-b-receipt") {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) fail(`${flag} requires a path`);
      i += 1;
      if (flag === "--settings") opts.settings = value;
      else if (flag === "--omo-jsonc") opts.omoJsonc = value;
      else opts.gateBReceipt = value;
      continue;
    }
    if (flag === "--force") opts.force = true;
    else if (flag === "--stage-only") opts.stageOnly = true;
    else if (flag === "--confirm-live") opts.confirmLive = true;
    else fail(`unknown argument: ${flag}\n${USAGE}`);
  }
  if (seen.size > 1) fail(`refusing conflicting modes ${[...seen].join(", ")}: pick exactly one\n${USAGE}`);
  if (seen.size === 1) [opts.mode] = [...seen];
  return opts;
}

function main(argv) {
  const opts = parseArgs(argv);
  if (opts.gateBReceipt) validateGateBReceipt(opts.gateBReceipt);
  const targets = [];
  if (opts.settings) targets.push({ kind: "settings", target: resolve(opts.settings) });
  if (opts.omoJsonc) targets.push({ kind: "omo-jsonc", target: resolve(opts.omoJsonc) });
  if (targets.length === 0) fail(USAGE);
  if (opts.mode === "apply" && !opts.settings) fail("--apply needs --settings <path>");
  if (opts.mode === "apply" && opts.omoJsonc) fail("--apply mutates --settings only; run --apply-omo-jsonc for --omo-jsonc");
  if (opts.mode === "apply-omo-jsonc" && !opts.omoJsonc) fail("--apply-omo-jsonc needs --omo-jsonc <path>");
  if (opts.mode === "apply-omo-jsonc" && opts.settings) fail("--apply-omo-jsonc mutates --omo-jsonc only; run --apply for --settings");
  if (opts.mode !== "dry-run") {
    for (const { target } of targets) {
      if (!isLiveTarget(target)) continue;
      if (!opts.confirmLive) {
        fail(`refusing live target ${target}: --confirm-live is required for writes under ~/.omo-stable-500, ~/.omo, ~/.somo, or LIVEHOME`);
      }
      if (!opts.gateBReceipt) fail(`refusing live target ${target}: --gate-b-receipt <approved receipt> is required`);
    }
  }
  const selectedByMode = {
    apply: () => targets.filter(({ kind }) => kind === "settings"),
    "apply-omo-jsonc": () => targets.filter(({ kind }) => kind === "omo-jsonc"),
  };
  const selected = selectedByMode[opts.mode]?.() ?? targets;
  for (const { kind, target } of selected) {
    if (opts.mode === "dry-run") dryRun(kind, target);
    else if (opts.mode === "rollback") rollbackTarget(kind, target, opts);
    else applyTarget(kind, target, opts);
  }
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  const message = error instanceof InstallError ? error.message : `unexpected failure: ${error?.stack ?? error}`;
  console.error(`install-live: ${message}`);
  process.exitCode = 1;
}
