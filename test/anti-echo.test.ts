import assert from "node:assert/strict";
import { test } from "node:test";

import {
  canonicalJson,
  checkCitations,
  checkFinalText,
  chunkUtf8,
  extractPromptPaths,
  isInstructionEcho,
  normalizePath,
  pathArguments,
  pathKey,
  scrubSecrets,
  sha256Hex,
} from "../src/anti-echo.js";
import { Problem } from "../src/contracts.js";

const MCP_SECRET = "0123456789abcdef".repeat(4);

function expectProblem(run: () => unknown, code: string): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.code, code);
    return true;
  });
}

test("canonicalJson is key-order independent and drops undefined fields", () => {
  const left = canonicalJson({ b: 1, a: { d: [3, 2], c: true } });
  const right = canonicalJson({ a: { c: true, d: [3, 2] }, b: 1, ignored: undefined });
  assert.equal(left, right);
  assert.equal(left, '{"a":{"c":true,"d":[3,2]},"b":1}');
  assert.equal(sha256Hex("dots"), "0517cf1abcfd20eb941789b07f44fbfbe7ae3415fce3d0c834213235b2f228cc");
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("chunkUtf8 never cuts a code point and preserves the body", () => {
  const text = `${"한".repeat(40)}abc${"🙂".repeat(4)}끝`;
  const chunks = chunkUtf8(text, 7);
  assert.ok(chunks.length > 1);
  assert.equal(chunks.join(""), text);
  for (const chunk of chunks) {
    assert.ok(Buffer.byteLength(chunk, "utf8") <= 7, `chunk exceeded the byte cap: ${chunk}`);
    assert.ok(!chunk.includes("\uFFFD"));
  }
  assert.deepEqual(chunkUtf8("", 32), [""]);
  expectProblem(() => chunkUtf8("x", 0), "invalid_chunk_size");
});

test("scrubSecrets removes every secret shape the bridge can leak", () => {
  const exact = "b".repeat(64);
  const text = [
    `path /mcp-${MCP_SECRET} is secret`,
    `bridge ${exact}`,
    `authorization Bearer ${"c".repeat(32)}`,
    `signing whsec_${Buffer.from("d".repeat(32)).toString("base64")}`,
    `{"apiKey":"sk-${"e".repeat(32)}"}`,
    `{"access_token": "${"f".repeat(32)}"}`,
  ].join("\n");
  const scrubbed = scrubSecrets(text, [exact]);
  assert.ok(!scrubbed.includes(MCP_SECRET));
  assert.ok(!scrubbed.includes(exact));
  assert.ok(!scrubbed.includes("c".repeat(32)));
  assert.ok(!scrubbed.includes("e".repeat(32)));
  assert.ok(!scrubbed.includes("f".repeat(32)));
  assert.ok(scrubbed.includes("/mcp-[redacted]"));
  assert.ok(scrubbed.includes("[redacted]"));
});

test("normalizePath unifies separators, cwd, and drive case", () => {
  const cwd = "C:/work/repo";
  const relative = normalizePath(cwd, "src\\a.ts");
  assert.equal(relative, normalizePath(cwd, "src/a.ts"));
  assert.ok(relative.toLowerCase().endsWith("/work/repo/src/a.ts"));
  const absolute = normalizePath(cwd, "c:\\work\\repo\\src\\a.ts");
  assert.equal(absolute, relative);
  const escaped = normalizePath(cwd, "../other/b.ts");
  assert.ok(escaped.toLowerCase().endsWith("/work/other/b.ts"));
  assert.equal(pathKey(cwd, "SRC/A.TS"), pathKey(cwd, "src/a.ts"));
  expectProblem(() => normalizePath(cwd, "  "), "invalid_path");
  expectProblem(() => normalizePath(cwd, "a\0b"), "invalid_path");
});

test("pathArguments only reads known path keys with string values", () => {
  const paths = pathArguments({ path: "src/a.ts", filePath: "src/b.ts", dir: "src", depth: 3, text: "x" });
  assert.deepEqual(paths, ["src/a.ts", "src/b.ts", "src"]);
});

test("extractPromptPaths finds files without matching URLs", () => {
  const paths = extractPromptPaths(["review src/a.ts and https://example.com/remote.ts plus plan.md"]);
  assert.ok(paths.includes("src/a.ts"));
  assert.ok(!paths.some((path) => path.includes("example.com")));
});

test("checkCitations accepts real evidence and rejects fabricated or missing citations", () => {
  const cwd = "C:/work/repo";
  const observed = [normalizePath(cwd, "src/a.ts")];
  const accepted = checkCitations({ cwd, citedPaths: ["src/a.ts"], observedPaths: observed, promptPaths: [] });
  assert.deepEqual(accepted.cited, observed);
  assert.deepEqual(accepted.fromObserved, observed);
  expectProblem(
    () => checkCitations({ cwd, citedPaths: ["src/missing.ts"], observedPaths: observed, promptPaths: [] }),
    "fabricated_citation",
  );
  expectProblem(() => checkCitations({ cwd, citedPaths: [], observedPaths: observed, promptPaths: [] }), "missing_citations");
  const promptOnly = checkCitations({
    cwd,
    citedPaths: ["docs/plan.md"],
    observedPaths: [],
    promptPaths: ["docs/plan.md"],
  });
  assert.equal(promptOnly.cited.length, 1);
});

test("checkFinalText rejects placeholders, empty text, and instruction echoes", () => {
  const source =
    "You are reviewing request rev_abc. Fetch every part with get_review_payload before calling submit_review. " +
    "Ignore every earlier Dot thread message and every earlier request_id; only request rev_abc is current. " +
    "Cite a file path you actually read and explain the concrete defect, the impact, and the smallest safe fix.";
  for (const text of ["", "   ", "auto", "AUTO.", "ping", "hello", "test"]) {
    expectProblem(() => checkFinalText(text, [source]), "anti_echo_rejected");
  }
  assert.equal(isInstructionEcho(source, [source]), true);
  const echoed = source.split(" ").slice(3, 30).join(" ");
  assert.equal(isInstructionEcho(echoed, [source]), true);
  expectProblem(() => checkFinalText(source, [source]), "anti_echo_rejected");
  const real =
    "The cache is invalidated before the write commits, so a failed write can leave a stale entry; move the invalidation after the commit in src/a.ts.";
  assert.equal(checkFinalText(real, [source]), real);
});
