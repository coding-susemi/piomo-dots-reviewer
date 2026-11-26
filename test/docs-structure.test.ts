import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const REPO = fileURLToPath(new URL("../..", import.meta.url));
const DOC_PATH = join(REPO, "docs", "LIVE-ACTIVATION.md");

const REQUIRED_H2_HEADINGS = [
  "1. 준비 및 점검",
  "2. 터널 및 서버 실행",
  "3. 페어링 및 커넥터 등록",
  "4. 세미dot 구독 지시",
  "5. 상태 진단 및 오류 분류",
  "6. 시크릿 회전",
  "7. Stage-2 설치 및 복구",
  "8. 장애 복구 및 종료 체크리스트",
] as const;

const REQUIRED_TOKENS = [
  "cli doctor",
  "cli serve",
  "--tunnel ngrok",
  "--inspect=false",
  "cli pair",
  "review.requested",
  '{"channel":"dots-reviewer"}',
  "rotate-secret",
  "`--inspect` 없이",
  "--confirm-live",
  "--gate-b-receipt",
  '"gate": "B"',
  "--apply-omo-jsonc",
  "--rollback",
  "bridge_unreachable",
  "health_auth_mismatch",
  "no_active_subscription",
  "subscription_disabled",
  "pairing_window_closed",
  "anti_echo_rejected",
  "taskkill",
] as const;

const UNREDACTED_MCP_SECRET = /\/mcp-[0-9a-f]{64}/iu;
const H2_LINE = /^##\s+(?<heading>.+?)\s*$/gmu;

interface DocStructureReport {
  readonly ok: boolean;
  readonly missingHeadings: readonly string[];
  readonly missingTokens: readonly string[];
  readonly hasUnredactedSecret: boolean;
}

function inspectDocStructure(filePath: string): DocStructureReport {
  assert.equal(existsSync(filePath), true, `missing runbook file: ${filePath}`);
  const markdown = readFileSync(filePath, "utf8");
  const headings = new Set<string>();
  for (const match of markdown.matchAll(H2_LINE)) {
    const heading = match.groups?.["heading"];
    if (heading !== undefined) headings.add(heading);
  }
  const missingHeadings = REQUIRED_H2_HEADINGS.filter((heading) => !headings.has(heading));
  const missingTokens = REQUIRED_TOKENS.filter((token) => !markdown.includes(token));
  const hasUnredactedSecret = UNREDACTED_MCP_SECRET.test(markdown);
  return {
    ok: missingHeadings.length === 0 && missingTokens.length === 0 && !hasUnredactedSecret,
    missingHeadings,
    missingTokens,
    hasUnredactedSecret,
  };
}

const tempDirs: string[] = [];
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
});

function tempDocWithReplacement(target: string, replacement: string): string {
  const dir = mkdtempSync(join(tmpdir(), "dots-reviewer-docs-"));
  tempDirs.push(dir);
  const copyPath = join(dir, "LIVE-ACTIVATION.md");
  const original = readFileSync(DOC_PATH, "utf8");
  assert.equal(original.includes(target), true, `fixture precondition failed: ${target} not in doc`);
  writeFileSync(copyPath, original.replaceAll(target, replacement), "utf8");
  return copyPath;
}

test("LIVE-ACTIVATION.md exists, includes every H2 section and command token, and hides secrets", () => {
  const report = inspectDocStructure(DOC_PATH);
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.deepEqual(report.missingHeadings, []);
  assert.deepEqual(report.missingTokens, []);
  assert.equal(report.hasUnredactedSecret, false);
});

for (const token of ["cli pair", "--inspect=false", "--rollback"] as const) {
  test(`inspectDocStructure reports missing token when ${token} is removed from a temp copy`, () => {
    const copyPath = tempDocWithReplacement(token, "[removed]");
    const report = inspectDocStructure(copyPath);
    assert.equal(report.ok, false);
    assert.ok(report.missingTokens.includes(token), `expected ${token} in ${report.missingTokens.join(", ")}`);
  });
}

test("inspectDocStructure reports a missing H2 section heading on a temp copy", () => {
  const heading = REQUIRED_H2_HEADINGS[0];
  const copyPath = tempDocWithReplacement(`## ${heading}`, "### removed");
  const report = inspectDocStructure(copyPath);
  assert.equal(report.ok, false);
  assert.deepEqual(report.missingHeadings, [heading]);
});

test("inspectDocStructure rejects a temp copy containing an unredacted 64-hex MCP path", () => {
  const dir = mkdtempSync(join(tmpdir(), "dots-reviewer-docs-secret-"));
  tempDirs.push(dir);
  const copyPath = join(dir, "LIVE-ACTIVATION.md");
  const leaked = `/mcp-${"a".repeat(64)}`;
  writeFileSync(copyPath, `${readFileSync(DOC_PATH, "utf8")}\n${leaked}\n`, "utf8");
  const report = inspectDocStructure(copyPath);
  assert.equal(report.ok, false);
  assert.equal(report.hasUnredactedSecret, true);
});
