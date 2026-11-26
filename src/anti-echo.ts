/**
 * Payload integrity helpers: canonical JSON, SHA-256, UTF-8 chunking, secret
 * scrubbing, path canonicalisation, prompt-path extraction, citation matching,
 * and the anti-echo gate. Pure functions only; every rejection is a `Problem`
 * carrying the stable code the bridge surfaces.
 */
import { createHash } from "node:crypto";
import { resolve } from "node:path";

import { Problem } from "./contracts.js";
import type { JsonObject } from "./contracts.js";

const PARROT_LITERALS: ReadonlySet<string> = new Set(["auto", "ping", "hello", "test"]);

const INSTRUCTION_WINDOW_TOKENS = 20;

const SECRET_PATTERNS: readonly (readonly [RegExp, string])[] = [
  [/\/mcp-[0-9a-fA-F]{64}/gu, "/mcp-[redacted]"],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{16,256}=*/gu, "Bearer [redacted]"],
  [/\bwhsec_[A-Za-z0-9+/]{24,88}={0,2}/gu, "whsec_[redacted]"],
  [/\bsk-[A-Za-z0-9_-]{20,}/gu, "sk-[redacted]"],
  [/\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}/gu, "[redacted]"],
  [/("(?:api[_-]?key|apiKey|secret|token|access_token|refresh_token|password)"\s*:\s*")[^"]{8,}(")/gu, "$1[redacted]$2"],
  [/((?:api[_-]?key|secret|token|password)["']?\s*[:=]\s*)(?!Bearer )["']?[A-Za-z0-9._~+/-]{20,}["']?/gu, "$1[redacted]"],
];

const PROMPT_PATH =
  /(?:[A-Za-z]:[\\/]|\/)?[A-Za-z0-9_.@-]+(?:[\\/][A-Za-z0-9_.@-]+)*[\\/][A-Za-z0-9_.@-]+\.[A-Za-z0-9]{1,8}/gu;

const PATH_ARG_KEYS: ReadonlySet<string> = new Set([
  "path",
  "file",
  "filePath",
  "file_path",
  "dir",
  "directory",
  "filename",
  "file_name",
]);

/** Deterministic JSON: object keys sorted at every depth, `undefined` dropped. */
export function canonicalJson(value: unknown): string {
  if (value === undefined) throw new Problem(400, "invalid_json_value", "undefined is not valid canonical JSON");
  if (value === null || typeof value !== "object") {
    const text = JSON.stringify(value);
    if (text === undefined) throw new Problem(400, "invalid_json_value", "value is not valid canonical JSON");
    return text;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, entry]) => entry !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonicalJson(entry)}`).join(",")}}`;
}

/** Lowercase hex SHA-256 of the UTF-8 bytes. */
export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Split text into chunks of at most `maxBytes` UTF-8 bytes without cutting a
 * code point, so every chunk decodes cleanly on the MCP client side.
 */
export function chunkUtf8(text: string, maxBytes: number): readonly string[] {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new Problem(400, "invalid_chunk_size", "chunk size must be a positive integer");
  }
  const chunks: string[] = [];
  let current = "";
  let bytes = 0;
  for (const char of text) {
    const size = Buffer.byteLength(char, "utf8");
    if (bytes + size > maxBytes && current.length > 0) {
      chunks.push(current);
      current = "";
      bytes = 0;
    }
    current += char;
    bytes += size;
  }
  chunks.push(current);
  return chunks;
}

/** Replace live secrets and well-known token shapes with `[redacted]`. */
export function scrubSecrets(text: string, secrets: readonly string[] = []): string {
  let scrubbed = text;
  for (const secret of secrets) {
    if (secret.length < 8) continue;
    scrubbed = scrubbed.split(secret).join("[redacted]");
  }
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    scrubbed = scrubbed.replace(pattern, replacement);
  }
  return scrubbed;
}

/** Canonicalise a cited path against the review cwd: forward slashes, drive case. */
export function normalizePath(cwd: string | undefined, raw: string): string {
  if (typeof raw !== "string") throw new Problem(400, "invalid_path", "path must be a string");
  const trimmed = raw.trim().replace(/^[`"']+/u, "").replace(/[`"']+$/u, "");
  if (trimmed.length === 0 || trimmed.length > 4096 || trimmed.includes("\0")) {
    throw new Problem(400, "invalid_path", "path must be a non-empty string of at most 4096 characters");
  }
  const resolved = resolve(cwd === undefined ? process.cwd() : cwd, trimmed.replaceAll("\\", "/"));
  const forward = resolved.replaceAll("\\", "/");
  return /^[a-z]:\//u.test(forward) ? `${forward[0]?.toUpperCase() ?? ""}${forward.slice(1)}` : forward;
}

/** Comparison key: Windows paths compare case-insensitively. */
export function pathKey(cwd: string | undefined, raw: string): string {
  const normalized = normalizePath(cwd, raw);
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

/** Every path-like argument of an approved tool call. */
export function pathArguments(args: JsonObject): readonly string[] {
  const paths: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (!PATH_ARG_KEYS.has(key) || typeof value !== "string") continue;
    const trimmed = value.trim();
    if (trimmed.length > 0 && trimmed.length <= 4096 && !trimmed.includes("\0")) paths.push(trimmed);
  }
  return paths;
}

function dedupe(values: readonly string[]): readonly string[] {
  return [...new Set(values)];
}

/**
 * File-looking paths quoted in the prompt or messages. URLs are skipped; the
 * bridge only uses these to decide whether citations are required at all.
 */
export function extractPromptPaths(texts: readonly string[]): readonly string[] {
  const found: string[] = [];
  for (const raw of texts) {
    const text = raw.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/giu, " ");
    for (const match of text.matchAll(PROMPT_PATH)) {
      const value = match[0];
      const index = match.index ?? 0;
      const before = text.slice(Math.max(0, index - 8), index);
      if (before.includes("://") || value.startsWith("mcp-") || found.length >= 100) continue;
      found.push(value);
    }
  }
  return dedupe(found);
}

export interface CitationInput {
  readonly cwd: string | undefined;
  readonly citedPaths: readonly string[];
  readonly observedPaths: readonly string[];
  readonly promptPaths: readonly string[];
}

export interface CitationResult {
  readonly cited: readonly string[];
  readonly fromObserved: readonly string[];
  readonly evidence: readonly string[];
}

/**
 * Validate final citations. Every cited path must resolve to a path the review
 * actually saw (`observedPaths`) or that the prompt named (`promptPaths`); at
 * least one citation must come from the required set (successful reads first,
 * prompt paths when no read succeeded). Fabricated and missing citations are
 * rejected with distinct codes.
 */
export function checkCitations(input: CitationInput): CitationResult {
  if (input.citedPaths.length === 0) {
    throw new Problem(400, "missing_citations", "at least one cited path is required for this review");
  }
  const observedByKey = new Map<string, string>();
  for (const raw of input.observedPaths) observedByKey.set(pathKey(input.cwd, raw), normalizePath(input.cwd, raw));
  const promptByKey = new Map<string, string>();
  for (const raw of input.promptPaths) promptByKey.set(pathKey(input.cwd, raw), normalizePath(input.cwd, raw));
  const required = observedByKey.size > 0 ? observedByKey : promptByKey;

  const cited: string[] = [];
  const citedKeys: string[] = [];
  const fromObserved: string[] = [];
  for (const raw of input.citedPaths) {
    const key = pathKey(input.cwd, raw);
    const observed = observedByKey.get(key);
    const prompted = promptByKey.get(key);
    const canonical = observed ?? prompted;
    if (canonical === undefined) {
      throw new Problem(400, "fabricated_citation", "a cited path was never observed or named by the review prompt");
    }
    if (!citedKeys.includes(key)) {
      citedKeys.push(key);
      cited.push(canonical);
    }
    if (observed !== undefined && !fromObserved.includes(observed)) fromObserved.push(observed);
  }
  if (!citedKeys.some((key) => required.has(key))) {
    throw new Problem(400, "missing_citations", "at least one cited path must come from a successful read or the prompt");
  }
  return { cited, fromObserved, evidence: dedupe([...observedByKey.values(), ...promptByKey.values()]) };
}

function normalizedWords(text: string): readonly string[] {
  return text.toLowerCase().replace(/[^\p{L}\p{N}_./-]+/gu, " ").trim().split(/\s+/u).filter(Boolean);
}

/**
 * True when `text` copies a long contiguous run of an instruction source (or is
 * wholly contained in one), which is the precheck's known parrot failure mode.
 */
export function isInstructionEcho(text: string, sources: readonly string[]): boolean {
  const compact = text.toLowerCase().replace(/\s+/gu, " ").trim();
  if (compact.length === 0) return false;
  const words = normalizedWords(text);
  for (const source of sources) {
    const normalizedSource = source.toLowerCase().replace(/\s+/gu, " ").trim();
    if (compact.length >= 40 && normalizedSource.includes(compact)) return true;
    const sourceWords = normalizedWords(source);
    if (words.length < INSTRUCTION_WINDOW_TOKENS || sourceWords.length < INSTRUCTION_WINDOW_TOKENS) continue;
    const windows = new Set<string>();
    for (let index = 0; index + INSTRUCTION_WINDOW_TOKENS <= sourceWords.length; index += 1) {
      windows.add(sourceWords.slice(index, index + INSTRUCTION_WINDOW_TOKENS).join(" "));
    }
    for (let index = 0; index + INSTRUCTION_WINDOW_TOKENS <= words.length; index += 1) {
      if (windows.has(words.slice(index, index + INSTRUCTION_WINDOW_TOKENS).join(" "))) return true;
    }
  }
  return false;
}

/** Trimmed final text or a rejection for empty, parrot-literal, or echoed text. */
export function checkFinalText(text: unknown, sources: readonly string[]): string {
  if (typeof text !== "string") throw new Problem(400, "anti_echo_rejected", "final review text must be a string");
  const trimmed = text.trim();
  if (trimmed.length === 0) throw new Problem(400, "anti_echo_rejected", "final review text is empty");
  const words = trimmed.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  if (PARROT_LITERALS.has(words)) {
    throw new Problem(400, "anti_echo_rejected", "final review text repeats a placeholder literal");
  }
  if (isInstructionEcho(trimmed, sources)) {
    throw new Problem(400, "anti_echo_rejected", "final review text echoes the instructions instead of reviewing");
  }
  return trimmed;
}
