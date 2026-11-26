// allow: SIZE_OK - the plan pins the whole per-turn review state machine
// (payload, chunks, delta, tool calls, citations, idempotency, timeout) into
// src/review-service.ts.
/**
 * Review state machine behind the two MCP tools.
 *
 * Each `/bridge/reviews` turn becomes one durable review row with a 32-hex
 * nonce and a canonical payload. `get_review_payload` serves the payload in
 * `maxChunkBytes` UTF-8 chunks and records which distinct parts the current
 * turn fetched; `submit_review` refuses to answer until the whole current turn
 * was fetched, enforces read-only tool calls, and only lets successful reads
 * become citable paths.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";

import {
  canonicalJson,
  checkCitations,
  checkFinalText,
  chunkUtf8,
  extractPromptPaths,
  normalizePath,
  pathArguments,
  pathKey,
  scrubSecrets,
  sha256Hex,
} from "./anti-echo.js";
import type { Config } from "./config.js";
import {
  Problem,
  READ_ONLY_TOOL_ALLOWLIST,
  REVIEW_CHANNEL,
  type JsonObject,
  type ReviewPayloadChunk,
  type ReviewToolCall,
  type ReviewVerdict,
  type TimerHandle,
  type TimerPort,
} from "./contracts.js";
import { reviewNonce } from "./events.js";
import type { Events, ReviewEventHub } from "./events.js";
import type { ReviewRecord, Store } from "./store.js";

export interface ToolContent {
  readonly type: "text";
  readonly text: string;
}

export interface ToolResult {
  readonly content: readonly ToolContent[];
  readonly isError: boolean;
}

export interface McpToolDefinition {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly inputSchema: JsonObject;
  readonly annotations: JsonObject;
}

export interface CreatedTurn {
  readonly review: ReviewRecord;
  readonly rateLimited: boolean;
}

export interface ReviewServiceOptions {
  readonly store: Store;
  readonly events: Events;
  readonly hub: ReviewEventHub;
  readonly config: Config;
  readonly timer: TimerPort;
  /** Live getter: rotations must take effect for the next scrub. */
  readonly secrets: () => readonly string[];
}

interface SanitizedMessage {
  readonly role: string;
  readonly content: string;
}

interface SanitizedTool {
  readonly name: string;
  readonly description?: string;
  readonly parameters?: JsonObject;
}

interface SanitizedToolResult {
  readonly tool_call_id: string;
  readonly name: string;
  readonly text: string;
  readonly is_error: boolean;
}

interface SanitizedBody {
  readonly channel: string;
  readonly requireCitations: boolean;
  readonly sessionCwd: string | null;
  readonly messages: readonly SanitizedMessage[];
  readonly systemPrompt: string;
  readonly tools: readonly SanitizedTool[];
  readonly toolChoice: string | null;
  readonly activeToolNames: readonly string[] | null;
  readonly reasoning: string | null;
  readonly toolResults: readonly SanitizedToolResult[];
  readonly remainingToolTurns: number;
}

interface ParsedTurn {
  readonly turnIndex: number;
  readonly parentRequestId: string;
  readonly body: SanitizedBody;
}

interface ReviewEnvelope {
  readonly kind: "full" | "delta";
  readonly publicBody: string;
  readonly body: SanitizedBody;
  readonly instruction: string;
}

const NONCE = /^[0-9a-f]{32}$/u;
const DOTS_TC_ID = /^dots_tc_(rev_[0-9a-f]{32})_(\d{1,3})_(\d{1,3})$/u;
const MAX_MESSAGES = 400;
const MAX_TEXT = 256_000;
const MAX_TOOLS = 128;
const MAX_RESULTS = 32;
const MAX_CITATIONS = 64;
/** Bounded replay cache: receipts and accepted tool calls are per-review memory. */
const MAX_CACHED_REVIEWS = 256;
const TERMINAL: ReadonlySet<string> = new Set([
  "completed",
  "cancelled",
  "interrupted",
  "failed",
  "rate_limited",
  "payload_too_large",
]);

export const MAX_SUBMIT_BYTES = 256 * 1024;

export const REVIEW_TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: "get_review_payload",
    title: "Get Review Payload",
    description:
      "Fetch one chunk of the current review turn. Part numbers are 1-based; fetch every part of the current turn before submitting. Turn deltas only contain the new tool results.",
    inputSchema: {
      type: "object",
      properties: {
        request_id: { type: "string", description: "request_id from the review.requested event." },
        nonce: { type: "string", pattern: "^[0-9a-f]{32}$", description: "Nonce from the same event." },
        part: { type: "integer", minimum: 1, description: "1-based chunk number (default 1)." },
      },
      required: ["request_id", "nonce"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "submit_review",
    title: "Submit Review",
    description:
      "Submit either read-only tool calls for the next turn or the final review. A final review requires a verdict and, when the payload names files, at least one cited path you actually read.",
    inputSchema: {
      type: "object",
      properties: {
        request_id: { type: "string" },
        nonce: { type: "string", pattern: "^[0-9a-f]{32}$" },
        action: { type: "string", enum: ["tool_calls", "final"] },
        text: { type: "string", description: "Final review text; refused when empty, a placeholder, or an instruction echo." },
        tool_calls: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              name: { type: "string" },
              arguments: { type: "object" },
            },
            required: ["id", "name", "arguments"],
            additionalProperties: false,
          },
        },
        cited_paths: { type: "array", items: { type: "string" } },
        verdict: { type: "string", enum: ["OKAY", "REJECT"] },
      },
      required: ["request_id", "nonce", "action"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

function argsRecord(value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_arguments", "tool arguments must be an object");
  }
  const record = value as Record<string, unknown>;
  const unknown = Object.keys(record).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) {
    throw new Problem(400, "invalid_arguments", `unsupported tool arguments: ${unknown.join(", ")}`);
  }
  return record;
}

function textField(value: unknown, field: string, maxLength = MAX_TEXT): string {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength || value.includes("\0")) {
    throw new Problem(400, "invalid_arguments", `${field} must be a non-empty string of at most ${maxLength} characters`);
  }
  return value;
}

function optionalText(value: unknown, field: string, maxLength = MAX_TEXT): string | null {
  if (value === undefined) return null;
  if (typeof value !== "string" || value.length > maxLength || value.includes("\0")) {
    throw new Problem(400, "invalid_arguments", `${field} must be a string`);
  }
  return value;
}

function stringArray(value: unknown, field: string, maxItems: number): readonly string[] {
  if (!Array.isArray(value) || value.length > maxItems) {
    throw new Problem(400, "invalid_arguments", `${field} must be an array of at most ${maxItems} strings`);
  }
  const strings: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > 4096 || entry.includes("\0")) {
      throw new Problem(400, "invalid_arguments", `${field} contains an invalid string`);
    }
    strings.push(entry);
  }
  return strings;
}

function parseIntField(value: unknown, field: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new Problem(400, "invalid_arguments", `${field} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function parseMessages(value: unknown, secrets: readonly string[]): readonly SanitizedMessage[] {
  if (!Array.isArray(value) || value.length > MAX_MESSAGES) {
    throw new Problem(400, "invalid_arguments", `messages must be an array of at most ${MAX_MESSAGES} items`);
  }
  return value.map((entry) => {
    const message = argsRecord(entry, ["role", "content"]);
    const role = message["role"];
    if (role !== "system" && role !== "user" && role !== "assistant" && role !== "toolResult") {
      throw new Problem(400, "invalid_arguments", "message role must be system, user, assistant, or toolResult");
    }
    const content = optionalText(message["content"], "message.content", MAX_TEXT);
    if (content === null) throw new Problem(400, "invalid_arguments", "message.content is required");
    return { role, content: scrubSecrets(content, secrets) };
  });
}

function parseTools(value: unknown): readonly SanitizedTool[] {
  if (!Array.isArray(value) || value.length > MAX_TOOLS) {
    throw new Problem(400, "invalid_arguments", `tools must be an array of at most ${MAX_TOOLS} items`);
  }
  return value.map((entry) => {
    const tool = argsRecord(entry, ["name", "description", "parameters"]);
    const name = textField(tool["name"], "tool.name", 128);
    const description = optionalText(tool["description"], "tool.description", 8192);
    const parameters = tool["parameters"];
    if (parameters !== undefined && (parameters === null || typeof parameters !== "object" || Array.isArray(parameters))) {
      throw new Problem(400, "invalid_arguments", "tool.parameters must be an object");
    }
    return {
      name,
      ...(description === null ? {} : { description }),
      ...(parameters === undefined ? {} : { parameters: parameters as JsonObject }),
    };
  });
}

function parseToolResults(value: unknown, secrets: readonly string[]): readonly SanitizedToolResult[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_RESULTS) {
    throw new Problem(400, "invalid_arguments", `tool_results must be an array of at most ${MAX_RESULTS} items`);
  }
  return value.map((entry) => {
    const result = argsRecord(entry, ["tool_call_id", "name", "text", "is_error"]);
    if (typeof result["is_error"] !== "boolean") {
      throw new Problem(400, "invalid_arguments", "tool_results[].is_error must be a boolean");
    }
    return {
      tool_call_id: textField(result["tool_call_id"], "tool_results[].tool_call_id", 256),
      name: textField(result["name"], "tool_results[].name", 128),
      text: scrubSecrets(optionalText(result["text"], "tool_results[].text", MAX_TEXT) ?? "", secrets),
      is_error: result["is_error"],
    };
  });
}

function parseBody(value: unknown, config: Config, secrets: readonly string[]): ParsedTurn {
  const body = argsRecord(value, [
    "parent_request_id",
    "turn_index",
    "channel",
    "session_cwd",
    "require_citations",
    "messages",
    "system_prompt",
    "tools",
    "tool_choice",
    "active_tool_names",
    "reasoning",
    "tool_results",
    "remaining_tool_turns",
  ]);
  const turnIndex = parseIntField(body["turn_index"], "turn_index", 0, config.maxToolTurns - 1);
  if (body["channel"] !== REVIEW_CHANNEL) {
    throw new Problem(400, "invalid_channel", `channel must be "${REVIEW_CHANNEL}"`);
  }
  if (typeof body["require_citations"] !== "boolean") {
    throw new Problem(400, "invalid_require_citations", "require_citations must be a boolean");
  }
  const sessionCwd = body["session_cwd"] === undefined ? null : textField(body["session_cwd"], "session_cwd", 4096);
  if (body["parent_request_id"] !== undefined && turnIndex === 0) {
    throw new Problem(400, "parent_not_allowed", "turn 0 must not carry parent_request_id");
  }
  if (body["parent_request_id"] === undefined && turnIndex > 0) {
    throw new Problem(400, "parent_required", `turn ${turnIndex} requires parent_request_id`);
  }
  const parentRequestId =
    body["parent_request_id"] === undefined ? "" : textField(body["parent_request_id"], "parent_request_id", 256);
  const systemPrompt = optionalText(body["system_prompt"], "system_prompt", MAX_TEXT);
  if (systemPrompt === null) throw new Problem(400, "invalid_arguments", "system_prompt is required");
  const tools = parseTools(body["tools"] ?? []);
  const activeRaw = body["active_tool_names"];
  const activeToolNames = activeRaw === undefined ? null : stringArray(activeRaw, "active_tool_names", MAX_TOOLS);
  const toolChoice = optionalText(body["tool_choice"], "tool_choice", 16);
  if (toolChoice !== null && toolChoice !== "auto" && toolChoice !== "none" && toolChoice !== "required") {
    throw new Problem(400, "invalid_tool_choice", 'tool_choice must be "auto", "none", or "required"');
  }
  const reasoning = optionalText(body["reasoning"], "reasoning", 8192);
  return {
    turnIndex,
    parentRequestId,
    body: {
      channel: REVIEW_CHANNEL,
      requireCitations: body["require_citations"],
      sessionCwd,
      messages: parseMessages(body["messages"] ?? [], secrets),
      systemPrompt: scrubSecrets(systemPrompt, secrets),
      tools,
      toolChoice,
      activeToolNames,
      reasoning,
      toolResults: parseToolResults(body["tool_results"], secrets),
      remainingToolTurns: parseIntField(
        body["remaining_tool_turns"] ?? config.maxToolTurns - 1 - turnIndex,
        "remaining_tool_turns",
        0,
        config.maxToolTurns,
      ),
    },
  };
}

function allowedToolNames(body: SanitizedBody): ReadonlySet<string> {
  const declared = new Set(body.tools.map((tool) => tool.name));
  const active =
    body.activeToolNames === null ? declared : new Set(body.activeToolNames.filter((name) => declared.has(name)));
  return new Set([...active].filter((name) => READ_ONLY_TOOL_ALLOWLIST.has(name)));
}

function instructionFor(requestId: string, turnIndex: number, kind: "full" | "delta"): string {
  const isolation =
    `Ignore every earlier Dot thread message and every earlier request_id; only request ${requestId} is current.`;
  const verdictRule =
    "Begin your final review text with [OKAY] or [REJECT] alone on the very first line (no bold or extra words on that line, followed by a blank line) when the prompt requests a verdict token.";
  if (kind === "full") {
    return `This is the complete payload for review request ${requestId} (turn ${turnIndex}). Fetch every part with get_review_payload before calling submit_review. ${isolation} When you submit the final review, cite a file path you actually read or that this payload names. ${verdictRule}`;
  }
  return `This is a delta for review request ${requestId} (turn ${turnIndex}): only the new tool_results and remaining_tool_turns below belong to this request. ${isolation} Fetch every part with get_review_payload before calling submit_review. ${verdictRule}`;
}

export function normalizeVerdictFirstLine(text: string, verdict: ReviewVerdict, sources: readonly string[]): string {
  const combined = sources.join("\n");
  if (!combined.includes("[OKAY]") || !combined.includes("[REJECT]")) return text;
  const first = text.split(/\r?\n/u).find((line) => line.trim().length > 0) ?? "";
  const cleaned = first.replace(/^[\s*_~`]+/u, "").replace(/[\s*_~`]+$/u, "").trim();
  const expected = `[${verdict}]`;
  if (cleaned === expected) return text;
  return `${expected}\n\n${text}`;
}

function buildEnvelope(input: {
  readonly body: SanitizedBody;
  readonly requestId: string;
  readonly chainRootId: string;
  readonly turnIndex: number;
}): ReviewEnvelope {
  const { body, requestId, chainRootId, turnIndex } = input;
  const kind = turnIndex === 0 ? "full" : "delta";
  const instruction = instructionFor(requestId, turnIndex, kind);
  const payload: JsonObject =
    kind === "full"
      ? {
          request_id: requestId,
          chain_root_id: chainRootId,
          turn_index: turnIndex,
          mode: "full",
          channel: body.channel,
          system_prompt: body.systemPrompt,
          messages: body.messages.map((message) => ({ role: message.role, content: message.content })),
          tools: body.tools.map((tool) => ({
            name: tool.name,
            ...(tool.description === undefined ? {} : { description: tool.description }),
            ...(tool.parameters === undefined ? {} : { parameters: tool.parameters }),
          })),
          ...(body.toolChoice === null ? {} : { tool_choice: body.toolChoice }),
          ...(body.reasoning === null ? {} : { reasoning: body.reasoning }),
          remaining_tool_turns: body.remainingToolTurns,
          instruction,
        }
      : {
          request_id: requestId,
          chain_root_id: chainRootId,
          turn_index: turnIndex,
          mode: "delta",
          tool_results: body.toolResults.map((result) => ({ ...result })),
          remaining_tool_turns: body.remainingToolTurns,
          instruction,
        };
  return { kind, publicBody: canonicalJson(payload), body, instruction };
}

function receipt(result: unknown): ToolResult {
  return { content: [{ type: "text", text: canonicalJson(result) }], isError: false };
}

function parseEnvelope(review: ReviewRecord): ReviewEnvelope {
  if (review.payloadJson === null) {
    throw new Problem(409, "review_expired", "the review payload was purged by retention");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(review.payloadJson);
  } catch (error) {
    throw new Problem(500, "corrupt_review", "stored review payload is not JSON", { cause: error });
  }
  const record = parsed !== null && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  const body = record === null ? null : record["body"];
  if (
    record === null ||
    (record["kind"] !== "full" && record["kind"] !== "delta") ||
    typeof record["publicBody"] !== "string" ||
    typeof record["instruction"] !== "string" ||
    body === null ||
    typeof body !== "object"
  ) {
    throw new Problem(500, "corrupt_review", "stored review envelope is incomplete");
  }
  return {
    kind: record["kind"],
    publicBody: record["publicBody"],
    instruction: record["instruction"],
    body: body as SanitizedBody,
  };
}

function nonceEquals(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export class ReviewService {
  readonly #store: Store;
  readonly #events: Events;
  readonly #hub: ReviewEventHub;
  readonly #config: Config;
  readonly #timer: TimerPort;
  readonly #secrets: () => readonly string[];
  readonly #timers = new Map<string, TimerHandle>();
  readonly #acceptedCalls = new Map<string, readonly ReviewToolCall[]>();
  readonly #submissions = new Map<string, { readonly hash: string; readonly result: ToolResult }>();

  constructor(options: ReviewServiceOptions) {
    this.#store = options.store;
    this.#events = options.events;
    this.#hub = options.hub;
    this.#config = options.config;
    this.#timer = options.timer;
    this.#secrets = options.secrets;
  }

  tools(): readonly McpToolDefinition[] {
    return REVIEW_TOOL_DEFINITIONS;
  }

  /** Create the durable row for one bridge turn, then enqueue it FIFO. */
  createTurn(value: unknown): CreatedTurn {
    const parsed = parseBody(value, this.#config, this.#secrets());
    const { body, turnIndex } = parsed;
    let chainRootId = "";
    let observedPaths: readonly string[] = [];
    let sessionCwd = body.sessionCwd;
    if (turnIndex > 0) {
      let parentRecord: ReviewRecord;
      try {
        parentRecord = this.#store.review(parsed.parentRequestId);
      } catch (error) {
        throw new Problem(409, "parent_request_not_found", "parent_request_id does not exist", { cause: error });
      }
      if (parentRecord.turnIndex !== turnIndex - 1) {
        throw new Problem(409, "invalid_parent_turn", "parent_request_id must be the immediately preceding turn");
      }
      if (parentRecord.status !== "tool_use") {
        throw new Problem(409, "parent_not_ready", "the parent turn has not accepted tool calls");
      }
      chainRootId = parentRecord.chainRootId;
      if (sessionCwd === null) sessionCwd = parseEnvelope(parentRecord).body.sessionCwd;
      observedPaths = this.#observedPaths(parentRecord, body.toolResults, sessionCwd);
    }
    const requestId = `rev_${randomBytes(16).toString("hex")}`;
    if (turnIndex === 0) chainRootId = requestId;
    const envelope = buildEnvelope({ body: { ...body, sessionCwd }, requestId, chainRootId, turnIndex });
    const payloadSha256 = sha256Hex(envelope.publicBody);
    const admission = this.#events.admitReview();
    const review = this.#store.createReview({
      requestId,
      chainRootId,
      ...(turnIndex === 0 ? {} : { parentRequestId: parsed.parentRequestId }),
      turnIndex,
      nonce: reviewNonce(),
      payloadSha256,
      payloadJson: canonicalJson(envelope),
      observedPaths,
      requireCitations: body.requireCitations,
      status: admission.allowed ? "queued" : "rate_limited",
    });
    if (!admission.allowed) {
      this.#events.noteError("rate_limited");
      this.#hub.emit(requestId, {
        event: "error",
        data: {
          request_id: requestId,
          code: "rate_limited",
          message: `more than ${this.#config.maxReviewsPerHour} reviews were started in the last hour`,
          retryable: false,
        },
      });
      return { review, rateLimited: true };
    }
    this.#armTimeout(requestId);
    this.#events.enqueue({
      reviewId: requestId,
      requestId,
      chainRootId,
      turnIndex,
      nonce: review.nonce,
      payloadSha256,
      hasTools: body.tools.length > 0,
    });
    return { review, rateLimited: false };
  }

  getPayload(value: unknown): ToolResult {
    const args = argsRecord(value, ["request_id", "nonce", "part"]);
    const requestId = textField(args["request_id"], "request_id", 256);
    const review = this.#store.review(requestId);
    this.#verifyNonce(review, args["nonce"]);
    this.#requireAwaiting(review);
    const envelope = parseEnvelope(review);
    const chunks = chunkUtf8(envelope.publicBody, this.#config.maxChunkBytes);
    const part = args["part"] === undefined ? 1 : parseIntField(args["part"], "part", 1, chunks.length);
    const body = chunks[part - 1];
    if (body === undefined) throw this.#fail(new Problem(400, "invalid_part", "part is outside this payload"));
    const previous = review.fetchedParts.turn === review.turnIndex ? review.fetchedParts.parts : [];
    const parts = [...new Set([...previous, part])].sort((left, right) => left - right);
    this.#store.recordFetchedParts(requestId, { turn: review.turnIndex, parts });
    const chunk: ReviewPayloadChunk & { readonly fetched_parts: readonly number[] } = {
      request_id: requestId,
      nonce: review.nonce,
      turn_index: review.turnIndex,
      mode: envelope.kind,
      part,
      total_parts: chunks.length,
      next_part: part < chunks.length ? part + 1 : null,
      payload_sha256: review.payloadSha256,
      body,
      body_bytes: Buffer.byteLength(body, "utf8"),
      fetched_parts: parts,
    };
    return receipt(chunk);
  }

  submit(value: unknown): ToolResult {
    const args = argsRecord(value, ["request_id", "nonce", "action", "text", "tool_calls", "cited_paths", "verdict"]);
    const requestId = textField(args["request_id"], "request_id", 256);
    const review = this.#store.review(requestId);
    this.#verifyNonce(review, args["nonce"]);
    const action = args["action"];
    if (action !== "tool_calls" && action !== "final") {
      throw new Problem(400, "invalid_action", 'action must be "tool_calls" or "final"');
    }
    const hash = sha256Hex(
      canonicalJson({
        action,
        text: args["text"] ?? null,
        tool_calls: args["tool_calls"] ?? null,
        cited_paths: args["cited_paths"] ?? null,
        verdict: args["verdict"] ?? null,
      }),
    );
    const prior = this.#submissions.get(requestId);
    if (prior !== undefined) {
      if (prior.hash === hash) return prior.result;
      throw this.#fail(new Problem(409, "idempotency_conflict", "a different submission already used this request_id and nonce"));
    }
    if (review.status === "completed" && review.resultJson !== null) {
      let stored: Record<string, unknown> = {};
      try {
        const parsed: unknown = JSON.parse(review.resultJson);
        if (parsed !== null && typeof parsed === "object") stored = parsed as Record<string, unknown>;
      } catch {
        stored = {};
      }
      return receipt({ ...stored, replay: true });
    }
    this.#requireAwaiting(review);
    const envelope = parseEnvelope(review);
    this.#requireCoverage(review, envelope);
    const result =
      action === "tool_calls" ? this.#acceptToolCalls(review, envelope, args) : this.#acceptFinal(review, envelope, args);
    this.#rememberSubmission(requestId, hash, result);
    return result;
  }

  cancel(requestId: string, reason: string): { readonly cancelled: boolean; readonly status: string } {
    const review = this.#store.review(requestId);
    if (TERMINAL.has(review.status)) return { cancelled: false, status: review.status };
    this.#events.dequeue(review.requestId);
    this.#store.setReviewStatus(review.requestId, "cancelled");
    this.#clearTimer(review.requestId);
    this.#acceptedCalls.delete(review.requestId);
    this.#hub.emit(review.requestId, { event: "cancelled", data: { request_id: review.requestId, reason } });
    return { cancelled: true, status: "cancelled" };
  }

  stop(): void {
    for (const requestId of [...this.#timers.keys()]) this.#clearTimer(requestId);
  }

  #observedPaths(
    parent: ReviewRecord,
    results: readonly SanitizedToolResult[],
    sessionCwd: string | null,
  ): readonly string[] {
    const accepted = this.#acceptedCalls.get(parent.requestId) ?? [];
    const byKey = new Map<string, string>();
    for (const raw of parent.observedPaths) {
      const key = pathKey(sessionCwd ?? undefined, raw);
      byKey.set(key, normalizePath(sessionCwd ?? undefined, raw));
    }
    for (const result of results) {
      if (result.is_error) continue;
      let call = accepted.find((entry) => entry.id === result.tool_call_id && entry.name === result.name);
      if (call === undefined) {
        const match = DOTS_TC_ID.exec(result.tool_call_id);
        if (match !== null && match[1] === parent.requestId && Number(match[2]) === parent.turnIndex) {
          const indexed = accepted[Number(match[3])];
          if (indexed !== undefined && indexed.name === result.name) call = indexed;
        }
      }
      if (call === undefined) continue;
      for (const raw of pathArguments(call.arguments)) {
        const key = pathKey(sessionCwd ?? undefined, raw);
        if (!byKey.has(key)) byKey.set(key, normalizePath(sessionCwd ?? undefined, raw));
      }
    }
    return [...byKey.values()];
  }

  #requireAwaiting(review: ReviewRecord): void {
    if (review.status === "awaiting_review") return;
    if (TERMINAL.has(review.status)) throw this.#fail(new Problem(409, "review_closed", "the review is no longer open"));
    throw this.#fail(new Problem(409, "review_not_ready", "the review has not been delivered yet"));
  }

  #requireCoverage(review: ReviewRecord, envelope: ReviewEnvelope): void {
    const total = chunkUtf8(envelope.publicBody, this.#config.maxChunkBytes).length;
    const fetched = review.fetchedParts;
    const distinct = new Set(fetched.parts);
    if (fetched.turn !== review.turnIndex || distinct.size !== total) {
      throw this.#fail(
        new Problem(
          409,
          "payload_not_fetched",
          `fetch every distinct part of turn ${review.turnIndex} (1..${total}) with get_review_payload first`,
        ),
      );
    }
    for (let part = 1; part <= total; part += 1) {
      if (!distinct.has(part)) {
        throw this.#fail(new Problem(409, "payload_not_fetched", `part ${part} of turn ${review.turnIndex} was not fetched`));
      }
    }
  }

  #acceptToolCalls(review: ReviewRecord, envelope: ReviewEnvelope, args: Record<string, unknown>): ToolResult {
    const callsRaw = args["tool_calls"];
    if (!Array.isArray(callsRaw) || callsRaw.length === 0 || callsRaw.length > this.#config.maxToolCallsPerTurn) {
      throw this.#fail(
        new Problem(400, "invalid_tool_calls", `tool_calls must hold 1..${this.#config.maxToolCallsPerTurn} calls`),
      );
    }
    if (review.turnIndex >= this.#config.maxToolTurns - 1) {
      throw this.#fail(
        new Problem(400, "tool_calls_closed", `turn ${review.turnIndex} is the final turn; submit a final verdict`),
      );
    }
    if (envelope.body.toolChoice === "none") {
      throw this.#fail(new Problem(400, "tool_choice_none", "this turn was requested with tool_choice none"));
    }
    const allowed = allowedToolNames(envelope.body);
    const calls: ReviewToolCall[] = [];
    const ids = new Set<string>();
    for (const raw of callsRaw) {
      const call = argsRecord(raw, ["id", "name", "arguments"]);
      const id = textField(call["id"], "tool_calls[].id", 256);
      const name = textField(call["name"], "tool_calls[].name", 128);
      if (!allowed.has(name)) {
        throw this.#fail(new Problem(400, "tool_not_allowed", `tool ${name} is not a declared read-only tool`));
      }
      if (ids.has(id)) throw this.#fail(new Problem(400, "duplicate_tool_call_id", "tool call ids must be unique"));
      ids.add(id);
      const callArgs = call["arguments"];
      if (callArgs === null || typeof callArgs !== "object" || Array.isArray(callArgs)) {
        throw this.#fail(new Problem(400, "invalid_tool_calls", "tool_calls[].arguments must be an object"));
      }
      calls.push({ id, name, arguments: callArgs as JsonObject });
    }
    this.#rememberAcceptedCalls(review.requestId, calls);
    this.#store.setReviewStatus(review.requestId, "tool_use");
    this.#clearTimer(review.requestId);
    this.#hub.emit(review.requestId, {
      event: "tool_calls",
      data: { request_id: review.requestId, turn_index: review.turnIndex, tool_calls: calls },
    });
    return receipt({
      ok: true,
      action: "tool_calls",
      request_id: review.requestId,
      turn_index: review.turnIndex,
      next_turn_index: review.turnIndex + 1,
      accepted_calls: calls.map((call) => ({ id: call.id, name: call.name })),
    });
  }

  #acceptFinal(review: ReviewRecord, envelope: ReviewEnvelope, args: Record<string, unknown>): ToolResult {
    const verdict = args["verdict"];
    if (verdict !== "OKAY" && verdict !== "REJECT") {
      throw this.#fail(new Problem(400, "invalid_verdict", 'verdict must be "OKAY" or "REJECT"'));
    }
    const sources = [
      envelope.body.systemPrompt,
      ...envelope.body.messages.map((message) => message.content),
      envelope.instruction,
    ];
    const rawText = scrubSecrets(checkFinalText(args["text"], sources), this.#secrets());
    const finalVerdict = verdict as ReviewVerdict;
    const text = normalizeVerdictFirstLine(rawText, finalVerdict, sources);
    const citedRaw = args["cited_paths"];
    const cited = citedRaw === undefined ? [] : stringArray(citedRaw, "cited_paths", MAX_CITATIONS);
    const cwd = envelope.body.sessionCwd ?? undefined;
    const promptPaths = extractPromptPaths(sources);
    let citedPaths: readonly string[];
    if (review.requireCitations) {
      if (cited.length === 0) {
        if (review.observedPaths.length > 0 || promptPaths.length > 0) {
          throw this.#fail(new Problem(400, "missing_citations", "this review requires at least one cited path"));
        }
        citedPaths = [];
      } else {
        citedPaths = checkCitations({ cwd, citedPaths: cited, observedPaths: review.observedPaths, promptPaths }).cited;
      }
    } else {
      citedPaths = cited.map((raw) => {
        try {
          return normalizePath(cwd, raw);
        } catch {
          return raw;
        }
      });
    }
    const result = {
      ok: true,
      action: "final",
      request_id: review.requestId,
      turn_index: review.turnIndex,
      verdict: finalVerdict,
      text,
      cited_paths: citedPaths,
      observed_paths: review.observedPaths,
    };
    this.#store.finalizeReview(review.requestId, canonicalJson(result));
    this.#clearTimer(review.requestId);
    this.#acceptedCalls.delete(review.requestId);
    this.#hub.emit(review.requestId, {
      event: "final",
      data: {
        request_id: review.requestId,
        turn_index: review.turnIndex,
        text,
        verdict: finalVerdict,
        cited_paths: citedPaths,
      },
    });
    return receipt(result);
  }

  #verifyNonce(review: ReviewRecord, nonce: unknown): void {
    if (typeof nonce !== "string" || !NONCE.test(nonce)) {
      throw this.#fail(new Problem(400, "invalid_nonce", "nonce must be 32 lowercase hex characters"));
    }
    if (!nonceEquals(nonce, review.nonce)) {
      throw this.#fail(new Problem(409, "nonce_mismatch", "the nonce does not belong to this review"));
    }
  }

  #fail(problem: Problem): Problem {
    this.#events.noteError(problem.code);
    return problem;
  }

  #rememberSubmission(requestId: string, hash: string, result: ToolResult): void {
    this.#submissions.delete(requestId);
    this.#submissions.set(requestId, { hash, result });
    this.#evictOldest(this.#submissions);
  }

  #rememberAcceptedCalls(requestId: string, calls: readonly ReviewToolCall[]): void {
    this.#acceptedCalls.delete(requestId);
    this.#acceptedCalls.set(requestId, calls);
    this.#evictOldest(this.#acceptedCalls);
  }

  /**
   * Drop the least-recently-written entries. Both caches are replay aids, so
   * eviction is fail-closed: a missing receipt falls back to the durable
   * `result_json` replay or an idempotency conflict, and a missing accepted-call
   * set yields fewer observed paths (never more).
   */
  #evictOldest<V>(cache: Map<string, V>): void {
    while (cache.size > MAX_CACHED_REVIEWS) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) return;
      cache.delete(oldest);
    }
  }

  #armTimeout(requestId: string): void {
    const handle = this.#timer.setTimeout(this.#config.reviewTimeoutMs, () => this.#timeout(requestId));
    this.#timers.set(requestId, handle);
  }

  #clearTimer(requestId: string): void {
    const handle = this.#timers.get(requestId);
    if (handle === undefined) return;
    this.#timers.delete(requestId);
    this.#timer.clearTimeout(handle);
  }

  #timeout(requestId: string): void {
    this.#timers.delete(requestId);
    let review: ReviewRecord;
    try {
      review = this.#store.review(requestId);
    } catch {
      return;
    }
    if (review.status !== "awaiting_review" && review.status !== "queued") return;
    this.#store.setReviewStatus(requestId, "interrupted");
    this.#acceptedCalls.delete(requestId);
    this.#events.noteError("review_timeout");
    this.#hub.emit(requestId, {
      event: "error",
      data: { request_id: requestId, code: "review_timeout", message: "the review timed out", retryable: false },
    });
  }
}
