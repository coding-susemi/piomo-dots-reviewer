/**
 * Wire contracts shared by the review bridge, the MCP handler, and the PiOMO
 * extension. This module holds types, constants, and one error class only: it
 * performs no I/O, so every consumer compiles it unchanged.
 */

/** MCP protocol revision the stateless OpenAI connector negotiates. */
export const MCP_PROTOCOL_VERSION = "2026-07-28" as const;

/** Identity reported by `/bridge/health` and used as the MCP server name. */
export const MCP_SERVER_NAME = "dots-reviewer-bridge" as const;

/** Bridge channel name carried by every review request. */
export const REVIEW_CHANNEL = "dots-reviewer" as const;

/** MCP event name the Semi-dot VM subscribes to. */
export const REVIEW_REQUESTED_EVENT = "review.requested" as const;

/**
 * Tools a review turn may request. Anything else (`bash`, `edit`, `write`, ...)
 * is refused with `isError: true` by the bridge and the extension.
 */
export const READ_ONLY_TOOL_ALLOWLIST: ReadonlySet<string> = new Set([
  "read",
  "grep",
  "find",
  "ls",
  "lsp_diagnostics",
  "lsp_goto_definition",
  "lsp_find_references",
  "lsp_symbols",
]);

export type JsonPrimitive = string | number | boolean | null;

export type JsonValue = JsonPrimitive | readonly JsonValue[] | { readonly [key: string]: JsonValue };

export interface JsonObject {
  readonly [key: string]: JsonValue;
}

/**
 * Boundary error carrying the HTTP status and stable machine code the bridge
 * and CLI surface instead of an opaque message string.
 */
export class Problem extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string = code, options?: ErrorOptions) {
    super(message, options);
    this.name = "Problem";
    this.status = status;
    this.code = code;
  }
}

export type ReviewVerdict = "OKAY" | "REJECT";

export type ReviewAction = "tool_calls" | "final";

export type ReviewToolChoice = "auto" | "none" | "required";

/**
 * Durable review state. `awaiting_review` is re-entered between tool turns.
 */
export type ReviewStatus =
  | "queued"
  | "awaiting_review"
  | "tool_use"
  | "completed"
  | "cancelled"
  | "interrupted"
  | "failed"
  | "rate_limited"
  | "payload_too_large";

export type ReviewMessageRole = "system" | "user" | "assistant" | "toolResult";

export interface ReviewMessage {
  readonly role: ReviewMessageRole;
  readonly content: string;
}

export interface ReviewToolSpec {
  readonly name: string;
  readonly description?: string;
  readonly parameters?: JsonObject;
}

export interface ReviewToolCall {
  readonly id: string;
  readonly name: string;
  readonly arguments: JsonObject;
}

export interface ReviewToolResult {
  readonly tool_call_id: string;
  readonly name: string;
  readonly text: string;
  readonly is_error: boolean;
}

export interface ReviewUsage {
  readonly input_tokens: number;
  readonly output_tokens: number;
}

/** Body of `POST /bridge/reviews`; one request per tool turn. */
export interface ReviewRequestBody {
  readonly parent_request_id?: string;
  readonly turn_index: number;
  readonly channel: typeof REVIEW_CHANNEL;
  readonly session_cwd?: string;
  readonly require_citations: boolean;
  readonly messages: readonly ReviewMessage[];
  readonly system_prompt: string;
  readonly tools: readonly ReviewToolSpec[];
  readonly tool_choice?: ReviewToolChoice;
  readonly active_tool_names?: readonly string[];
  readonly reasoning?: string;
  readonly tool_results?: readonly ReviewToolResult[];
  readonly remaining_tool_turns: number;
}

/** One `get_review_payload` response, split to fit the MCP output budget. */
export interface ReviewPayloadChunk {
  readonly request_id: string;
  readonly nonce: string;
  readonly turn_index: number;
  readonly mode: "full" | "delta";
  readonly part: number;
  readonly total_parts: number;
  readonly next_part: number | null;
  readonly payload_sha256: string;
  readonly body: string;
  readonly body_bytes: number;
}

export interface SseQueuedEvent {
  readonly request_id: string;
  readonly chain_root_id: string;
  readonly turn_index: number;
  readonly position: number;
}

export interface SseDispatchedEvent {
  readonly request_id: string;
  readonly turn_index: number;
  readonly event_id: string;
  readonly attempt: number;
}

export interface SseToolCallsEvent {
  readonly request_id: string;
  readonly turn_index: number;
  readonly tool_calls: readonly ReviewToolCall[];
  readonly usage?: ReviewUsage;
}

export interface SseFinalEvent {
  readonly request_id: string;
  readonly turn_index: number;
  readonly text: string;
  readonly verdict: ReviewVerdict;
  readonly cited_paths: readonly string[];
  readonly usage?: ReviewUsage;
}

export interface SseErrorEvent {
  readonly request_id?: string;
  readonly code: string;
  readonly message: string;
  readonly retryable: false;
}

export interface SseCancelledEvent {
  readonly request_id: string;
  readonly reason: string;
}

export interface SseEventMap {
  readonly queued: SseQueuedEvent;
  readonly dispatched: SseDispatchedEvent;
  readonly tool_calls: SseToolCallsEvent;
  readonly final: SseFinalEvent;
  readonly error: SseErrorEvent;
  readonly cancelled: SseCancelledEvent;
}

export type SseEventName = keyof SseEventMap;

/** Named SSE frame with its payload correlated to the event name. */
export type SseEvent = {
  [K in SseEventName]: { readonly event: K; readonly data: SseEventMap[K] };
}[SseEventName];

export type BridgeState = "ready" | "no_active_subscription" | "subscription_disabled" | "pairing_window_closed";

/** Authenticated `/bridge/status` reply consumed by `/dots-status` and `cli status`. */
export interface BridgeStatusResponse {
  readonly state: BridgeState;
  readonly subscriptionCount: number;
  readonly activePairingUntil: number | null;
  readonly inFlightRequestId: string | null;
  readonly queuedCount: number;
  readonly hourlyCount: number;
  readonly lastErrorCode: string | null;
  readonly maskedMcpUrl: string | null;
}

export type TransportMethod = "GET" | "POST";

export interface TransportRequest {
  readonly url: URL;
  readonly method: TransportMethod;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

export interface TransportResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

/**
 * Outbound HTTP seam. Production code injects the SSRF-pinned transport; tests
 * inject a loopback transport. Both sign with Standard Webhooks HMAC.
 */
export interface Transport {
  readonly request: (request: TransportRequest) => Promise<TransportResponse>;
}

/** Injected time source: every TTL, window, and retry decision reads this. */
export interface Clock {
  readonly now: () => number;
}

/** Injected delay: retry backoff, lock re-probe, and pairing waits. */
export interface Sleep {
  readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
}

/** Opaque handle owned by whichever `TimerPort` implementation issued it. */
export type TimerHandle = unknown;

/** Injected timer source for SSE keepalives, sessions, and retention sweeps. */
export interface TimerPort {
  readonly setTimeout: (ms: number, handler: () => void) => TimerHandle;
  readonly clearTimeout: (handle: TimerHandle) => void;
  readonly setInterval: (ms: number, handler: () => void) => TimerHandle;
  readonly clearInterval: (handle: TimerHandle) => void;
}
