// allow: SIZE_OK - pure type declarations mirroring the host contracts; no executable logic.
/**
 * Structural mirror of the host contracts the dots-reviewer extension uses.
 *
 * Nothing here imports `@earendil-works/pi-ai` or `@code-yeongyu/senpi`: the
 * shapes are copied from `senpi/dist/core/extensions/types.d.ts`,
 * `senpi/dist/core/provider-composer.d.ts`, and `pi-ai/dist/{types,model}.d.ts`
 * so the adapter compiles and its tests run under plain Node 24 with neither
 * package installed. Values of these types are built by the host at runtime
 * (`dist/extension.js` injects the one function the adapter cannot own).
 */

export type JsonPrimitive = string | number | boolean | null;

export type JsonValue = JsonPrimitive | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/** Mutable-index object, matching pi-ai's `JsonObject` exactly. */
export interface JsonObject {
  [key: string]: JsonValue;
}

export type RetryFailureKind =
  | "abort"
  | "connection"
  | "timeout"
  | "empty-response"
  | "quota-exhausted"
  | "http-status"
  | "image-format"
  | "provider"
  | "refusal"
  | "sensitive"
  | "unknown";

export interface RetryFailure {
  readonly origin: string;
  readonly kind: RetryFailureKind;
  readonly message: string;
  readonly statusCode?: number;
  readonly providerCodes?: readonly string[];
  readonly finishReason?: string;
  readonly retryAfterMs?: number;
  readonly shouldRetry?: boolean;
}

export type RetryClassification =
  | { readonly verdict: "transient" }
  | { readonly verdict: "rate-limited" }
  | { readonly verdict: "terminal" };

export type RetryClassifier = (failure: RetryFailure) => RetryClassification;

export type RetryHintExtractor = (failure: RetryFailure) => number | undefined;

export type RetryJitterPolicy =
  | { readonly mode: "none" }
  | { readonly mode: "additive" | "subtractive"; readonly ratio: number };

export interface RetryBackoffPolicy {
  readonly baseDelayMs: number;
  readonly growthFactor: number;
  readonly perAttemptCapMs: number | null;
  readonly jitter: RetryJitterPolicy;
}

export interface RetryHintCeiling {
  readonly maxDelayMs: number | null;
  readonly onExceeded: "error-with-marker";
}

export interface RetryTieredHintDecision {
  readonly tier: string;
  readonly delayMs: number;
}

export type RetryTieredHintStrategy = (
  failure: RetryFailure,
  retryNumber: number,
  backoff: RetryBackoffPolicy,
  now: number,
) => RetryTieredHintDecision;

export type RetryServerHintPolicy =
  | {
      readonly mode: "override";
      readonly acceptZero: boolean;
      readonly ceiling: RetryHintCeiling;
    }
  | { readonly mode: "tiered"; readonly strategy: RetryTieredHintStrategy };

export interface RetryStagePolicy {
  readonly enabled: boolean;
  readonly maxRetries: number;
  readonly backoff: RetryBackoffPolicy;
  readonly extractServerHint: RetryHintExtractor;
  readonly serverHint: RetryServerHintPolicy;
  readonly classify: RetryClassifier;
}

export interface RetryPolicyProfile {
  readonly id: string;
  readonly providerRequest: RetryStagePolicy;
  readonly turn: RetryStagePolicy;
  readonly fallback: {
    readonly terminal: "immediate-if-eligible";
    readonly transient: "after-turn-budget";
    readonly rateLimited: "tiered" | "after-turn-budget";
    readonly resetBudgetOnModelChange: true;
  };
}

export interface ModelCost {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number;
  readonly cacheWrite: number;
}

export interface ProviderChatModelConfig {
  readonly id: string;
  readonly name: string;
  readonly api?: string;
  readonly baseUrl?: string;
  readonly reasoning: boolean;
  readonly input: readonly ("text" | "image" | "video")[];
  readonly contextWindow: number;
  readonly maxTokens: number;
  readonly cost: ModelCost;
}

export interface ProviderConfig {
  readonly name?: string;
  readonly baseUrl?: string;
  readonly apiKey?: string;
  readonly api?: string;
  readonly streamSimple?: PiStreamFunction;
  readonly retryPolicy?: RetryPolicyProfile;
  readonly models?: readonly ProviderChatModelConfig[];
  readonly localOnly?: boolean;
  fallbackEligible?(): boolean;
}

export type ThinkingLevel = "minimal" | "low" | "medium" | "high" | "xhigh" | "max";

export type ToolChoice = "auto" | "none";

export interface TextContent {
  type: "text";
  text: string;
  audience?: "model";
  textSignature?: string;
}

export interface ThinkingContent {
  type: "thinking";
  thinking: string;
  thinkingSignature?: string;
  redacted?: boolean;
}

export interface ImageContent {
  type: "image";
  data: string;
  mimeType: string;
}

export interface ToolCall {
  type: "toolCall";
  id: string;
  name: string;
  arguments: JsonObject;
  incomplete?: true;
  errorMessage?: string;
  thoughtSignature?: string;
  namespace?: string;
}

export interface ProviderNativeContent {
  type: "providerNative";
  subtype: string;
  raw: unknown;
}

export type AssistantContent = TextContent | ThinkingContent | ToolCall | ProviderNativeContent;

export interface Usage {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  totalTokens: number;
  cost: {
    input: number;
    output: number;
    cacheRead: number;
    cacheWrite: number;
    total: number;
  };
}

export type StopReason = "pending" | "stop" | "length" | "toolUse" | "error" | "aborted" | "deferred";

export interface AssistantMessage {
  role: "assistant";
  content: AssistantContent[];
  api: string;
  provider: string;
  model: string;
  usage: Usage;
  stopReason: StopReason;
  deferred?: unknown;
  errorMessage?: string;
  timestamp: number;
}

export interface SystemMessage {
  role: "system";
  content: string | TextContent[];
  sections?: Record<string, string | null>;
  stablePrefix?: string;
  toolsAdded?: Tool[];
  toolsRemoved?: ToolReference[];
  timestamp: number;
}

export interface UserMessage {
  role: "user";
  content: string | (TextContent | ImageContent)[];
  timestamp: number;
}

export interface ToolResultMessage {
  role: "toolResult";
  toolCallId: string;
  toolName: string;
  content: (TextContent | ImageContent)[];
  isError: boolean;
  timestamp: number;
}

export interface ConfigurationUpdateMessage {
  role: "configurationUpdate";
  content: (TextContent | ImageContent)[];
  effort: string;
  timestamp: number;
}

export type Message = SystemMessage | UserMessage | AssistantMessage | ToolResultMessage | ConfigurationUpdateMessage;

export interface ToolReference {
  name: string;
}

/** pi-ai's `Tool`: `parameters` is a typebox schema, so it stays `unknown` here. */
export interface Tool {
  name: string;
  description?: string;
  parameters?: unknown;
  freeform?: unknown;
}

export interface TranscriptContext {
  messages: Message[];
  activeToolNames?: string[];
}

export interface Model {
  id: string;
  name: string;
  api: string;
  provider: string;
  baseUrl: string;
  input: ("text" | "image" | "video")[];
  cost: ModelCost;
  reasoning: boolean;
  contextWindow: number;
  maxTokens: number;
}

export type ProviderHeaders = Record<string, string | null>;

export interface ProviderRequestMetadata {
  model: Model;
  headers: ProviderHeaders;
}

export interface ProviderResponse {
  status: number;
  headers: Record<string, string>;
}

export interface SimpleStreamOptions {
  signal?: AbortSignal;
  cwd?: string;
  streamKind?: "main" | "auxiliary";
  toolChoice?: ToolChoice;
  reasoning?: ThinkingLevel;
  headers?: ProviderHeaders;
  onPayload?: (
    payload: unknown,
    model: Model,
    request?: ProviderRequestMetadata,
  ) => unknown | undefined | Promise<unknown | undefined>;
  onResponse?: (response: ProviderResponse, model: Model) => void | Promise<void>;
  onTransportActivity?: () => void;
}

export type AssistantMessageEvent =
  | { type: "start"; partial: AssistantMessage }
  | { type: "text_start"; contentIndex: number; partial: AssistantMessage }
  | { type: "text_delta"; contentIndex: number; delta: string; partial: AssistantMessage }
  | { type: "text_end"; contentIndex: number; content: string; partial: AssistantMessage }
  | { type: "thinking_start"; contentIndex: number; partial: AssistantMessage }
  | { type: "thinking_delta"; contentIndex: number; delta: string; partial: AssistantMessage }
  | { type: "thinking_end"; contentIndex: number; content: string; partial: AssistantMessage }
  | { type: "toolcall_start"; contentIndex: number; partial: AssistantMessage }
  | { type: "toolcall_delta"; contentIndex: number; delta: string; partial: AssistantMessage }
  | { type: "toolcall_end"; contentIndex: number; toolCall: ToolCall; partial: AssistantMessage }
  | { type: "done"; reason: "stop" | "length" | "toolUse" | "deferred"; message: AssistantMessage }
  | { type: "error"; reason: "aborted" | "error"; error: AssistantMessage };

/** The slice of `AssistantMessageEventStream` this adapter drives. */
export interface AssistantMessageEventStream {
  push(event: AssistantMessageEvent): void;
  end(result?: AssistantMessage): void;
  fail(error: unknown): void;
}

/** Host-owned factory injected by `dist/extension.js` (a VIRTUAL_MODULES import). */
export interface AiDeps {
  readonly createAssistantMessageEventStream: () => AssistantMessageEventStream;
}

export type PiStreamFunction = (
  model: Model,
  context: TranscriptContext,
  options?: SimpleStreamOptions,
) => AssistantMessageEventStream;

export interface CommandUi {
  notify(message: string, type?: "info" | "warning" | "error"): void;
}

export interface CommandContext {
  readonly ui?: CommandUi;
}

export interface CommandRegistration {
  description?: string;
  argumentHint?: string;
  requiresArguments?: boolean;
  handler(args: string, ctx: CommandContext): void | Promise<void>;
}

/** `ExtensionAPI` surface used by this extension (the host exposes both methods). */
export interface PiExtensionApi {
  readonly cwd?: string;
  registerProvider(name: string, config: ProviderConfig): void;
  registerCommand?(name: string, options: CommandRegistration): void;
}
