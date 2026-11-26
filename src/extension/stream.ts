// allow: SIZE_OK - the plan pins the whole streamSimple contract (guards,
// chain correlation, payload hooks, SSE normalization, abort/cancel) into this
// one adapter so the DI boundary stays a single auditable unit.
/**
 * PiOMO `streamSimple` adapter for the dots-reviewer bridge.
 *
 * The host hands over a normalized transcript; this module turns one review
 * turn into the bridge wire body, opens the SSE review, and normalizes the
 * bridge's frames back into the host's assistant event stream. It never sends
 * a request unless the call is the main loop, the base URL is loopback, the
 * signal is live, and the listener proved knowledge of `bridge.secret`.
 *
 * Chain correlation: the host tool-call ids this adapter emits encode the
 * bridge request id and turn (`dots_tc_<request>_<turn>_<index>`). On the next
 * invocation the transcript tail is read back, so the next turn carries
 * `parent_request_id` and only the tool results that answer it.
 */
import { DEFAULT_CONFIG } from "../config.js";
import { Problem, READ_ONLY_TOOL_ALLOWLIST, REVIEW_CHANNEL } from "../contracts.js";
import type {
  JsonObject,
  ReviewMessage,
  ReviewRequestBody,
  ReviewToolResult,
  ReviewToolSpec,
  ReviewUsage,
} from "../contracts.js";
import { readJsonObject } from "./bridge-client.js";
import type { BridgeClient, ReviewStream, SseEventFrame } from "./bridge-client.js";
import type {
  AiDeps,
  AssistantContent,
  AssistantMessage,
  AssistantMessageEvent,
  AssistantMessageEventStream,
  Message,
  Model,
  PiStreamFunction,
  SimpleStreamOptions,
  StopReason,
  Tool,
  ToolCall,
  TranscriptContext,
  Usage,
} from "./pi-types.js";

const DOTS_TOOL_CALL = /^dots_tc_(?<request>rev_[0-9a-f]{32})_(?<turn>\d{1,3})_(?<index>\d{1,3})$/u;
const REQUEST_ID = /^rev_[0-9a-f]{32}$/u;

type TerminalEvent = Extract<AssistantMessageEvent, { type: "done" | "error" }>;

interface StreamRuntime {
  readonly aiDeps: AiDeps;
  readonly client: BridgeClient;
  readonly maxToolTurns: number;
}

interface StreamInput {
  readonly stream: AssistantMessageEventStream;
  readonly model: Model;
  readonly context: TranscriptContext;
  readonly options: SimpleStreamOptions;
}

interface Chain {
  readonly parentRequestId: string | null;
  readonly turnIndex: number;
  readonly toolResults: readonly ReviewToolResult[];
}

interface PayloadInput {
  readonly chain: Chain;
  readonly messages: readonly ReviewMessage[];
  readonly systemPrompt: string;
  readonly tools: readonly ReviewToolSpec[];
  readonly options: SimpleStreamOptions;
  readonly maxToolTurns: number;
}

interface TextualBlock {
  readonly type: string;
}

interface BridgeToolCall {
  readonly name: string;
  readonly arguments: unknown;
}

const FRESH_CHAIN: Chain = { parentRequestId: null, turnIndex: 0, toolResults: [] };

function zeroUsage(): Usage {
  return {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
    totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
  };
}

function usageOf(usage: ReviewUsage | undefined): Usage {
  const empty = zeroUsage();
  if (usage === undefined) return empty;
  const total = usage.input_tokens + usage.output_tokens;
  return { ...empty, input: usage.input_tokens, output: usage.output_tokens, totalTokens: total };
}

function flattenText(content: string | readonly TextualBlock[]): string {
  if (typeof content === "string") return content;
  const parts: string[] = [];
  for (const block of content) {
    if (block.type === "text" && "text" in block && typeof block.text === "string") parts.push(block.text);
  }
  return parts.join("\n");
}

function systemPromptOf(messages: readonly Message[]): string {
  const parts: string[] = [];
  const sections = new Map<string, string>();
  for (const message of messages) {
    if (message.role !== "system") continue;
    const text = flattenText(message.content);
    if (text.length > 0) parts.push(text);
    for (const [name, value] of Object.entries(message.sections ?? {})) {
      if (value === null) sections.delete(name);
      else sections.set(name, value);
    }
  }
  return [...parts, ...sections.values()].filter((part) => part.length > 0).join("\n\n");
}

function declaredTools(messages: readonly Message[]): Map<string, Tool> {
  const tools = new Map<string, Tool>();
  for (const message of messages) {
    if (message.role !== "system") continue;
    for (const tool of message.toolsAdded ?? []) tools.set(tool.name, tool);
    for (const reference of message.toolsRemoved ?? []) tools.delete(reference.name);
  }
  return tools;
}

function toolSpec(tool: Tool): ReviewToolSpec {
  const parameters = tool.parameters === undefined ? null : readJsonObject(tool.parameters);
  return {
    name: tool.name,
    ...(typeof tool.description === "string" ? { description: tool.description } : {}),
    ...(parameters === null ? {} : { parameters }),
  };
}

/** `declared ∩ (activeToolNames ?? declared) ∩ READ_ONLY_TOOL_ALLOWLIST`. */
function activeToolSpecs(declared: ReadonlyMap<string, Tool>, activeToolNames: readonly string[] | undefined): readonly ReviewToolSpec[] {
  const candidates = activeToolNames === undefined ? [...declared.keys()] : [...new Set(activeToolNames)];
  const specs: ReviewToolSpec[] = [];
  for (const name of candidates) {
    const tool = declared.get(name);
    if (tool !== undefined && READ_ONLY_TOOL_ALLOWLIST.has(name)) specs.push(toolSpec(tool));
  }
  return specs;
}

function reviewMessage(message: Message): ReviewMessage | null {
  switch (message.role) {
    case "system":
    case "configurationUpdate":
      return null;
    case "user":
      return { role: "user", content: flattenText(message.content) };
    case "assistant":
      return { role: "assistant", content: flattenText(message.content) };
    case "toolResult":
      return { role: "toolResult", content: flattenText(message.content) };
  }
}

/** Last user message opens the turn; the assistant right of it may hold our chain ids. */
function chainOf(messages: readonly Message[]): Chain {
  let lastUser = -1;
  for (let index = 0; index < messages.length; index += 1) {
    if (messages[index]?.role === "user") lastUser = index;
  }
  if (lastUser < 0) return FRESH_CHAIN;
  let lastAssistant = -1;
  for (let index = messages.length - 1; index > lastUser; index -= 1) {
    if (messages[index]?.role === "assistant") {
      lastAssistant = index;
      break;
    }
  }
  const assistant = lastAssistant < 0 ? undefined : messages[lastAssistant];
  if (assistant === undefined || assistant.role !== "assistant") return FRESH_CHAIN;
  const marks: { readonly requestId: string; readonly turn: number }[] = [];
  const callIds = new Set<string>();
  for (const block of assistant.content) {
    if (block.type !== "toolCall") continue;
    callIds.add(block.id);
    const match = DOTS_TOOL_CALL.exec(block.id);
    const request = match?.groups?.["request"];
    const turn = match?.groups?.["turn"];
    if (request !== undefined && turn !== undefined) marks.push({ requestId: request, turn: Number(turn) });
  }
  const primary = marks[0];
  if (primary === undefined) return FRESH_CHAIN;
  const toolResults: ReviewToolResult[] = [];
  for (let index = lastAssistant + 1; index < messages.length; index += 1) {
    const message = messages[index];
    if (message?.role !== "toolResult" || !callIds.has(message.toolCallId)) continue;
    toolResults.push({
      tool_call_id: message.toolCallId,
      name: message.toolName,
      text: flattenText(message.content),
      is_error: message.isError,
    });
  }
  return { parentRequestId: primary.requestId, turnIndex: primary.turn + 1, toolResults };
}

function buildPayload(input: PayloadInput): ReviewRequestBody {
  const { chain, messages, systemPrompt, tools, options, maxToolTurns } = input;
  return {
    ...(chain.parentRequestId === null ? {} : { parent_request_id: chain.parentRequestId }),
    turn_index: chain.turnIndex,
    channel: REVIEW_CHANNEL,
    ...(options.cwd === undefined ? {} : { session_cwd: options.cwd }),
    require_citations: true,
    messages,
    system_prompt: systemPrompt,
    tools,
    ...(options.toolChoice === undefined ? {} : { tool_choice: options.toolChoice }),
    active_tool_names: tools.map((tool) => tool.name),
    ...(options.reasoning === undefined ? {} : { reasoning: options.reasoning }),
    tool_results: chain.toolResults,
    remaining_tool_turns: Math.max(0, maxToolTurns - 1 - chain.turnIndex),
  };
}

function isAborted(signal: AbortSignal | undefined): boolean {
  return signal?.aborted === true;
}

function loopbackOrigin(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch (error) {
    throw new Problem(400, "dots_reviewer_non_loopback_base_url", "model.baseUrl is not a URL", { cause: error });
  }
  const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost";
  if (
    url.protocol !== "http:" ||
    !loopback ||
    url.username !== "" ||
    url.password !== "" ||
    url.port === "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    throw new Problem(
      400,
      "dots_reviewer_non_loopback_base_url",
      "model.baseUrl must be http://127.0.0.1:<port> or http://localhost:<port> with no credentials or path",
    );
  }
  return url.origin;
}

function textField(record: JsonObject, key: string): string | null {
  const value = record[key];
  return typeof value === "string" ? value : null;
}

function integerField(record: JsonObject, key: string): number | null {
  const value = record[key];
  return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
}

function objectField(record: JsonObject, key: string): JsonObject | null {
  const value = record[key];
  return value === null || value === undefined ? null : readJsonObject(value);
}

function readToolCalls(record: JsonObject): readonly BridgeToolCall[] | null {
  const raw = record["tool_calls"];
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const calls: BridgeToolCall[] = [];
  for (const entry of raw) {
    const call = readJsonObject(entry);
    const name = call === null ? null : textField(call, "name");
    if (call === null || name === null) return null;
    calls.push({ name, arguments: call["arguments"] });
  }
  return calls;
}

function readUsage(record: JsonObject): ReviewUsage | undefined {
  const usage = objectField(record, "usage");
  if (usage === null) return undefined;
  const input = integerField(usage, "input_tokens");
  const output = integerField(usage, "output_tokens");
  return input === null || output === null || input < 0 || output < 0
    ? undefined
    : { input_tokens: input, output_tokens: output };
}

function parseFrame(frame: SseEventFrame): JsonObject | null {
  try {
    return readJsonObject(JSON.parse(frame.data));
  } catch (error) {
    if (error instanceof SyntaxError) return null;
    throw error;
  }
}

async function runStream(runtime: StreamRuntime, input: StreamInput): Promise<void> {
  const { stream, model, context, options } = input;
  let settled = false;
  let started = false;
  let requestId: string | null = null;
  let activeStream: ReviewStream | null = null;
  let baseUrl = "";

  const message = (content: AssistantContent[], stopReason: StopReason, usage: Usage = zeroUsage()): AssistantMessage => ({
    role: "assistant",
    content,
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage,
    stopReason,
    timestamp: Date.now(),
  });

  const settle = (event: TerminalEvent): void => {
    if (settled) return;
    settled = true;
    stream.push(event);
    stream.end(event.type === "done" ? event.message : event.error);
  };

  const ensureStart = (): void => {
    if (started || settled) return;
    started = true;
    stream.push({ type: "start", partial: message([], "pending") });
  };

  const fail = (reason: "aborted" | "error", code: string): void => {
    const failure: AssistantMessage = { ...message([], reason === "aborted" ? "aborted" : "error"), errorMessage: code };
    settle({ type: "error", reason, error: failure });
  };

  const sendCancel = (): void => {
    if (requestId === null) return;
    // Fire and forget: the stream must end even if the bridge hangs or refuses.
    void runtime.client.cancel(requestId, { baseUrl, reason: "aborted" }).catch(() => undefined);
  };

  const onAbort = (): void => {
    if (settled) return;
    activeStream?.close();
    sendCancel();
    fail("aborted", "dots_reviewer_aborted");
  };

  const signal = options.signal;
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    if (options.streamKind !== "main") {
      fail("error", "dots_reviewer_auxiliary_call_rejected");
      return;
    }
    try {
      baseUrl = loopbackOrigin(model.baseUrl);
    } catch (error) {
      fail("error", error instanceof Problem ? error.code : "dots_reviewer_non_loopback_base_url");
      return;
    }
    if (isAborted(signal)) {
      fail("aborted", "dots_reviewer_aborted");
      return;
    }

    const chain = chainOf(context.messages);
    const messages = context.messages.flatMap((entry) => {
      const mapped = reviewMessage(entry);
      return mapped === null ? [] : [mapped];
    });
    const tools = activeToolSpecs(declaredTools(context.messages), context.activeToolNames);
    const allowedNames = new Set(tools.map((tool) => tool.name));
    const systemPromptText = systemPromptOf(context.messages);
    const payload = buildPayload({
      chain,
      messages,
      systemPrompt: systemPromptText,
      tools,
      options,
      maxToolTurns: runtime.maxToolTurns,
    });
    const replaced = await options.onPayload?.(payload, model, { model, headers: options.headers ?? {} });
    const body = replaced === undefined ? payload : readJsonObject(replaced);
    if (body === null) {
      fail("error", "dots_reviewer_invalid_payload_override");
      return;
    }

    const session = await runtime.client.openReview(body, {
      baseUrl,
      ...(signal === undefined ? {} : { signal }),
    });
    activeStream = session;
    await options.onResponse?.({ status: session.status, headers: session.headers }, model);
    if (session.status !== 200) {
      const code = session.errorBody === null ? `bridge_http_${session.status}` : errorCodeOf(session.errorBody, session.status);
      fail("error", code);
      return;
    }

    for await (const frame of session.frames) {
      if (settled) break;
      if (frame.kind === "keepalive") {
        options.onTransportActivity?.();
        continue;
      }
      const data = parseFrame(frame);
      if (data === null) {
        fail("error", "dots_reviewer_invalid_stream");
        break;
      }
      switch (frame.name) {
        case "queued":
        case "dispatched": {
          const id = textField(data, "request_id");
          if (id !== null && REQUEST_ID.test(id)) requestId = id;
          break;
        }
        case "tool_calls": {
          const id = textField(data, "request_id");
          const turn = integerField(data, "turn_index");
          const calls = readToolCalls(data);
          if (id === null || turn === null || calls === null || !REQUEST_ID.test(id)) {
            fail("error", "dots_reviewer_invalid_stream");
            break;
          }
          requestId = id;
          const accepted: ToolCall[] = [];
          let rejected = false;
          for (const [index, call] of calls.entries()) {
            const args = readJsonObject(call.arguments);
            if (!allowedNames.has(call.name) || args === null) {
              rejected = true;
              break;
            }
            accepted.push({ type: "toolCall", id: `dots_tc_${id}_${turn}_${index}`, name: call.name, arguments: args });
          }
          if (rejected) {
            sendCancel();
            fail("error", "dots_reviewer_tool_not_allowed");
            break;
          }
          const usage = usageOf(readUsage(data));
          ensureStart();
          accepted.forEach((call, index) => {
            stream.push({ type: "toolcall_start", contentIndex: index, partial: message(accepted.slice(0, index), "pending", usage) });
            stream.push({
              type: "toolcall_end",
              contentIndex: index,
              toolCall: call,
              partial: message(accepted.slice(0, index + 1), "pending", usage),
            });
          });
          settle({ type: "done", reason: "toolUse", message: message(accepted, "toolUse", usage) });
          break;
        }
        case "final": {
          const rawText = textField(data, "text");
          if (rawText === null) {
            fail("error", "dots_reviewer_invalid_stream");
            break;
          }
          const verdict = textField(data, "verdict");
          const combinedSources = [systemPromptText, ...messages.map((m) => m.content)].join("\n");
          const needsToken =
            (verdict === "OKAY" || verdict === "REJECT") &&
            combinedSources.includes("[OKAY]") &&
            combinedSources.includes("[REJECT]");
          let text = rawText;
          if (needsToken) {
            const first = rawText.split(/\r?\n/u).find((line) => line.trim().length > 0) ?? "";
            const cleaned = first.replace(/^[\s*_~`]+/u, "").replace(/[\s*_~`]+$/u, "").trim();
            if (cleaned !== `[${verdict}]`) text = `[${verdict}]\n\n${rawText}`;
          }
          const usage = usageOf(readUsage(data));
          ensureStart();
          if (text.length > 0) {
            const partial = message([{ type: "text", text }], "pending", usage);
            stream.push({ type: "text_start", contentIndex: 0, partial: message([{ type: "text", text: "" }], "pending", usage) });
            stream.push({ type: "text_delta", contentIndex: 0, delta: text, partial });
            stream.push({ type: "text_end", contentIndex: 0, content: text, partial });
          }
          settle({ type: "done", reason: "stop", message: message([{ type: "text", text }], "stop", usage) });
          break;
        }
        case "error": {
          const code = textField(data, "code") ?? "dots_reviewer_bridge_error";
          const detail = textField(data, "message") ?? "";
          fail("error", detail.length === 0 ? code : `${code}: ${detail}`);
          break;
        }
        case "cancelled": {
          fail("aborted", "dots_reviewer_cancelled");
          break;
        }
        default:
          break;
      }
      if (settled) break;
    }
    if (!settled) fail("error", isAborted(signal) ? "dots_reviewer_aborted" : "dots_reviewer_stream_ended");
  } catch (error) {
    if (isAborted(signal)) fail("aborted", "dots_reviewer_aborted");
    else fail("error", error instanceof Problem ? error.code : "dots_reviewer_stream_failed");
  } finally {
    signal?.removeEventListener("abort", onAbort);
    activeStream?.close();
  }
}

function errorCodeOf(body: string, status: number): string {
  try {
    const record = readJsonObject(JSON.parse(body));
    const error = record === null ? null : objectField(record, "error");
    const code = error === null ? null : textField(error, "code");
    return code ?? `bridge_http_${status}`;
  } catch (error) {
    if (error instanceof SyntaxError) return `bridge_http_${status}`;
    throw error;
  }
}

export interface StreamSimpleOptions {
  readonly maxToolTurns?: number;
}

/** The factory the extension registers as `ProviderConfig.streamSimple`. */
export function createStreamSimple(
  aiDeps: AiDeps,
  client: BridgeClient,
  options: StreamSimpleOptions = {},
): PiStreamFunction {
  const runtime: StreamRuntime = { aiDeps, client, maxToolTurns: options.maxToolTurns ?? DEFAULT_CONFIG.maxToolTurns };
  return (model, context, streamOptions) => {
    const stream = runtime.aiDeps.createAssistantMessageEventStream();
    void runStream(runtime, { stream, model, context, options: streamOptions ?? {} });
    return stream;
  };
}
