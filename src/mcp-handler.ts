/**
 * Stateless-compatible MCP 2.0 JSON-RPC handler.
 *
 * The OpenAI connector starts at `server/discover`, sends `params._meta`, and
 * never opens an `initialize` session, so nothing here requires an
 * `Mcp-Session-Id`. Notifications (no `id`) answer HTTP 202 with no body.
 */
import { canonicalJson } from "./anti-echo.js";
import { MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, Problem } from "./contracts.js";
import type { Events } from "./events.js";
import { MAX_SUBMIT_BYTES } from "./review-service.js";
import type { ReviewService, ToolResult } from "./review-service.js";

export type JsonRpcId = string | number | null;

export interface JsonRpcErrorBody {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
  readonly result?: unknown;
  readonly error?: JsonRpcErrorBody;
}

export interface McpReply {
  readonly status: number;
  readonly body: JsonRpcResponse | readonly JsonRpcResponse[] | null;
}

interface SingleReply {
  readonly status: number;
  readonly body: JsonRpcResponse | null;
}

export interface McpHandlerOptions {
  readonly reviews: ReviewService;
  readonly events: Events;
  readonly version?: string;
}

interface DispatchResult {
  readonly result: unknown;
}

function errorBody(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, ...(data === undefined ? {} : { data }) } };
}

function problemBody(id: JsonRpcId, problem: Problem): JsonRpcResponse {
  return errorBody(id, -32000, problem.code, { reason: problem.code, status: problem.status });
}

function idOf(value: unknown): JsonRpcId | undefined {
  if (value === undefined) return null;
  if (value === null) return null;
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) return value;
  return undefined;
}

function strippedParams(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_params", "params must be an object");
  }
  const { _meta: ignored, ...rest } = value as Record<string, unknown>;
  void ignored;
  return rest;
}

function paramsRecord(value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (value === undefined) return {};
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_params", "params must be an object");
  }
  const record = value as Record<string, unknown>;
  const unknown = Object.keys(record).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) throw new Problem(400, "invalid_params", `unsupported params: ${unknown.join(", ")}`);
  return record;
}

function toolFailure(problem: Problem): ToolResult {
  return {
    content: [
      {
        type: "text",
        text: canonicalJson({ ok: false, code: problem.code, message: problem.message, status: problem.status }),
      },
    ],
    isError: true,
  };
}

export class McpHandler {
  readonly #reviews: ReviewService;
  readonly #events: Events;
  readonly #version: string;

  constructor(options: McpHandlerOptions) {
    this.#reviews = options.reviews;
    this.#events = options.events;
    this.#version = options.version ?? "0.1.0";
  }

  async handle(value: unknown): Promise<McpReply> {
    if (Array.isArray(value)) {
      if (value.length === 0) return { status: 400, body: errorBody(null, -32600, "invalid_request") };
      const responses: JsonRpcResponse[] = [];
      for (const entry of value) {
        const reply = await this.#one(entry);
        if (reply.body !== null) responses.push(reply.body);
      }
      return responses.length === 0 ? { status: 202, body: null } : { status: 200, body: responses };
    }
    return this.#one(value);
  }

  async #one(value: unknown): Promise<SingleReply> {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
      return { status: 400, body: errorBody(null, -32600, "invalid_request") };
    }
    const message = value as Record<string, unknown>;
    const id = idOf(message["id"]);
    if (id === undefined) return { status: 400, body: errorBody(null, -32600, "invalid_request") };
    const notification = message["id"] === undefined;
    if (message["jsonrpc"] !== "2.0") return { status: 400, body: errorBody(id, -32600, "invalid_request") };
    const method = message["method"];
    if (typeof method !== "string" || method.length === 0 || method.length > 128) {
      return { status: 400, body: errorBody(id, -32600, "invalid_request") };
    }
    let params: Record<string, unknown>;
    try {
      params = strippedParams(message["params"]);
    } catch (error) {
      if (error instanceof Problem) return { status: 400, body: problemBody(id, error) };
      throw error;
    }
    if (notification) return { status: 202, body: null };
    try {
      const dispatched = await this.#dispatch(method, params);
      return { status: 200, body: { jsonrpc: "2.0", id, result: dispatched.result } };
    } catch (error) {
      if (error instanceof Problem) return { status: error.status, body: problemBody(id, error) };
      return { status: 500, body: errorBody(id, -32603, "internal_error") };
    }
  }

  async #dispatch(method: string, params: Record<string, unknown>): Promise<DispatchResult> {
    switch (method) {
      case "initialize":
        return { result: this.#initialize(params) };
      case "server/discover":
        return { result: this.#discover() };
      case "ping":
        return { result: {} };
      case "tools/list":
        return { result: { tools: this.#reviews.tools() } };
      case "tools/call":
        return this.#toolsCall(params);
      case "events/list":
        return { result: this.#events.list() };
      case "events/subscribe":
        return { result: await this.#events.subscribe(params) };
      case "events/unsubscribe":
        return { result: this.#events.unsubscribe(params) };
      default:
        throw new Problem(404, "unknown_method", `method ${method} is not supported`);
    }
  }

  #initialize(params: Record<string, unknown>): Readonly<Record<string, unknown>> {
    const requested = params["protocolVersion"];
    const protocolVersion = requested === MCP_PROTOCOL_VERSION ? requested : MCP_PROTOCOL_VERSION;
    return {
      protocolVersion,
      capabilities: { tools: { listChanged: false }, events: {} },
      serverInfo: { name: MCP_SERVER_NAME, version: this.#version },
      instructions:
        "Review bridge for Semi-dot. Subscribe to review.requested, fetch every payload part, and submit one review per request.",
    };
  }

  #discover(): Readonly<Record<string, unknown>> {
    return {
      resultType: "complete",
      supportedVersions: [MCP_PROTOCOL_VERSION],
      capabilities: { tools: {}, events: {} },
      serverInfo: { name: MCP_SERVER_NAME, version: this.#version },
    };
  }

  #toolsCall(params: Record<string, unknown>): DispatchResult {
    const call = paramsRecord(params, ["name", "arguments", "cursor"]);
    const name = call["name"];
    if (typeof name !== "string" || name.length === 0) throw new Problem(400, "invalid_params", "tool name is required");
    const args = call["arguments"] ?? {};
    if (args === null || typeof args !== "object" || Array.isArray(args)) {
      throw new Problem(400, "invalid_params", "tool arguments must be an object");
    }
    try {
      if (name === "get_review_payload") return { result: this.#reviews.getPayload(args) };
      if (name === "submit_review") {
        if (Buffer.byteLength(canonicalJson(args), "utf8") > MAX_SUBMIT_BYTES) {
          throw new Problem(413, "submit_too_large", `submit_review arguments exceed ${MAX_SUBMIT_BYTES} bytes`);
        }
        return { result: this.#reviews.submit(args) };
      }
      throw new Problem(404, "unknown_tool", `tool ${name} is not exposed by this bridge`);
    } catch (error) {
      // Application rejections are MCP tool results: Streamable HTTP requires
      // HTTP 200 so the model can read the reason and recover in-turn. The
      // semantic code and numeric status travel inside the result payload.
      if (error instanceof Problem) {
        process.stderr.write(`${JSON.stringify({ event: "mcp_tool_rejection", tool: name, code: error.code, status: error.status })}\n`);
        return { result: toolFailure(error) };
      }
      throw error;
    }
  }
}
