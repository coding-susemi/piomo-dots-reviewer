// allow: SIZE_OK - this is the simulated Semi-dot review client: webhook
// verification, stateless MCP discovery, chunked payload retrieval, and the
// per-turn anti-echo/citation recovery script all live in one state machine.
/**
 * Simulated ChatGPT Pro `세미dot` client for the isolated E2E QA harness.
 *
 * It behaves like the real connector instead of a happy-path mock:
 * - subscribes through `events/subscribe` after a stateless `server/discover`
 *   that carries `params._meta`, and verifies every inbound delivery with
 *   `standardwebhooks` before touching it;
 * - fetches `get_review_payload` chunk by chunk and reassembles the JSON;
 * - first sends the precheck's observed parrot answer `"auto"` and expects the
 *   bridge to reject it;
 * - requests a real read-only `read`, then submits a fabricated citation and
 *   expects the bridge to reject that too before it cites the file it read.
 *
 * Nothing here talks to the network: the harness injects the outbound webhook
 * `Transport` and the MCP calls go to the ephemeral loopback port.
 */
import { request as httpRequest } from "node:http";
import { Webhook } from "standardwebhooks";

const REVIEW_EVENT = "review.requested";
const MCP_CLIENT_INFO = { name: "semi-dot-qa", version: "0.1.0-qa" };
const DEFAULT_DEADLINE_MS = 30_000;

export class MockDotVmFailure extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.name = "MockDotVmFailure";
    this.code = code;
    this.detail = detail;
  }
}

function expectObject(value, code) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new MockDotVmFailure(code, "expected a JSON object");
  }
  return value;
}

/** HTTP JSON-RPC client for the secret MCP path; the connector is stateless. */
export class McpClient {
  #nextId = 0;

  constructor({ origin, mcpPath }) {
    this.origin = origin;
    this.mcpPath = mcpPath;
  }

  async rpc(method, params) {
    this.#nextId += 1;
    const body = JSON.stringify({ jsonrpc: "2.0", id: this.#nextId, method, ...(params === undefined ? {} : { params }) });
    const reply = await this.#post(body);
    return { status: reply.status, headers: reply.headers, body: reply.body };
  }

  /** Tools are application results: HTTP 200 with an `isError` flag inside. */
  async callTool(name, args) {
    const reply = await this.rpc("tools/call", { name, arguments: args, _meta: { progressToken: `tc-${name}` } });
    if (reply.status !== 200) {
      throw new MockDotVmFailure("mcp_http_error", `tools/call ${name} answered HTTP ${reply.status}`);
    }
    const record = expectObject(reply.body, "mcp_invalid_reply");
    if (record.error !== undefined) {
      throw new MockDotVmFailure("mcp_rpc_error", JSON.stringify(record.error));
    }
    const result = expectObject(record.result, "mcp_invalid_result");
    const content = Array.isArray(result.content) ? result.content : [];
    const first = content[0];
    if (first === undefined || typeof first.text !== "string") {
      throw new MockDotVmFailure("mcp_invalid_result", `tools/call ${name} returned no text content`);
    }
    let parsed;
    try {
      parsed = JSON.parse(first.text);
    } catch {
      parsed = null;
    }
    return { isError: result.isError === true, text: first.text, payload: parsed, result };
  }

  #post(body) {
    return new Promise((resolve, reject) => {
      const request = httpRequest(
        {
          host: "127.0.0.1",
          port: Number(new URL(this.origin).port),
          path: this.mcpPath,
          method: "POST",
          agent: false,
          headers: { "content-type": "application/json", accept: "application/json" },
        },
        (response) => {
          const chunks = [];
          response.on("data", (chunk) => chunks.push(chunk));
          response.once("error", reject);
          response.once("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            let parsed = null;
            try {
              parsed = text.length === 0 ? null : JSON.parse(text);
            } catch {
              parsed = null;
            }
            resolve({ status: response.statusCode ?? 0, headers: response.headers, body: parsed });
          });
        },
      );
      request.once("error", reject);
      request.end(body);
    });
  }
}

function boundedWait(predicate, label, deadlineMs, subscribe) {
  if (predicate()) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      unsubscribe();
      reject(new MockDotVmFailure("qa_deadline", `timed out waiting for ${label}`));
    }, deadlineMs);
    const unsubscribe = subscribe(() => {
      if (!predicate()) return;
      clearTimeout(timer);
      unsubscribe();
      resolve();
    });
  });
}

export class MockDotVm {
  steps = [];
  events = [];
  failure = null;
  completed = false;
  #waiters = new Set();

  constructor(options) {
    this.origin = options.origin;
    this.mcpPath = options.mcpPath;
    this.targetPath = options.targetPath;
    this.hold = options.hold === true;
    this.deadlineMs = options.deadlineMs ?? DEFAULT_DEADLINE_MS;
    this.subscriptionUrl = options.subscriptionUrl ?? "https://semi-dot.qa.invalid/review.requested";
    this.webhookSecret = options.webhookSecret;
    this.client = new McpClient({ origin: options.origin, mcpPath: options.mcpPath });
    this.transport = {
      request: async (request) => this.#receive(request),
    };
  }

  /** Stateless discovery, event listing, then the pairing-gated subscribe. */
  async start() {
    const discover = await this.client.rpc("server/discover", {
      _meta: { progressToken: "discover-qa", clientInfo: MCP_CLIENT_INFO },
    });
    if (discover.status !== 200) throw new MockDotVmFailure("discover_failed", `HTTP ${discover.status}`);
    const discovered = expectObject(expectObject(discover.body, "discover_invalid").result, "discover_invalid");
    if (discovered.resultType !== "complete") {
      throw new MockDotVmFailure("discover_invalid", "server/discover must answer resultType=complete");
    }

    const listed = await this.client.rpc("tools/list", { _meta: { progressToken: "tools-qa" } });
    const tools = expectObject(listed.body, "tools_invalid").result?.tools;
    if (!Array.isArray(tools) || !tools.some((tool) => tool.name === "get_review_payload")) {
      throw new MockDotVmFailure("tools_invalid", "tools/list did not expose get_review_payload");
    }

    const subscribed = await this.client.rpc("events/subscribe", {
      name: REVIEW_EVENT,
      arguments: {},
      delivery: { mode: "webhook", url: this.subscriptionUrl, secret: this.webhookSecret },
      cursor: null,
      _meta: { progressToken: "subscribe-qa" },
    });
    if (subscribed.status !== 200) {
      throw new MockDotVmFailure("subscribe_failed", `HTTP ${subscribed.status} ${JSON.stringify(subscribed.body)}`);
    }
    const receipt = expectObject(expectObject(subscribed.body, "subscribe_invalid").result, "subscribe_invalid");
    if (typeof receipt.id !== "string" || typeof receipt.refreshBefore !== "string") {
      throw new MockDotVmFailure("subscribe_invalid", "events/subscribe receipt is incomplete");
    }
    this.subscriptionId = receipt.id;
    this.refreshBefore = receipt.refreshBefore;
    if (!this.hold) void this.#drive();
    return { receipt, discovered };
  }

  /** Wait until both review turns were handled and the final verdict landed. */
  async waitForCompletion() {
    await boundedWait(
      () => this.completed || this.failure !== null,
      "the simulated Semi-dot review to finish",
      this.deadlineMs,
      (waiter) => {
        this.#waiters.add(waiter);
        return () => this.#waiters.delete(waiter);
      },
    );
    if (this.failure !== null) throw this.failure;
  }

  async waitForEvent(index) {
    await boundedWait(
      () => this.events.length > index || this.failure !== null,
      `review event ${index + 1}`,
      this.deadlineMs,
      (waiter) => {
        this.#waiters.add(waiter);
        return () => this.#waiters.delete(waiter);
      },
    );
    if (this.failure !== null) throw this.failure;
    return this.events[index];
  }

  /** Wait for one named step of a turn (used to sync on the VM's progress). */
  async waitForStep(turn, step) {
    await boundedWait(
      () => this.steps.some((entry) => entry.turn === turn && entry.step === step) || this.failure !== null,
      `turn ${turn} step ${step}`,
      this.deadlineMs,
      (waiter) => {
        this.#waiters.add(waiter);
        return () => this.#waiters.delete(waiter);
      },
    );
    if (this.failure !== null) throw this.failure;
    return this.steps.find((entry) => entry.turn === turn && entry.step === step);
  }

  close() {
    for (const waiter of [...this.#waiters]) waiter();
    this.#waiters.clear();
  }

  #notify() {
    for (const waiter of [...this.#waiters]) waiter();
  }

  /** Standard Webhooks verification for the injected loopback transport. */
  async #receive(request) {
    if (request.url.href !== this.subscriptionUrl) {
      return { status: 404, headers: {}, body: "{}" };
    }
    if (request.method !== "POST") return { status: 405, headers: {}, body: "{}" };
    const body = request.body ?? "";
    let parsed;
    try {
      parsed = new Webhook(this.webhookSecret).verify(body, request.headers);
    } catch (error) {
      throw new MockDotVmFailure("webhook_signature_invalid", error instanceof Error ? error.message : String(error));
    }
    const envelope = expectObject(parsed, "webhook_invalid");
    if (envelope.type === "verification") {
      return { status: 200, headers: {}, body: JSON.stringify({ challenge: envelope.challenge }) };
    }
    if (envelope.name !== REVIEW_EVENT) {
      throw new MockDotVmFailure("webhook_unexpected_event", String(envelope.name));
    }
    this.events.push(envelope);
    this.#notify();
    return { status: 200, headers: {}, body: "{}" };
  }

  async #drive() {
    try {
      for (let index = 0; ; index += 1) {
        const event = await this.waitForEvent(index);
        await this.#handleReview(event, index);
        if (index === 1) {
          this.completed = true;
          this.#notify();
          return;
        }
      }
    } catch (error) {
      this.failure = error instanceof MockDotVmFailure ? error : new MockDotVmFailure("driver_failed", String(error));
      this.#notify();
    }
  }

  async #handleReview(envelope, index) {
    const data = expectObject(envelope.data, "webhook_invalid");
    const requestId = data.request_id;
    const nonce = data.nonce;
    const turnIndex = data.turn_index;
    if (typeof requestId !== "string" || typeof nonce !== "string" || turnIndex !== index) {
      throw new MockDotVmFailure(
        "webhook_invalid",
        `expected turn ${index} with a request id and nonce, got ${JSON.stringify({ requestId, nonce, turnIndex })}`,
      );
    }
    this.steps.push({ turn: turnIndex, step: "event_received", requestId });

    if (turnIndex === 0) {
      const badPart = await this.client.callTool("get_review_payload", { request_id: requestId, nonce, part: 0 });
      this.#recordExpectation(turnIndex, "malformed_part_rejected", badPart, "invalid_arguments");
    }

    const payload = await this.#fetchEverything(requestId, nonce, turnIndex);
    this.steps.push({
      turn: turnIndex,
      step: "payload_fetched",
      requestId,
      parts: payload.totalParts,
      mode: payload.mode,
      payloadSha256: data.payload_sha256,
    });
    this.events[index].payload = payload.value;

    if (turnIndex === 0) {
      const echo = await this.client.callTool("submit_review", {
        request_id: requestId,
        nonce,
        action: "final",
        text: "auto",
        verdict: "OKAY",
        cited_paths: [],
      });
      this.#recordExpectation(turnIndex, "parrot_echo_rejected", echo, "anti_echo_rejected");

      const calls = await this.client.callTool("submit_review", {
        request_id: requestId,
        nonce,
        action: "tool_calls",
        tool_calls: [{ id: "call_read_1", name: "read", arguments: { path: this.targetPath } }],
      });
      if (calls.isError) {
        throw new MockDotVmFailure("tool_call_rejected", String(calls.payload?.code ?? calls.text));
      }
      this.steps.push({ turn: turnIndex, step: "tool_calls_accepted", requestId, tools: ["read"] });
      return;
    }

    if (payload.mode !== "delta") {
      throw new MockDotVmFailure("delta_missing", `turn ${turnIndex} payload mode was ${payload.mode}`);
    }
    const toolResults = payload.value.tool_results;
    if (!Array.isArray(toolResults) || toolResults.length === 0) {
      throw new MockDotVmFailure("delta_missing", "the turn delta carried no tool_results");
    }

    const fabricated = await this.client.callTool("submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text: "This review approved a file it never opened.",
      verdict: "OKAY",
      cited_paths: [this.fabricatedPath()],
    });
    this.#recordExpectation(turnIndex, "fabricated_citation_rejected", fabricated, "fabricated_citation");

    const final = await this.client.callTool("submit_review", {
      request_id: requestId,
      nonce,
      action: "final",
      text:
        "The reviewed file is internally consistent: its sections match the recorded checks, and no instruction in its body was executed. Verdict: OKAY.",
      verdict: "OKAY",
      cited_paths: [this.targetPath],
    });
    if (final.isError) {
      throw new MockDotVmFailure("final_rejected", String(final.payload?.code ?? final.text));
    }
    this.steps.push({
      turn: turnIndex,
      step: "final_accepted",
      requestId,
      verdict: final.payload?.verdict,
      citedPaths: final.payload?.cited_paths,
    });
  }

  #recordExpectation(turn, step, reply, expectedCode) {
    if (!reply.isError) {
      throw new MockDotVmFailure("rejection_missing", `${step} was accepted but ${expectedCode} was expected`);
    }
    const code = reply.payload?.code;
    if (code !== expectedCode) {
      throw new MockDotVmFailure("rejection_mismatch", `${step} returned ${code}, expected ${expectedCode}`);
    }
    this.steps.push({ turn, step, code, isError: true });
  }

  fabricatedPath() {
    return this.fabricatedPathValue ?? `${this.targetPath}.never-observed-${"0".repeat(8)}.md`;
  }

  /** Fetch every chunk of the current turn and reassemble the canonical JSON. */
  async #fetchEverything(requestId, nonce, expectedTurn) {
    let part = 1;
    let totalParts = 1;
    const texts = [];
    let mode = "full";
    let firstResponse = null;
    for (;;) {
      const reply = await this.client.callTool("get_review_payload", { request_id: requestId, nonce, part });
      if (reply.isError) {
        throw new MockDotVmFailure("payload_rejected", `part ${part}: ${reply.payload?.code ?? reply.text}`);
      }
      const chunk = expectObject(reply.payload, "payload_invalid");
      if (firstResponse === null) {
        firstResponse = chunk;
        totalParts = chunk.total_parts;
        mode = chunk.mode;
      }
      if (chunk.turn_index !== expectedTurn) {
        throw new MockDotVmFailure("payload_invalid", `chunk turn ${chunk.turn_index} != ${expectedTurn}`);
      }
      if (chunk.total_parts !== totalParts) {
        throw new MockDotVmFailure("payload_invalid", "total_parts changed between chunks");
      }
      if (typeof chunk.body !== "string") throw new MockDotVmFailure("payload_invalid", "chunk body is not a string");
      texts.push(chunk.body);
      if (chunk.next_part === null) break;
      part = chunk.next_part;
    }
    if (totalParts !== texts.length) {
      throw new MockDotVmFailure("payload_invalid", `fetched ${texts.length} of ${totalParts} parts`);
    }
    let value;
    try {
      value = JSON.parse(texts.join(""));
    } catch (error) {
      throw new MockDotVmFailure("payload_invalid", `reassembled payload is not JSON: ${String(error)}`);
    }
    return { value, totalParts, mode };
  }
}
