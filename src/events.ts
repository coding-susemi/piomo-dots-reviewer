// allow: SIZE_OK - the plan pins the OpenAI events server, subscription
// lifecycle, daemon-global FIFO dispatcher, and hourly breaker into
// src/events.ts as one seam.
/**
 * MCP Events server for the stateless OpenAI connector.
 *
 * The connector sends `events/subscribe` without a `run_id`, so the bridge
 * derives a deterministic internal run id from `(url, secret, eventName,
 * canonicalArguments)`. Delivery is owned here: one daemon-global FIFO
 * dispatcher (`maxInFlight = 1`) calls the Todo 3 retry transport, and one
 * daemon-global hourly breaker refuses review turns past the configured cap.
 */
import { randomBytes } from "node:crypto";

import { canonicalJson, sha256Hex } from "./anti-echo.js";
import { authorizeSubscription, PairingWindow } from "./auth.js";
import type { DeliveryOutcome } from "./callback.js";
import { sendWithRetry, validateSecret, verifyCallback, webhookTransport } from "./callback.js";
import { Problem, REVIEW_CHANNEL, REVIEW_REQUESTED_EVENT } from "./contracts.js";
import type { Clock, JsonObject, SseEvent, Sleep, Transport } from "./contracts.js";
import type { Store, SubscriptionRecord } from "./store.js";

export type ReviewEventSink = (event: SseEvent) => void;

/**
 * Per-review SSE fan-out. Events emitted before the HTTP stream attaches are
 * buffered (bounded) and flushed in order on attach, so a queued or failed
 * review can never lose its first frame.
 */
export class ReviewEventHub {
  readonly #sinks = new Map<string, ReviewEventSink>();
  readonly #buffers = new Map<string, SseEvent[]>();

  attach(reviewId: string, sink: ReviewEventSink): () => void {
    this.#sinks.set(reviewId, sink);
    const buffered = this.#buffers.get(reviewId);
    if (buffered !== undefined) {
      this.#buffers.delete(reviewId);
      for (const event of buffered) sink(event);
    }
    return () => {
      if (this.#sinks.get(reviewId) === sink) this.#sinks.delete(reviewId);
    };
  }

  emit(reviewId: string, event: SseEvent): void {
    const sink = this.#sinks.get(reviewId);
    if (sink !== undefined) {
      sink(event);
      return;
    }
    const buffered = this.#buffers.get(reviewId) ?? [];
    if (buffered.length < 64) buffered.push(event);
    this.#buffers.set(reviewId, buffered);
  }

  /** Drop a closed review's sink buffer; later emits for it are discarded. */
  close(reviewId: string): void {
    this.#sinks.delete(reviewId);
    this.#buffers.delete(reviewId);
  }
}

export interface DispatchReview {
  readonly reviewId: string;
  readonly requestId: string;
  readonly chainRootId: string;
  readonly turnIndex: number;
  readonly nonce: string;
  readonly payloadSha256: string;
  readonly hasTools: boolean;
}

export interface EventsOptions {
  readonly store: Store;
  readonly clock: Clock;
  readonly sleep: Sleep;
  readonly pairing: PairingWindow;
  readonly hub: ReviewEventHub;
  readonly maxReviewsPerHour: number;
  readonly transport?: Transport;
  readonly owner?: string;
  readonly subscriptionTtlMs?: number;
}

export interface SubscribeReceipt {
  readonly id: string;
  readonly refreshBefore: string;
  readonly cursor: null;
  readonly truncated: false;
}

interface LiveSubscription {
  readonly record: SubscriptionRecord;
  readonly arguments: JsonObject;
}

const HOUR_MS = 3_600_000;
const DEFAULT_SUBSCRIPTION_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_URL_LENGTH = 8192;

/** The single event this bridge publishes. */
export const REVIEW_EVENT_DEFINITION = {
  name: REVIEW_REQUESTED_EVENT,
  description:
    "Fired when one review turn is queued for the Semi-dot VM. Fetch the payload with get_review_payload, then submit_review.",
  delivery: ["webhook"],
  inputSchema: {
    type: "object",
    properties: { channel: { type: "string", description: "Optional filter label chosen by the subscriber." } },
    additionalProperties: false,
  },
  payloadSchema: {
    type: "object",
    properties: {
      request_id: { type: "string" },
      chain_root_id: { type: "string" },
      turn_index: { type: "integer", minimum: 0 },
      nonce: { type: "string", pattern: "^[0-9a-f]{32}$" },
      payload_sha256: { type: "string", pattern: "^[0-9a-f]{64}$" },
      channel: { type: "string", const: REVIEW_CHANNEL },
      has_tools: { type: "boolean" },
    },
    required: ["request_id", "chain_root_id", "turn_index", "nonce", "payload_sha256", "channel", "has_tools"],
    additionalProperties: false,
  },
} as const;

/** Deterministic internal run id: the wire subscribe body omits `run_id`. */
export function deriveRunId(url: string, secret: string, name: string, args: JsonObject): string {
  return `run_${sha256Hex(canonicalJson({ url, secret, name, arguments: args }))}`;
}

function boundaryRecord(value: unknown, label: string, allowed: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Problem(400, "invalid_event_subscription", `${label} must be an object`);
  }
  const record = value as Record<string, unknown>;
  const unknown = Object.keys(record).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) {
    throw new Problem(400, "unsupported_event_subscription", `${label} has unsupported fields: ${unknown.join(", ")}`);
  }
  return record;
}

function boundaryText(value: unknown, field: string, maxLength = MAX_URL_LENGTH): string {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength || value.includes("\0")) {
    throw new Problem(400, "invalid_event_subscription", `${field} must be a non-empty string`);
  }
  return value;
}

function parseSubscribe(value: unknown): {
  readonly name: string;
  readonly args: JsonObject;
  readonly url: string;
  readonly secret: string;
} {
  const params = boundaryRecord(value, "events/subscribe params", ["name", "arguments", "delivery", "cursor"]);
  if (params["cursor"] !== undefined && params["cursor"] !== null) {
    throw new Problem(400, "unsupported_event_cursor", "cursor-based event replay is not supported");
  }
  if (params["name"] !== REVIEW_REQUESTED_EVENT) {
    throw new Problem(400, "unknown_event", `only ${REVIEW_REQUESTED_EVENT} can be subscribed`);
  }
  const rawArguments = params["arguments"] ?? {};
  const argsRecord = boundaryRecord(rawArguments, "arguments", ["channel"]);
  const channel = argsRecord["channel"];
  if (channel !== undefined && (typeof channel !== "string" || channel.length === 0 || channel.length > 128)) {
    throw new Problem(400, "invalid_event_subscription", "arguments.channel must be a non-empty string");
  }
  const args: JsonObject = channel === undefined ? {} : { channel };
  const delivery = boundaryRecord(params["delivery"], "delivery", ["mode", "url", "secret"]);
  if (delivery["mode"] !== "webhook") {
    throw new Problem(400, "unsupported_event_subscription", 'delivery.mode must be "webhook"');
  }
  const url = boundaryText(delivery["url"], "delivery.url");
  try {
    new URL(url);
  } catch (error) {
    throw new Problem(400, "invalid_callback_url", "delivery.url must be an absolute URL", { cause: error });
  }
  const secret = validateSecret(boundaryText(delivery["secret"], "delivery.secret", 256));
  return { name: REVIEW_REQUESTED_EVENT, args, url, secret };
}

function parseUnsubscribe(value: unknown): { readonly args: JsonObject; readonly url: string | undefined } {
  const params = boundaryRecord(value, "events/unsubscribe params", ["name", "arguments", "delivery"]);
  if (params["name"] !== REVIEW_REQUESTED_EVENT) {
    throw new Problem(400, "unknown_event", `only ${REVIEW_REQUESTED_EVENT} can be subscribed`);
  }
  const argsRecord = boundaryRecord(params["arguments"] ?? {}, "arguments", ["channel"]);
  const channel = argsRecord["channel"];
  if (channel !== undefined && (typeof channel !== "string" || channel.length === 0 || channel.length > 128)) {
    throw new Problem(400, "invalid_event_subscription", "arguments.channel must be a non-empty string");
  }
  const args: JsonObject = channel === undefined ? {} : { channel };
  const delivery = params["delivery"];
  const url = delivery === undefined ? undefined : boundaryText(boundaryRecord(delivery, "delivery", ["url"])["url"], "delivery.url");
  return { args, url };
}

function eventIdFor(requestId: string, subscriptionId: string): string {
  return `evt_${sha256Hex(`${requestId}|${subscriptionId}`).slice(0, 32)}`;
}

export class Events {
  readonly #store: Store;
  readonly #clock: Clock;
  readonly #sleep: Sleep;
  readonly #pairing: PairingWindow;
  readonly #hub: ReviewEventHub;
  readonly #transport: Transport;
  readonly #owner: string;
  readonly #subscriptionTtlMs: number;
  readonly #maxReviewsPerHour: number;
  readonly #subscriptions = new Map<string, LiveSubscription>();
  readonly #queue: DispatchReview[] = [];
  readonly #hourly: number[] = [];
  #inFlight: DispatchReview | null = null;
  #running = false;
  #stopping = false;
  #lastErrorCode: string | null = null;

  constructor(options: EventsOptions) {
    this.#store = options.store;
    this.#clock = options.clock;
    this.#sleep = options.sleep;
    this.#pairing = options.pairing;
    this.#hub = options.hub;
    this.#transport = options.transport ?? webhookTransport;
    this.#owner = options.owner ?? "dots-reviewer";
    this.#subscriptionTtlMs = options.subscriptionTtlMs ?? DEFAULT_SUBSCRIPTION_TTL_MS;
    if (!Number.isSafeInteger(options.maxReviewsPerHour) || options.maxReviewsPerHour <= 0) {
      throw new Problem(400, "invalid_max_reviews_per_hour", "maxReviewsPerHour must be a positive integer");
    }
    this.#maxReviewsPerHour = options.maxReviewsPerHour;
    this.#hydrateSubscriptions();
  }

  #hydrateSubscriptions(): void {
    const now = this.#clock.now();
    for (const record of this.#store.listSubscriptions(this.#owner)) {
      if (record.state !== "disabled" && record.expiresAt <= now) continue;
      const args: JsonObject =
        deriveRunId(record.url, record.secret, REVIEW_REQUESTED_EVENT, { channel: REVIEW_CHANNEL }) === record.runId
          ? { channel: REVIEW_CHANNEL }
          : {};
      this.#subscriptions.set(record.id, { record, arguments: args });
    }
  }

  list(): Readonly<Record<string, unknown>> {
    return { events: [REVIEW_EVENT_DEFINITION] };
  }

  /**
   * Upsert a subscription. An already-active `(run_id, url, secret)` renewal is
   * accepted before the pairing gate so closing the window never drops a live
   * connector; a new subscription needs the window and a callback challenge.
   */
  async subscribe(value: unknown): Promise<SubscribeReceipt> {
    const params = parseSubscribe(value);
    const runId = deriveRunId(params.url, params.secret, params.name, params.args);
    const normalizedUrl = new URL(params.url).href;
    const id = `sub_${sha256Hex(canonicalJson([this.#owner, normalizedUrl, params.name, params.args, params.secret])).slice(0, 32)}`;
    const now = this.#clock.now();
    const existing = this.#store.subscription(runId, normalizedUrl);
    const renewal =
      existing !== undefined &&
      existing.state === "active" &&
      existing.expiresAt > now &&
      existing.owner === this.#owner &&
      existing.secret === params.secret;
    if (!renewal) {
      if (existing !== undefined && (existing.owner !== this.#owner || existing.secret !== params.secret)) {
        throw new Problem(
          409,
          "subscription_replacement_requires_unsubscribe",
          "a different secret cannot replace a live subscription",
        );
      }
      if (existing !== undefined && existing.state === "disabled") {
        throw new Problem(409, "subscription_disabled", "the delivery endpoint disabled this subscription");
      }
      if (!this.#pairing.isOpen(now)) {
        throw new Problem(403, "pairing_window_closed", "the pairing window is closed; run `cli pair` first");
      }
      await verifyCallback(this.#transport, this.#clock, { url: normalizedUrl, secret: params.secret, subscriptionId: id });
    }
    const seed = { id: existing?.id ?? id, runId, owner: this.#owner, url: normalizedUrl, secret: params.secret, expiresAt: now + this.#subscriptionTtlMs };
    const decision = authorizeSubscription({ store: this.#store, window: this.#pairing, clock: this.#clock }, seed);
    this.#subscriptions.set(decision.subscription.id, { record: decision.subscription, arguments: params.args });
    return {
      id: decision.subscription.id,
      refreshBefore: new Date(decision.subscription.expiresAt).toISOString(),
      cursor: null,
      truncated: false,
    };
  }

  unsubscribe(value: unknown): Readonly<Record<string, never>> {
    const params = parseUnsubscribe(value);
    const wanted = canonicalJson(params.args);
    let wantedUrl: string | undefined;
    if (params.url !== undefined) {
      try {
        wantedUrl = new URL(params.url).href;
      } catch (error) {
        throw new Problem(400, "invalid_callback_url", "delivery.url must be an absolute URL", { cause: error });
      }
    }
    for (const [id, live] of this.#subscriptions) {
      if (canonicalJson(live.arguments) !== wanted) continue;
      if (wantedUrl !== undefined && live.record.url !== wantedUrl) continue;
      this.#subscriptions.delete(id);
      this.#store.deleteSubscription(id);
    }
    return {};
  }

  /** Daemon-global hourly breaker; a refused turn is never counted. */
  admitReview(): { readonly allowed: boolean; readonly hourlyCount: number } {
    const now = this.#clock.now();
    this.#pruneHourly(now);
    if (this.#hourly.length >= this.#maxReviewsPerHour) return { allowed: false, hourlyCount: this.#hourly.length };
    this.#hourly.push(now);
    return { allowed: true, hourlyCount: this.#hourly.length };
  }

  get hourlyCount(): number {
    this.#pruneHourly(this.#clock.now());
    return this.#hourly.length;
  }

  get inFlightRequestId(): string | null {
    return this.#inFlight?.requestId ?? null;
  }

  get queuedCount(): number {
    return this.#queue.length;
  }

  get lastErrorCode(): string | null {
    return this.#lastErrorCode;
  }

  noteError(code: string): void {
    this.#lastErrorCode = code;
  }

  subscriptionCounts(): { readonly active: number; readonly disabled: number } {
    const now = this.#clock.now();
    let active = 0;
    let disabled = 0;
    for (const live of this.#subscriptions.values()) {
      if (live.record.state === "disabled") disabled += 1;
      else if (live.record.state === "active" && live.record.expiresAt > now) active += 1;
    }
    return { active, disabled };
  }

  /** Enqueue one review turn; returns its 0-based FIFO position. */
  enqueue(review: DispatchReview): number {
    const position = this.#queue.length + (this.#inFlight === null ? 0 : 1);
    this.#hub.emit(review.requestId, {
      event: "queued",
      data: {
        request_id: review.requestId,
        chain_root_id: review.chainRootId,
        turn_index: review.turnIndex,
        position,
      },
    });
    this.#queue.push(review);
    void this.#drain().catch((error: unknown) => {
      this.noteError(error instanceof Problem ? error.code : "dispatch_failed");
    });
    return position;
  }

  /** Remove a still-queued review; false when dispatch already started. */
  dequeue(reviewId: string): boolean {
    const index = this.#queue.findIndex((entry) => entry.reviewId === reviewId);
    if (index < 0) return false;
    this.#queue.splice(index, 1);
    return true;
  }

  stop(): void {
    this.#stopping = true;
    const pending = this.#queue.splice(0, this.#queue.length);
    for (const review of pending) this.#markStatus(review.requestId, "interrupted");
  }

  #pruneHourly(now: number): void {
    while (this.#hourly.length > 0 && now - (this.#hourly[0] ?? now) >= HOUR_MS) this.#hourly.shift();
  }

  #markStatus(reviewId: string, status: "interrupted" | "failed"): void {
    try {
      const current = this.#store.review(reviewId);
      if (current.status === "queued" || current.status === "awaiting_review") {
        this.#store.setReviewStatus(reviewId, status);
      }
    } catch { // no-excuse-ok: catch - a review may already be purged; the dispatcher never resurrects it
      // The review may already be gone (retention or a test teardown); the
      // dispatcher never resurrects it.
    }
  }

  #activeSubscriptions(): readonly LiveSubscription[] {
    const now = this.#clock.now();
    const active: LiveSubscription[] = [];
    for (const live of this.#subscriptions.values()) {
      if (live.record.state === "active" && live.record.expiresAt > now) active.push(live);
    }
    return active;
  }

  async #drain(): Promise<void> {
    if (this.#running) return;
    this.#running = true;
    try {
      while (this.#queue.length > 0 && !this.#stopping) {
        const next = this.#queue.shift();
        if (next === undefined) break;
        this.#inFlight = next;
        try {
          await this.#dispatch(next);
        } catch (error) {
          // One failed review must not strand the queue or become an unhandled
          // rejection: convert it to the daemon-global last-error and continue.
          this.noteError(error instanceof Problem ? error.code : "dispatch_failed");
        } finally {
          this.#inFlight = null;
        }
      }
    } finally {
      this.#running = false;
      this.#inFlight = null;
    }
  }

  async #dispatch(review: DispatchReview): Promise<void> {
    const current = this.#store.review(review.reviewId);
    if (current.status !== "queued") return;
    const subscriptions = this.#activeSubscriptions();
    if (subscriptions.length === 0) {
      this.noteError("no_active_subscription");
      this.#store.setReviewStatus(review.reviewId, "failed");
      this.#hub.emit(review.requestId, {
        event: "error",
        data: { request_id: review.requestId, code: "no_active_subscription", message: "no active review.requested subscription", retryable: false },
      });
      return;
    }
    const primary = subscriptions[0];
    if (primary === undefined) return;
    this.#store.setReviewStatus(review.reviewId, "awaiting_review");
    this.#hub.emit(review.requestId, {
      event: "dispatched",
      data: { request_id: review.requestId, turn_index: review.turnIndex, event_id: eventIdFor(review.requestId, primary.record.id), attempt: 1 },
    });

    let delivered = 0;
    let failureCode: string | null = null;
    for (const live of subscriptions) {
      const eventId = eventIdFor(review.requestId, live.record.id);
      const body = JSON.stringify({
        eventId,
        name: REVIEW_REQUESTED_EVENT,
        timestamp: new Date(this.#clock.now()).toISOString(),
        data: {
          request_id: review.requestId,
          chain_root_id: review.chainRootId,
          turn_index: review.turnIndex,
          nonce: review.nonce,
          payload_sha256: review.payloadSha256,
          channel: REVIEW_CHANNEL,
          has_tools: review.hasTools,
        },
        cursor: null,
      });
      let outcome: DeliveryOutcome;
      try {
        outcome = await sendWithRetry(
          { transport: this.#transport, store: this.#store, clock: this.#clock, sleep: this.#sleep },
          {
            url: live.record.url,
            secret: live.record.secret,
            subscriptionId: live.record.id,
            eventId,
            reviewId: review.reviewId,
            generation: live.record.generation,
            body,
            kind: "review",
          },
        );
      } catch (error) {
        outcome = {
          action: "transport_error",
          attempts: 1,
          status: null,
          code: error instanceof Problem ? error.code : "callback_failed",
        };
      }
      if (outcome.action === "delivered") {
        delivered += 1;
        continue;
      }
      failureCode = outcome.action === "subscription_disabled" ? "subscription_disabled" : (outcome.code ?? "callback_failed");
      if (outcome.action === "subscription_disabled") {
        const disabled = this.#store.setSubscriptionState(live.record.id, "disabled");
        this.#subscriptions.set(disabled.id, { record: disabled, arguments: live.arguments });
      }
      this.noteError(failureCode);
    }

    if (this.#stopping) return;
    const after = this.#store.review(review.reviewId);
    if (after.status === "cancelled" || after.status === "completed") return;
    if (delivered > 0) {
      if (after.status === "queued") this.#store.setReviewStatus(review.reviewId, "awaiting_review");
      return;
    }
    // A 413 already moved the review to `payload_too_large`; never overwrite a
    // terminal callback outcome with the generic failure state.
    if (after.status === "queued" || after.status === "awaiting_review") {
      this.#store.setReviewStatus(review.reviewId, "failed");
    }
    this.#hub.emit(review.requestId, {
      event: "error",
      data: {
        request_id: review.requestId,
        code: failureCode ?? "callback_failed",
        message: "the review.requested event could not be delivered",
        retryable: false,
      },
    });
  }
}

/** Fresh nonce for one review turn: 16 random bytes as 32 lowercase hex. */
export function reviewNonce(): string {
  return randomBytes(16).toString("hex");
}
