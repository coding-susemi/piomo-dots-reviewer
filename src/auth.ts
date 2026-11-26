/**
 * Connector and loopback authentication for the dots-reviewer bridge.
 *
 * v1 exposes exactly one connector auth mode: the 256-bit `secret_path`
 * (`/mcp-<64 lowercase hex>`). OAuth is deliberately absent, so there is no
 * mode switch that could be misconfigured. `/bridge/*` IPC uses a separate
 * loopback Bearer token plus a mutual HMAC health challenge, and the health
 * challenge never puts `bridge.secret` on the wire.
 */
import { createHmac, timingSafeEqual } from "node:crypto";

import { Problem } from "./contracts.js";
import type { Clock } from "./contracts.js";
import type { Store, SubscriptionRecord, SubscriptionSeed } from "./store.js";

export const HEALTH_NONCE_HEADER = "x-dots-health-nonce" as const;
export const HEALTH_HMAC_HEADER = "x-dots-health-hmac" as const;

const MCP_PATH = /^\/mcp-(?<secret>[0-9a-f]{64})$/u;
const MCP_SECRET = /^[0-9a-f]{64}$/u;
const BRIDGE_BEARER = /^Bearer (?<token>[A-Za-z0-9._~+/-]{16,256}=*)$/u;
const HEALTH_NONCE = /^[A-Za-z0-9_-]{16,128}$/u;
const HEX_HMAC = /^[0-9a-f]{64}$/u;
const MAX_PAIRING_WINDOW_MS = 3_600_000;

function constantTimeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  // `timingSafeEqual` throws on unequal lengths, so the length is compared
  // first; every secret compared here has a fixed length by construction.
  return a.length === b.length && timingSafeEqual(a, b);
}

function requireBridgeSecret(secret: string): string {
  if (typeof secret !== "string" || secret.length < 16 || secret.length > 256) {
    throw new Problem(500, "invalid_bridge_secret", "bridge.secret must be 16-256 characters");
  }
  return secret;
}

/**
 * The 64 lowercase hex characters carried after `/mcp-`, or `null` when the
 * path is not exactly `/mcp-<64 hex>` (short, long, uppercase, nested, or
 * percent-encoded paths never match).
 */
export function mcpPathSecret(pathname: string): string | null {
  return MCP_PATH.exec(pathname)?.groups?.["secret"] ?? null;
}

/**
 * Authenticate an MCP connector request against the persisted `mcpSecret`.
 * A malformed or wrong path is a 401; a malformed stored secret is a 500
 * because the daemon, not the client, is broken.
 */
export function authorizeMcpPath(pathname: string, expectedSecret: string): string {
  if (!MCP_SECRET.test(expectedSecret)) {
    throw new Problem(500, "invalid_mcp_secret", "the stored mcpSecret must be 64 lowercase hex characters");
  }
  const presented = mcpPathSecret(pathname);
  if (presented === null || !constantTimeEqual(presented, expectedSecret)) {
    throw new Problem(401, "invalid_secret_path", "the request path is not the active MCP secret path");
  }
  return presented;
}

/** Authenticate a loopback `/bridge/*` request with its Bearer token. */
export function authorizeBridgeBearer(header: string | undefined, bridgeSecret: string): void {
  requireBridgeSecret(bridgeSecret);
  const presented = header === undefined || header.length > 512 ? undefined : BRIDGE_BEARER.exec(header)?.groups?.["token"];
  if (presented === undefined || !constantTimeEqual(presented, bridgeSecret)) {
    throw new Problem(401, "invalid_bearer", "the bridge Bearer token is missing or wrong");
  }
}

/** Validate a health challenge nonce before it reaches HMAC or a header. */
export function requireHealthNonce(nonce: string | undefined): string {
  if (nonce === undefined || !HEALTH_NONCE.test(nonce)) {
    throw new Problem(400, "invalid_health_nonce", "the health nonce must be 16-128 base64url characters");
  }
  return nonce;
}

/** The responder side of the mutual health challenge: hex HMAC-SHA256(secret, nonce). */
export function healthHmac(bridgeSecret: string, nonce: string): string {
  requireBridgeSecret(bridgeSecret);
  return createHmac("sha256", bridgeSecret).update(requireHealthNonce(nonce), "utf8").digest("hex");
}

/** The caller side: accept only the responder's constant-time-equal HMAC. */
export function authorizeHealthHmac(
  bridgeSecret: string,
  nonce: string | undefined,
  presented: string | undefined,
): string {
  const expected = healthHmac(bridgeSecret, requireHealthNonce(nonce));
  if (presented === undefined || !HEX_HMAC.test(presented) || !constantTimeEqual(presented, expected)) {
    throw new Problem(401, "invalid_health_hmac", "the bridge health HMAC does not match");
  }
  return expected;
}

/**
 * `allowSubscribeUntil` pairing window. It gates NEW subscriptions only:
 * renewals of an already-active `(run_id, url, secret)` never consult it, so
 * closing the window cannot drop queued reviews.
 */
export class PairingWindow {
  readonly #clock: Clock;
  #allowSubscribeUntil: number | null;

  constructor(clock: Clock, allowSubscribeUntil: number | null = null) {
    if (allowSubscribeUntil !== null && (!Number.isSafeInteger(allowSubscribeUntil) || allowSubscribeUntil < 0)) {
      throw new Problem(400, "invalid_pairing_window", "allowSubscribeUntil must be a non-negative timestamp");
    }
    this.#clock = clock;
    this.#allowSubscribeUntil = allowSubscribeUntil;
  }

  get allowSubscribeUntil(): number | null {
    return this.#allowSubscribeUntil;
  }

  /** Open (or extend) the window from now and return the new deadline. */
  open(durationMs: number): number {
    if (!Number.isSafeInteger(durationMs) || durationMs <= 0 || durationMs > MAX_PAIRING_WINDOW_MS) {
      throw new Problem(400, "invalid_pairing_window", "the pairing window must be 1ms-1h");
    }
    this.#allowSubscribeUntil = this.#clock.now() + durationMs;
    return this.#allowSubscribeUntil;
  }

  close(): void {
    this.#allowSubscribeUntil = null;
  }

  isOpen(now: number = this.#clock.now()): boolean {
    return this.#allowSubscribeUntil !== null && now <= this.#allowSubscribeUntil;
  }
}

export interface PairingAuthority {
  readonly store: Pick<Store, "subscription" | "refreshBefore">;
  readonly window: PairingWindow;
  readonly clock: Clock;
}

export interface SubscriptionDecision {
  readonly subscription: SubscriptionRecord;
  readonly renewed: boolean;
}

/**
 * Accept an `events/subscribe` upsert. An already-active row with the same
 * owner and secret is refreshed regardless of the pairing window; anything
 * else is a new subscription and needs an open window.
 */
export function authorizeSubscription(authority: PairingAuthority, seed: SubscriptionSeed): SubscriptionDecision {
  const now = authority.clock.now();
  const existing = authority.store.subscription(seed.runId, seed.url);
  if (existing !== undefined) {
    if (existing.owner !== seed.owner || existing.secret !== seed.secret) {
      throw new Problem(
        409,
        "subscription_replacement_requires_unsubscribe",
        "a different owner or secret cannot replace a live subscription",
      );
    }
    if (existing.state === "disabled") {
      throw new Problem(409, "subscription_disabled", "the delivery endpoint disabled this subscription");
    }
    if (existing.state === "active" && existing.expiresAt > now) {
      return { subscription: authority.store.refreshBefore(seed), renewed: true };
    }
  }
  if (!authority.window.isOpen(now)) {
    throw new Problem(403, "pairing_window_closed", "the pairing window is closed; run `cli pair` before subscribing");
  }
  return { subscription: authority.store.refreshBefore(seed), renewed: existing !== undefined };
}
