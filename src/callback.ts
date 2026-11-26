// allow: SIZE_OK - Todo 3 pins the SSRF guard, the DNS-pinned transport, and
// the Standard Webhooks retry loop into src/callback.ts as one seam.
/**
 * SSRF-hardened Standard Webhooks delivery for review subscriptions.
 *
 * The production `Transport` is the only place outbound callback policy is
 * enforced: HTTPS only, no credentials/fragments/non-443 ports, no IP-literal
 * hosts, every resolved address public, and the validated address pinned into
 * the TLS socket's `lookup`. Tests and isolated E2E runs inject a loopback
 * `Transport`; the policy then lives in the injected seam, not here.
 */
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import type { IncomingHttpHeaders } from "node:http";
import { BlockList, isIP } from "node:net";
import { Webhook } from "standardwebhooks";

import { Problem } from "./contracts.js";
import type { Clock, Sleep, Transport, TransportRequest, TransportResponse } from "./contracts.js";
import type { Store } from "./store.js";
import { systemClock } from "./system.js";

export const CALLBACK_TIMEOUT_MS = 10_000;
export const CALLBACK_MAX_BYTES = 262_144;
export const DELIVERY_MAX_ATTEMPTS = 3;
export const DELIVERY_BACKOFF_MS = 1_000;

const WEBHOOK_SECRET = /^whsec_[A-Za-z0-9+/]+={0,2}$/u;

export type AddressFamily = 4 | 6;

export interface ResolvedAddress {
  readonly address: string;
  readonly family: number;
}

export type Resolver = (hostname: string) => Promise<readonly ResolvedAddress[]>;

export interface CallbackTarget {
  readonly url: URL;
  readonly address: string;
  readonly family: AddressFamily;
}

/** IPv4 ranges that must never receive a callback (RFC1918, CGNAT, docs, ...). */
const DENIED_V4: readonly (readonly [string, number])[] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];

/** IPv6 special ranges; everything outside 2000::/3 is already refused. */
const DENIED_V6: readonly (readonly [string, number])[] = [
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["3fff::", 20],
  ["fc00::", 7],
  ["fe80::", 10],
];

const denied = new BlockList();
for (const [address, prefix] of DENIED_V4) denied.addSubnet(address, prefix, "ipv4");
for (const [address, prefix] of DENIED_V6) denied.addSubnet(address, prefix, "ipv6");
const publicV6 = new BlockList();
publicV6.addSubnet("2000::", 3, "ipv6");

/** True only for globally routable unicast addresses. */
export function publicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !denied.check(address, "ipv4");
  return family === 6 && publicV6.check(address, "ipv6") && !denied.check(address, "ipv6");
}

const dnsResolver: Resolver = async (hostname) => {
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  return addresses.map((entry) => ({ address: entry.address, family: entry.family }));
};

function parseCallbackUrl(value: string): URL {
  try {
    return new URL(value);
  } catch (error) {
    throw new Problem(400, "invalid_callback_url", "callback URL is not a valid absolute URL", { cause: error });
  }
}

/**
 * Validate a callback URL and resolve it to exactly one pinned address. Any
 * resolved address that is not public refuses the whole hostname, so a mixed
 * answer cannot be used for DNS rebinding.
 */
export async function callbackAddress(input: string, resolver: Resolver = dnsResolver): Promise<CallbackTarget> {
  const url = parseCallbackUrl(input);
  if (url.protocol !== "https:") throw new Problem(400, "invalid_callback_url", "callback URL must use https");
  if (url.username !== "" || url.password !== "") {
    throw new Problem(400, "callback_credentials_forbidden", "callback URL must not embed credentials");
  }
  if (input.includes("#") || url.hash !== "") {
    throw new Problem(400, "callback_fragment_forbidden", "callback URL must not carry a fragment");
  }
  if (url.port !== "" && url.port !== "443") {
    throw new Problem(400, "callback_port_forbidden", "callback URL must use the default https port");
  }
  const hostname = url.hostname.replace(/^\[|\]$/gu, "");
  if (hostname.length === 0) throw new Problem(400, "invalid_callback_url", "callback URL has no host");
  if (isIP(hostname) !== 0) {
    throw new Problem(400, "callback_ip_literal_host", "callback hosts must be DNS names, not IP literals");
  }
  let resolved: readonly ResolvedAddress[];
  try {
    resolved = await resolver(hostname);
  } catch (error) {
    throw new Problem(400, "callback_dns_failed", `cannot resolve callback host ${hostname}`, { cause: error });
  }
  if (resolved.length === 0) {
    throw new Problem(400, "callback_dns_failed", `callback host ${hostname} has no addresses`);
  }
  for (const entry of resolved) {
    if (isIP(entry.address) !== entry.family || !publicAddress(entry.address)) {
      throw new Problem(400, "callback_non_public_address", `callback host ${hostname} resolves to a non-public address`);
    }
  }
  const first = resolved[0];
  if (first === undefined) throw new Problem(400, "callback_dns_failed", `callback host ${hostname} has no addresses`);
  return { url, address: first.address, family: first.family === 6 ? 6 : 4 };
}

function headerRecord(headers: IncomingHttpHeaders): Record<string, string> {
  const record: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (typeof value === "string") record[name] = value;
    else if (Array.isArray(value) && value.length > 0) record[name] = value.join(", ");
  }
  return record;
}

export interface WebhookTransportOptions {
  readonly clock?: Clock;
  readonly resolver?: Resolver;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
}

/**
 * Production transport: one POST to the validated, DNS-pinned address with TLS
 * hostname verification, a bounded deadline, and a bounded response body.
 */
export function createWebhookTransport(options: WebhookTransportOptions = {}): Transport {
  const clock = options.clock ?? systemClock;
  const resolver = options.resolver ?? dnsResolver;
  const timeoutMs = options.timeoutMs ?? CALLBACK_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? CALLBACK_MAX_BYTES;
  return {
    request: async (request: TransportRequest): Promise<TransportResponse> => {
      if (request.method !== "POST") {
        throw new Problem(400, "invalid_callback_method", "callback delivery is POST only");
      }
      const body = request.body ?? "";
      const length = Buffer.byteLength(body, "utf8");
      if (length > maxBytes) {
        throw new Problem(413, "callback_body_limit", `callback body exceeds ${maxBytes} bytes`);
      }
      const started = clock.now();
      const target = await callbackAddress(request.url.href, resolver);
      const elapsed = clock.now() - started;
      if (elapsed >= timeoutMs) {
        throw new Problem(504, "callback_timeout", "callback deadline elapsed before the request was sent");
      }
      return await new Promise<TransportResponse>((resolve, reject) => {
        let settled = false;
        const signal = request.signal;
        const abort = (): void => {
          req.destroy();
          fail(new Problem(502, "callback_network", "callback request aborted"));
        };
        const settle = (): boolean => {
          if (settled) return false;
          settled = true;
          signal?.removeEventListener("abort", abort);
          return true;
        };
        const fail = (problem: Problem): void => {
          if (settle()) reject(problem);
        };
        const req = httpsRequest(
          target.url,
          {
            method: "POST",
            agent: false,
            rejectUnauthorized: true,
            timeout: timeoutMs - elapsed,
            lookup: (_hostname, lookupOptions, callback) => {
              if (lookupOptions.all === true) callback(null, [{ address: target.address, family: target.family }]);
              else callback(null, target.address, target.family);
            },
            headers: { ...request.headers, "content-length": String(length) },
          },
          (res) => {
            const chunks: Buffer[] = [];
            let received = 0;
            res.on("data", (chunk: Buffer) => {
              received += chunk.length;
              if (received > maxBytes) {
                res.destroy();
                fail(new Problem(502, "callback_response_limit", `callback response exceeds ${maxBytes} bytes`));
                return;
              }
              chunks.push(chunk);
            });
            res.once("error", (error: Error) => {
              fail(new Problem(502, "callback_network", "callback response failed", { cause: error }));
            });
            res.once("end", () => {
              if (!settle()) return;
              resolve({
                status: res.statusCode ?? 0,
                headers: headerRecord(res.headers),
                body: Buffer.concat(chunks).toString("utf8"),
              });
            });
          },
        );
        req.once("timeout", () => {
          req.destroy();
          fail(new Problem(504, "callback_timeout", "callback request timed out"));
        });
        req.once("error", (error: Error) => {
          fail(new Problem(502, "callback_network", "callback request failed", { cause: error }));
        });
        if (signal !== undefined) {
          if (signal.aborted) abort();
          else signal.addEventListener("abort", abort, { once: true });
        }
        req.end(body);
      });
    },
  };
}

/** Production default; every webhook goes through the SSRF-pinned transport. */
export const webhookTransport: Transport = createWebhookTransport();

/** `whsec_` secrets must decode to 24-64 canonical base64 bytes. */
export function validateSecret(secret: string): string {
  if (typeof secret !== "string" || !WEBHOOK_SECRET.test(secret)) {
    throw new Problem(400, "invalid_secret", "webhook secret must be whsec_<base64>");
  }
  const encoded = secret.slice("whsec_".length);
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.length < 24 || bytes.length > 64 || bytes.toString("base64") !== encoded) {
    throw new Problem(400, "invalid_secret", "webhook secret must decode to 24-64 bytes of canonical base64");
  }
  return secret;
}

function headerText(value: string, field: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 || value.includes("\0")) {
    throw new Problem(400, `invalid_${field}`, `${field} must be a non-empty string of at most 256 characters`);
  }
  return value;
}

/** Standard Webhooks headers for one delivery attempt. */
export function signingHeaders(
  secret: string,
  eventId: string,
  subscriptionId: string,
  body: string,
  at: Date,
): Record<string, string> {
  validateSecret(secret);
  return {
    "content-type": "application/json",
    "webhook-id": headerText(eventId, "event_id"),
    "webhook-timestamp": String(Math.floor(at.getTime() / 1000)),
    "webhook-signature": new Webhook(secret).sign(eventId, at, body),
    "x-mcp-subscription-id": headerText(subscriptionId, "subscription_id"),
  };
}

export interface VerifyCallbackRequest {
  readonly url: string;
  readonly secret: string;
  readonly subscriptionId: string;
  readonly timeoutMs?: number;
}

function echoedChallenge(body: string, maxBytes: number): unknown {
  if (Buffer.byteLength(body, "utf8") > maxBytes) return undefined;
  try {
    const parsed: unknown = JSON.parse(body);
    return parsed !== null && typeof parsed === "object" ? Reflect.get(parsed, "challenge") : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Prove the subscriber can receive and echo a fresh single-use challenge.
 * The challenge is regenerated per call and compared in constant time, so a
 * replayed echo of an earlier challenge never verifies.
 */
export async function verifyCallback(transport: Transport, clock: Clock, request: VerifyCallbackRequest): Promise<void> {
  validateSecret(request.secret);
  const challenge = randomBytes(32).toString("base64url");
  const body = JSON.stringify({ type: "verification", challenge });
  const headers = signingHeaders(request.secret, `verification_${randomUUID()}`, request.subscriptionId, body, new Date(clock.now()));
  let response: TransportResponse;
  try {
    response = await transport.request({
      url: parseCallbackUrl(request.url),
      method: "POST",
      headers,
      body,
      ...(request.timeoutMs === undefined ? {} : { timeoutMs: request.timeoutMs }),
    });
  } catch (error) {
    if (error instanceof Problem) throw error;
    throw new Problem(502, "callback_network", "callback verification failed", { cause: error });
  }
  if (response.status < 200 || response.status >= 300) {
    throw new Problem(400, "callback_challenge_failed", `callback verification returned ${response.status}`);
  }
  const echo = echoedChallenge(response.body, CALLBACK_MAX_BYTES);
  if (typeof echo !== "string" || echo.length !== challenge.length) {
    throw new Problem(400, "callback_challenge_failed", "callback verification did not echo the challenge");
  }
  const left = Buffer.from(echo, "utf8");
  const right = Buffer.from(challenge, "utf8");
  if (!timingSafeEqual(left, right)) {
    throw new Problem(400, "callback_challenge_failed", "callback verification echoed the wrong challenge");
  }
}

export type DeliveryKind = "review" | "subscription";

export type DeliveryAction =
  | "delivered"
  | "retry_exhausted"
  | "redirect_disallowed"
  | "subscription_disabled"
  | "payload_too_large"
  | "client_error"
  | "transport_error";

export interface DeliveryOutcome {
  readonly action: DeliveryAction;
  readonly attempts: number;
  readonly status: number | null;
  readonly code: string | null;
}

export interface DeliveryAuthorities {
  readonly transport: Transport;
  readonly store: Pick<Store, "beginAttempt" | "finishAttempt" | "setReviewStatus">;
  readonly clock: Clock;
  readonly sleep: Sleep;
}

export interface DeliveryRequest {
  readonly url: string;
  readonly secret: string;
  readonly subscriptionId: string;
  readonly eventId: string;
  readonly reviewId: string;
  readonly generation: number;
  readonly body: string;
  readonly kind: DeliveryKind;
  readonly timeoutMs?: number;
}

function transient(problem: Problem): boolean {
  return problem.status >= 500 && problem.status <= 599;
}

function terminal(problem: Problem): DeliveryOutcome {
  return {
    action: problem.status === 413 ? "payload_too_large" : "transport_error",
    attempts: 1,
    status: null,
    code: problem.code,
  };
}

/**
 * Deliver one event with at most three attempts on transient network errors and
 * 5xx responses. The `eventId` and JSON body bytes are identical on every
 * attempt; `webhook-timestamp`/`webhook-signature` are minted per attempt from
 * the injected clock. Redirects and 4xx responses are never retried, and each
 * attempt is claimed through the store so a crash cannot double-dispatch.
 */
export async function sendWithRetry(
  authorities: DeliveryAuthorities,
  request: DeliveryRequest,
): Promise<DeliveryOutcome> {
  validateSecret(request.secret);
  const url = parseCallbackUrl(request.url);
  const { transport, store, clock, sleep } = authorities;
  const markTooLarge = (): void => {
    if (request.kind === "review") store.setReviewStatus(request.reviewId, "payload_too_large");
  };

  for (let attempt = 1; attempt <= DELIVERY_MAX_ATTEMPTS; attempt += 1) {
    store.beginAttempt(request.eventId, request.reviewId, attempt, request.generation);
    const headers = signingHeaders(request.secret, request.eventId, request.subscriptionId, request.body, new Date(clock.now()));
    const last = attempt === DELIVERY_MAX_ATTEMPTS;
    let response: TransportResponse;
    try {
      response = await transport.request({
        url,
        method: "POST",
        headers,
        body: request.body,
        ...(request.timeoutMs === undefined ? {} : { timeoutMs: request.timeoutMs }),
      });
    } catch (error) {
      const problem =
        error instanceof Problem ? error : new Problem(502, "callback_network", "callback request failed", { cause: error });
      store.finishAttempt(request.eventId, attempt, { status: "failed" });
      if (problem.status === 413) {
        markTooLarge();
        return { ...terminal(problem), attempts: attempt };
      }
      if (!transient(problem)) return { ...terminal(problem), attempts: attempt };
      if (last) return { action: "retry_exhausted", attempts: attempt, status: null, code: problem.code };
      await sleep.sleep(DELIVERY_BACKOFF_MS * 2 ** (attempt - 1));
      continue;
    }

    const status = response.status;
    const delivered = status >= 200 && status < 300;
    store.finishAttempt(
      request.eventId,
      attempt,
      status >= 100 && status <= 599
        ? { status: delivered ? "delivered" : "failed", responseStatus: status }
        : { status: "failed" },
    );

    if (delivered) return { action: "delivered", attempts: attempt, status, code: null };
    if (status >= 300 && status < 400) {
      return { action: "redirect_disallowed", attempts: attempt, status, code: "redirect_disallowed" };
    }
    if (status === 410) {
      return { action: "subscription_disabled", attempts: attempt, status, code: "subscription_disabled" };
    }
    if (status === 413) {
      markTooLarge();
      return { action: "payload_too_large", attempts: attempt, status, code: "payload_too_large" };
    }
    if (status >= 400 && status < 500) {
      return { action: "client_error", attempts: attempt, status, code: "callback_rejected" };
    }
    if (last) return { action: "retry_exhausted", attempts: attempt, status, code: "callback_server_error" };
    await sleep.sleep(DELIVERY_BACKOFF_MS * 2 ** (attempt - 1));
  }

  throw new Problem(500, "delivery_loop_exhausted", "delivery loop terminated without an outcome");
}
