// allow: SIZE_OK - Todo 3 pins every auth/callback happy, failure, and
// adversarial case into the single test module the plan names.
import assert from "node:assert/strict";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { rmSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Webhook } from "standardwebhooks";

import {
  authorizeBridgeBearer,
  authorizeHealthHmac,
  authorizeMcpPath,
  authorizeSubscription,
  healthHmac,
  mcpPathSecret,
  PairingWindow,
  requireHealthNonce,
} from "../src/auth.js";
import {
  CALLBACK_MAX_BYTES,
  DELIVERY_BACKOFF_MS,
  callbackAddress,
  createWebhookTransport,
  publicAddress,
  sendWithRetry,
  signingHeaders,
  validateSecret,
  verifyCallback,
  webhookTransport,
} from "../src/callback.js";
import type { DeliveryKind, DeliveryRequest, Resolver } from "../src/callback.js";
import { Problem } from "../src/contracts.js";
import type { Clock, Sleep, Transport } from "../src/contracts.js";
import { Store } from "../src/store.js";

const TEST_ROOT = fileURLToPath(new URL("../../.test-tmp", import.meta.url));
const roots: string[] = [];
let cleaned = false;

// Standard Webhooks verifies timestamps against real time, so the fake clock
// is anchored to the current second; every advance afterwards is explicit.
const CLOCK_BASE = Math.floor(Date.now() / 1000) * 1000;
const MCP_SECRET = "0123456789abcdef".repeat(4);
const OTHER_MCP_SECRET = "fedcba9876543210".repeat(4);
const BRIDGE_SECRET = randomBytes(32).toString("hex");
const WEBHOOK_SECRET = `whsec_${randomBytes(32).toString("base64")}`;

function errorCode(error: unknown): string | undefined {
  if (error instanceof Error && "code" in error) {
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function cleanup(): void {
  if (cleaned) return;
  cleaned = true;
  for (const root of roots) rmSync(root, { recursive: true, force: true });
  try {
    rmdirSync(TEST_ROOT);
  } catch (error) {
    const code = errorCode(error);
    if (code !== "ENOENT" && code !== "ENOTEMPTY") throw error;
  }
}

after(cleanup);
process.once("exit", cleanup);

function newStateDir(): string {
  const root = join(TEST_ROOT, `auth-${randomUUID()}`);
  roots.push(root);
  return join(root, "state");
}

interface FakeClock {
  readonly clock: Clock;
  advance(ms: number): void;
}

function fakeClock(start = CLOCK_BASE): FakeClock {
  let now = start;
  return {
    clock: { now: () => now },
    advance(ms: number): void {
      now += ms;
    },
  };
}

function advancingSleep(clock: FakeClock): { readonly sleep: Sleep; readonly delays: number[] } {
  const delays: number[] = [];
  return {
    delays,
    sleep: {
      sleep: async (ms: number): Promise<void> => {
        delays.push(ms);
        clock.advance(ms);
      },
    },
  };
}

function expectProblem(run: () => unknown, status: number, code?: string): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.status, status);
    if (code !== undefined) assert.equal(error.code, code);
    return true;
  });
}

async function expectRejection(run: () => Promise<unknown>, status: number, code?: string): Promise<void> {
  await assert.rejects(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.status, status);
    if (code !== undefined) assert.equal(error.code, code);
    return true;
  });
}

const PUBLIC_RESOLVER: Resolver = async () => [{ address: "93.184.216.34", family: 4 }];

function deliveryStore(): {
  readonly store: Store;
  readonly clock: FakeClock;
  readonly sleep: { readonly sleep: Sleep; readonly delays: number[] };
  readonly reviewId: string;
} {
  const clock = fakeClock();
  const store = new Store(newStateDir(), { clock: clock.clock });
  const review = store.createReview({
    requestId: randomUUID(),
    chainRootId: randomUUID(),
    turnIndex: 0,
    nonce: randomBytes(16).toString("hex"),
    payloadSha256: "d".repeat(64),
    observedPaths: [],
    requireCitations: true,
    status: "awaiting_review",
  });
  return { store, clock, sleep: advancingSleep(clock), reviewId: review.requestId };
}

function deliveryRequest(reviewId: string, overrides: Partial<DeliveryRequest> = {}): DeliveryRequest {
  return {
    url: "https://callback.example/hook",
    secret: WEBHOOK_SECRET,
    subscriptionId: "sub_1",
    eventId: `evt_${randomUUID()}`,
    reviewId,
    generation: 1,
    body: JSON.stringify({ type: "review.requested", request_id: reviewId }),
    kind: "review",
    ...overrides,
  };
}

test("secret_path auth accepts only the exact 256-bit lowercase path", () => {
  assert.equal(mcpPathSecret(`/mcp-${MCP_SECRET}`), MCP_SECRET);
  assert.equal(authorizeMcpPath(`/mcp-${MCP_SECRET}`, MCP_SECRET), MCP_SECRET);
  const malformed = [
    `/mcp-${MCP_SECRET.slice(0, 63)}`,
    `/mcp-${MCP_SECRET}0`,
    `/mcp-${MCP_SECRET.toUpperCase()}`,
    `/mcp-${MCP_SECRET.slice(0, 63)}g`,
    `/mcp-${MCP_SECRET}/`,
    `/mcp-${MCP_SECRET}/extra`,
    `/mcp-other/mcp-${MCP_SECRET}`,
    `/mcp-${MCP_SECRET}.json`,
    "/mcp-",
    "/",
    "",
    `/MCP-${MCP_SECRET}`,
    `/mcp-${MCP_SECRET}%20`,
  ];
  for (const path of malformed) {
    assert.equal(mcpPathSecret(path), null, path);
    expectProblem(() => authorizeMcpPath(path, MCP_SECRET), 401, "invalid_secret_path");
  }
  expectProblem(() => authorizeMcpPath(`/mcp-${OTHER_MCP_SECRET}`, MCP_SECRET), 401, "invalid_secret_path");
  expectProblem(() => authorizeMcpPath(`/mcp-${MCP_SECRET}`, "not-a-secret"), 500, "invalid_mcp_secret");
});

test("loopback Bearer auth compares the bridge secret and nothing else", () => {
  authorizeBridgeBearer(`Bearer ${BRIDGE_SECRET}`, BRIDGE_SECRET);
  const wrongSecret = BRIDGE_SECRET === "0".repeat(64) ? "1".repeat(64) : "0".repeat(64);
  const rejected = [
    undefined,
    "",
    "Bearer",
    `Bearer  ${BRIDGE_SECRET}`,
    `bearer ${BRIDGE_SECRET}`,
    `Basic ${BRIDGE_SECRET}`,
    `Bearer ${wrongSecret}`,
    `Bearer ${BRIDGE_SECRET} extra`,
    `Bearer ${BRIDGE_SECRET.slice(0, 63)}`,
  ];
  for (const header of rejected) expectProblem(() => authorizeBridgeBearer(header, BRIDGE_SECRET), 401, "invalid_bearer");
  expectProblem(() => authorizeBridgeBearer(`Bearer ${BRIDGE_SECRET}`, ""), 500, "invalid_bridge_secret");
});

test("mutual health HMAC signs the nonce and rejects mismatched secrets", () => {
  const nonce = randomBytes(24).toString("base64url");
  const expected = createHmac("sha256", BRIDGE_SECRET).update(nonce).digest("hex");
  assert.equal(healthHmac(BRIDGE_SECRET, nonce), expected);
  assert.equal(authorizeHealthHmac(BRIDGE_SECRET, nonce, expected), expected);
  const otherSecret = randomBytes(32).toString("hex");
  const wrongHex = expected === "f".repeat(64) ? "e".repeat(64) : "f".repeat(64);
  expectProblem(() => authorizeHealthHmac(BRIDGE_SECRET, nonce, healthHmac(otherSecret, nonce)), 401, "invalid_health_hmac");
  expectProblem(() => authorizeHealthHmac(BRIDGE_SECRET, nonce, expected.slice(0, 63)), 401, "invalid_health_hmac");
  expectProblem(() => authorizeHealthHmac(BRIDGE_SECRET, nonce, wrongHex), 401, "invalid_health_hmac");
  expectProblem(() => authorizeHealthHmac(BRIDGE_SECRET, nonce, undefined), 401, "invalid_health_hmac");
  expectProblem(() => authorizeHealthHmac(BRIDGE_SECRET, undefined, expected), 400, "invalid_health_nonce");
  expectProblem(() => requireHealthNonce("too-short"), 400, "invalid_health_nonce");
  expectProblem(() => requireHealthNonce("has spaces and is long enough"), 400, "invalid_health_nonce");
  expectProblem(() => healthHmac("", nonce), 500, "invalid_bridge_secret");
});

test("pairing window stays open through its deadline and closes one millisecond later", () => {
  const clock = fakeClock();
  const window = new PairingWindow(clock.clock);
  const until = window.open(1_000);
  clock.advance(1_000);
  assert.equal(window.allowSubscribeUntil, until);
  assert.equal(window.isOpen(), true);
  clock.advance(1);
  assert.equal(window.isOpen(), false);
  window.open(1_000);
  assert.equal(window.isOpen(), true);
  window.close();
  assert.equal(window.allowSubscribeUntil, null);
  assert.equal(window.isOpen(), false);
  expectProblem(() => window.open(0), 400, "invalid_pairing_window");
  expectProblem(() => window.open(3_600_001), 400, "invalid_pairing_window");
  expectProblem(() => new PairingWindow(clock.clock, -1), 400, "invalid_pairing_window");
});

test("pairing window gates new subscriptions but never renewal of an active one", () => {
  const clock = fakeClock();
  const store = new Store(newStateDir(), { clock: clock.clock });
  try {
    const window = new PairingWindow(clock.clock);
    const authority = { store, window, clock: clock.clock };
    const expiresAt = clock.clock.now() + 3_600_000;
    const seed = {
      id: randomUUID(),
      runId: "run_pair",
      owner: "owner",
      url: "https://callback.example/receive",
      secret: WEBHOOK_SECRET,
      expiresAt,
    };
    expectProblem(() => authorizeSubscription(authority, seed), 403, "pairing_window_closed");

    window.open(300_000);
    const created = authorizeSubscription(authority, seed);
    assert.equal(created.renewed, false);
    assert.equal(created.subscription.state, "active");
    assert.equal(created.subscription.generation, 1);

    const queued = store.createReview({
      requestId: randomUUID(),
      chainRootId: randomUUID(),
      turnIndex: 0,
      nonce: "b".repeat(32),
      payloadSha256: "c".repeat(64),
      observedPaths: [],
      requireCitations: true,
    });

    clock.advance(300_001);
    assert.equal(window.isOpen(), false);
    const renewed = authorizeSubscription(authority, {
      ...seed,
      id: randomUUID(),
      expiresAt: clock.clock.now() + 3_600_000,
    });
    assert.equal(renewed.renewed, true);
    assert.equal(renewed.subscription.id, created.subscription.id);
    assert.equal(renewed.subscription.generation, 2);
    assert.equal(store.review(queued.requestId).status, "queued");

    expectProblem(
      () => authorizeSubscription(authority, { ...seed, id: randomUUID(), url: "https://other.example/receive", expiresAt }),
      403,
      "pairing_window_closed",
    );
    expectProblem(
      () => authorizeSubscription(authority, { ...seed, secret: `whsec_${randomBytes(32).toString("base64")}` }),
      409,
      "subscription_replacement_requires_unsubscribe",
    );
    expectProblem(() => authorizeSubscription(authority, { ...seed, owner: "intruder" }), 409, "subscription_replacement_requires_unsubscribe");
  } finally {
    store.close();
  }
});

test("a disabled subscription is refused even while the pairing window is open", () => {
  const clock = fakeClock();
  const directory = newStateDir();
  const store = new Store(directory, { clock: clock.clock });
  try {
    const window = new PairingWindow(clock.clock);
    window.open(60_000);
    const authority = { store, window, clock: clock.clock };
    const seed = {
      id: randomUUID(),
      runId: "run_disabled",
      owner: "owner",
      url: "https://callback.example/receive",
      secret: WEBHOOK_SECRET,
      expiresAt: clock.clock.now() + 3_600_000,
    };
    authorizeSubscription(authority, seed);
    const db = new DatabaseSync(join(directory, "probe.sqlite"));
    try {
      db.prepare("UPDATE subscriptions SET state='disabled' WHERE run_id=?").run(seed.runId);
    } finally {
      db.close();
    }
    expectProblem(() => authorizeSubscription(authority, seed), 409, "subscription_disabled");
  } finally {
    store.close();
  }
});

test("publicAddress blocks private, reserved, and translated ranges", () => {
  const blocked = [
    "0.0.0.0",
    "10.1.2.3",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "127.255.255.254",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.51.100.7",
    "203.0.113.9",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:10.0.0.1",
    "::ffff:8.8.8.8",
    "64:ff9b::808:808",
    "2001::1",
    "2001:db8::1",
    "2002:808:808::1",
    "3fff::1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "ff02::1",
    "not-an-ip",
  ];
  for (const address of blocked) assert.equal(publicAddress(address), false, address);
  for (const address of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001:81b::200e"]) {
    assert.equal(publicAddress(address), true, address);
  }
});

test("callbackAddress accepts public https targets and pins the resolved address", async () => {
  const target = await callbackAddress("https://callback.example/hook", PUBLIC_RESOLVER);
  assert.equal(target.url.hostname, "callback.example");
  assert.equal(target.address, "93.184.216.34");
  assert.equal(target.family, 4);
  const v6 = await callbackAddress("https://callback.example:443/hook", async () => [
    { address: "2606:4700:4700::1111", family: 6 },
  ]);
  assert.equal(v6.family, 6);
});

test("callbackAddress refuses non-https, credentials, fragments, ports, literals, and bad DNS", async () => {
  const invalid: readonly (readonly [string, number, string])[] = [
    ["http://callback.example/hook", 400, "invalid_callback_url"],
    ["https://user:pass@callback.example/hook", 400, "callback_credentials_forbidden"],
    ["https://callback.example/hook#fragment", 400, "callback_fragment_forbidden"],
    ["https://callback.example:8443/hook", 400, "callback_port_forbidden"],
    ["https://127.0.0.1/hook", 400, "callback_ip_literal_host"],
    ["https://169.254.169.254/latest/meta-data", 400, "callback_ip_literal_host"],
    ["https://[::1]/hook", 400, "callback_ip_literal_host"],
    ["https://[fc00::1]/hook", 400, "callback_ip_literal_host"],
    ["https://[::ffff:93.184.216.34]/hook", 400, "callback_ip_literal_host"],
    ["file:///etc/passwd", 400, "invalid_callback_url"],
    ["not a url", 400, "invalid_callback_url"],
  ];
  for (const [url, status, code] of invalid) {
    await expectRejection(() => callbackAddress(url, PUBLIC_RESOLVER), status, code);
  }
  await expectRejection(
    () =>
      callbackAddress("https://callback.example/hook", async () => {
        throw new Error("ENOTFOUND");
      }),
    400,
    "callback_dns_failed",
  );
  await expectRejection(() => callbackAddress("https://callback.example/hook", async () => []), 400, "callback_dns_failed");
  await expectRejection(
    () =>
      callbackAddress("https://callback.example/hook", async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "10.0.0.5", family: 4 },
      ]),
    400,
    "callback_non_public_address",
  );
  await expectRejection(
    () => callbackAddress("https://callback.example/hook", async () => [{ address: "93.184.216.34", family: 6 }]),
    400,
    "callback_non_public_address",
  );
});

test("production transport refuses every private or malformed target before any connection", async () => {
  const clock = fakeClock();
  let resolved = 0;
  const resolver: Resolver = async () => {
    resolved += 1;
    return [{ address: "93.184.216.34", family: 4 }];
  };
  const transport = createWebhookTransport({ clock: clock.clock, resolver });
  const refused = [
    "https://127.0.0.1/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://[::1]/hook",
    "https://[fc00::1]/hook",
    "https://0.0.0.0/hook",
    "http://callback.example/hook",
    "https://callback.example:8443/hook",
    "https://user:pass@callback.example/hook",
    "https://callback.example/hook#frag",
  ];
  for (const url of refused) {
    await expectRejection(
      () => transport.request({ url: new URL(url), method: "POST", headers: {}, body: "{}" }),
      400,
    );
  }
  assert.equal(resolved, 0);
  await expectRejection(
    () =>
      webhookTransport.request({
        url: new URL("https://127.0.0.1/hook"),
        method: "POST",
        headers: {},
        body: "{}",
      }),
    400,
    "callback_ip_literal_host",
  );
  await expectRejection(
    () => transport.request({ url: new URL("https://callback.example/hook"), method: "GET", headers: {}, body: "{}" }),
    400,
    "invalid_callback_method",
  );
});

test("DNS rebinding to a private address is refused before any socket", async () => {
  const transport = createWebhookTransport({
    clock: fakeClock().clock,
    resolver: async () => [{ address: "10.0.0.5", family: 4 }],
  });
  await expectRejection(
    () => transport.request({ url: new URL("https://rebind.example/hook"), method: "POST", headers: {}, body: "{}" }),
    400,
    "callback_non_public_address",
  );
});

test("transport deadline is measured with the injected clock, not wall time", async () => {
  const clock = fakeClock();
  const transport = createWebhookTransport({
    clock: clock.clock,
    resolver: async () => {
      clock.advance(10_000);
      return [{ address: "93.184.216.34", family: 4 }];
    },
  });
  await expectRejection(
    () => transport.request({ url: new URL("https://callback.example/hook"), method: "POST", headers: {}, body: "{}" }),
    504,
    "callback_timeout",
  );
});

test("transport bounds the request body before resolution", async () => {
  const transport = createWebhookTransport({ clock: fakeClock().clock, resolver: PUBLIC_RESOLVER });
  await expectRejection(
    () =>
      transport.request({
        url: new URL("https://callback.example/hook"),
        method: "POST",
        headers: {},
        body: "x".repeat(CALLBACK_MAX_BYTES + 1),
      }),
    413,
    "callback_body_limit",
  );
});

test("webhook secrets are canonical whsec base64 of 24-64 bytes", () => {
  validateSecret(WEBHOOK_SECRET);
  const invalid = [
    "bad",
    "whsec_%%%=",
    "whsec_",
    `whsec_${randomBytes(23).toString("base64")}`,
    `whsec_${randomBytes(65).toString("base64")}`,
    `${WEBHOOK_SECRET}garbage`,
  ];
  for (const secret of invalid) expectProblem(() => validateSecret(secret), 400, "invalid_secret");
});

test("signing headers sign the exact bytes and verify with standardwebhooks", () => {
  const body = JSON.stringify({ type: "review.requested", request_id: "req_1" });
  const at = new Date(CLOCK_BASE);
  const headers = signingHeaders(WEBHOOK_SECRET, "evt_1", "sub_1", body, at);
  assert.equal(headers["webhook-id"], "evt_1");
  assert.equal(headers["webhook-timestamp"], String(CLOCK_BASE / 1000));
  assert.equal(headers["x-mcp-subscription-id"], "sub_1");
  const verified: unknown = new Webhook(WEBHOOK_SECRET).verify(body, headers);
  assert.deepEqual(verified, { type: "review.requested", request_id: "req_1" });
  assert.throws(() => new Webhook(WEBHOOK_SECRET).verify(`${body} `, headers));
  assert.throws(() => new Webhook(`whsec_${randomBytes(32).toString("base64")}`).verify(body, headers));
  expectProblem(() => signingHeaders(WEBHOOK_SECRET, "", "sub_1", body, at), 400, "invalid_event_id");
  expectProblem(() => signingHeaders(WEBHOOK_SECRET, "evt_1", "", body, at), 400, "invalid_subscription_id");
});

test("callback verification proves a fresh single-use challenge", async () => {
  const clock = fakeClock();
  const seen: string[] = [];
  const transport: Transport = {
    request: async (request) => {
      const body = request.body ?? "";
      new Webhook(WEBHOOK_SECRET).verify(body, request.headers);
      const parsed: unknown = JSON.parse(body);
      assert.ok(parsed !== null && typeof parsed === "object");
      assert.equal(Reflect.get(parsed, "type"), "verification");
      const challenge = Reflect.get(parsed, "challenge");
      assert.equal(typeof challenge, "string");
      const value = String(challenge);
      seen.push(value);
      return { status: 200, headers: {}, body: JSON.stringify({ challenge: value }) };
    },
  };
  const request = { url: "https://callback.example/hook", secret: WEBHOOK_SECRET, subscriptionId: "sub_1" };
  await verifyCallback(transport, clock.clock, request);
  await verifyCallback(transport, clock.clock, request);
  assert.equal(seen.length, 2);
  assert.notEqual(seen[0], seen[1]);

  const replay = seen[0] ?? "";
  const echo = (challenge: string, status = 200): Transport => ({
    request: async () => ({ status, headers: {}, body: JSON.stringify({ challenge }) }),
  });
  await expectRejection(() => verifyCallback(echo(replay), clock.clock, request), 400, "callback_challenge_failed");
  await expectRejection(() => verifyCallback(echo("a".repeat(43)), clock.clock, request), 400, "callback_challenge_failed");
  await expectRejection(() => verifyCallback(echo("short"), clock.clock, request), 400, "callback_challenge_failed");
  await expectRejection(() => verifyCallback(echo(replay, 302), clock.clock, request), 400, "callback_challenge_failed");
  await expectRejection(
    () => verifyCallback({ request: async () => ({ status: 200, headers: {}, body: "x".repeat(CALLBACK_MAX_BYTES + 1) }) }, clock.clock, request),
    400,
    "callback_challenge_failed",
  );
  await expectRejection(
    () => verifyCallback({ request: async () => ({ status: 200, headers: {}, body: "not json" }) }, clock.clock, request),
    400,
    "callback_challenge_failed",
  );
  await expectRejection(
    () =>
      verifyCallback(
        {
          request: async () => {
            throw new Problem(504, "callback_timeout", "timed out");
          },
        },
        clock.clock,
        request,
      ),
    504,
    "callback_timeout",
  );
  await expectRejection(
    () =>
      verifyCallback(
        {
          request: async () => {
            throw new Error("socket hang up");
          },
        },
        clock.clock,
        request,
      ),
    502,
    "callback_network",
  );
  await expectRejection(
    () => verifyCallback(transport, clock.clock, { ...request, secret: "bad" }),
    400,
    "invalid_secret",
  );
});

test("5xx retries three times with one event id and body but fresh signatures", async () => {
  const harness = deliveryStore();
  try {
    const calls: { readonly headers: Readonly<Record<string, string>>; readonly body: string }[] = [];
    let count = 0;
    const transport: Transport = {
      request: async (request) => {
        calls.push({ headers: { ...request.headers }, body: request.body ?? "" });
        count += 1;
        return { status: count < 3 ? 500 : 200, headers: {}, body: "ok" };
      },
    };
    const request = deliveryRequest(harness.reviewId);
    const outcome = await sendWithRetry(
      { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      request,
    );
    assert.equal(outcome.action, "delivered");
    assert.equal(outcome.attempts, 3);
    assert.equal(calls.length, 3);
    assert.deepEqual(
      calls.map((call) => call.headers["webhook-id"]),
      [request.eventId, request.eventId, request.eventId],
    );
    const expectedBody = Buffer.from(request.body, "utf8");
    for (const call of calls) assert.deepEqual(Buffer.from(call.body, "utf8"), expectedBody);
    const signatures = calls.map((call) => call.headers["webhook-signature"]);
    assert.equal(signatures.length, 3);
    assert.equal(new Set(signatures).size, 3);
    const timestamps = calls.map((call) => Number(call.headers["webhook-timestamp"]));
    assert.ok(timestamps.every((value, index) => index === 0 || value > (timestamps[index - 1] ?? 0)));
    for (const call of calls) new Webhook(WEBHOOK_SECRET).verify(call.body, call.headers);
    assert.deepEqual(harness.sleep.delays, [DELIVERY_BACKOFF_MS, DELIVERY_BACKOFF_MS * 2]);
    const attempts = harness.store.deliveryAttempts(request.eventId);
    assert.deepEqual(attempts.map((row) => row.attempt), [1, 2, 3]);
    assert.deepEqual(attempts.map((row) => row.status), ["failed", "failed", "delivered"]);
    assert.deepEqual(attempts.map((row) => row.responseStatus), [500, 500, 200]);
  } finally {
    harness.store.close();
  }
});

test("redirects and 4xx responses are attempted exactly once", async () => {
  const cases: readonly (readonly [number, DeliveryKind, string])[] = [
    [302, "review", "redirect_disallowed"],
    [307, "subscription", "redirect_disallowed"],
    [410, "subscription", "subscription_disabled"],
    [410, "review", "subscription_disabled"],
    [400, "review", "client_error"],
    [404, "subscription", "client_error"],
    [422, "review", "client_error"],
  ];
  for (const [status, kind, action] of cases) {
    const harness = deliveryStore();
    try {
      let calls = 0;
      const transport: Transport = {
        request: async () => {
          calls += 1;
          return { status, headers: {}, body: "" };
        },
      };
      const request = deliveryRequest(harness.reviewId, { kind });
      const outcome = await sendWithRetry(
        { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
        request,
      );
      assert.equal(outcome.action, action, `${status} ${kind}`);
      assert.equal(outcome.attempts, 1);
      assert.equal(calls, 1);
      assert.deepEqual(harness.sleep.delays, []);
      assert.equal(harness.store.deliveryAttempts(request.eventId).length, 1);
    } finally {
      harness.store.close();
    }
  }
});

test("413 transitions the review to payload_too_large with no retry", async () => {
  const harness = deliveryStore();
  try {
    let calls = 0;
    const transport: Transport = {
      request: async () => {
        calls += 1;
        return { status: 413, headers: {}, body: "" };
      },
    };
    const request = deliveryRequest(harness.reviewId, { eventId: "evt_payload" });
    const outcome = await sendWithRetry(
      { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      request,
    );
    assert.equal(outcome.action, "payload_too_large");
    assert.equal(outcome.attempts, 1);
    assert.equal(calls, 1);
    assert.equal(harness.store.review(harness.reviewId).status, "payload_too_large");
  } finally {
    harness.store.close();
  }
});

test("three 5xx responses exhaust the retry budget", async () => {
  const harness = deliveryStore();
  try {
    let calls = 0;
    const transport: Transport = {
      request: async () => {
        calls += 1;
        return { status: 503, headers: {}, body: "" };
      },
    };
    const request = deliveryRequest(harness.reviewId, { kind: "subscription", eventId: "evt_exhausted" });
    const outcome = await sendWithRetry(
      { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      request,
    );
    assert.equal(outcome.action, "retry_exhausted");
    assert.equal(outcome.attempts, 3);
    assert.equal(calls, 3);
    assert.deepEqual(harness.sleep.delays, [DELIVERY_BACKOFF_MS, DELIVERY_BACKOFF_MS * 2]);
    assert.deepEqual(
      harness.store.deliveryAttempts("evt_exhausted").map((row) => row.responseStatus),
      [503, 503, 503],
    );
  } finally {
    harness.store.close();
  }
});

test("network failures retry while SSRF refusals stop after one attempt", async () => {
  const harness = deliveryStore();
  try {
    let calls = 0;
    const flaky: Transport = {
      request: async () => {
        calls += 1;
        if (calls === 1) throw new Problem(504, "callback_timeout", "timed out");
        if (calls === 2) throw new Error("ECONNRESET");
        return { status: 200, headers: {}, body: "ok" };
      },
    };
    const flakyRequest = deliveryRequest(harness.reviewId, { eventId: "evt_flaky" });
    const outcome = await sendWithRetry(
      { transport: flaky, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      flakyRequest,
    );
    assert.equal(outcome.action, "delivered");
    assert.equal(calls, 3);
    assert.deepEqual(harness.sleep.delays, [DELIVERY_BACKOFF_MS, DELIVERY_BACKOFF_MS * 2]);
    assert.deepEqual(
      harness.store.deliveryAttempts("evt_flaky").map((row) => row.status),
      ["failed", "failed", "delivered"],
    );

    let refused = 0;
    const ssrf: Transport = {
      request: async () => {
        refused += 1;
        throw new Problem(400, "callback_ip_literal_host", "refused");
      },
    };
    const refusedOutcome = await sendWithRetry(
      { transport: ssrf, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      deliveryRequest(harness.reviewId, { eventId: "evt_ssrf" }),
    );
    assert.equal(refusedOutcome.action, "transport_error");
    assert.equal(refusedOutcome.code, "callback_ip_literal_host");
    assert.equal(refused, 1);
    assert.equal(harness.store.deliveryAttempts("evt_ssrf").length, 1);
  } finally {
    harness.store.close();
  }
});

test("an oversized body refused by the transport is terminal", async () => {
  const harness = deliveryStore();
  try {
    let calls = 0;
    const transport: Transport = {
      request: async () => {
        calls += 1;
        throw new Problem(413, "callback_body_limit", "too large");
      },
    };
    const outcome = await sendWithRetry(
      { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      deliveryRequest(harness.reviewId, { eventId: "evt_large" }),
    );
    assert.equal(outcome.action, "payload_too_large");
    assert.equal(calls, 1);
    assert.equal(harness.store.review(harness.reviewId).status, "payload_too_large");
  } finally {
    harness.store.close();
  }
});

test("invalid secrets and URLs never consume a delivery attempt", async () => {
  const harness = deliveryStore();
  try {
    let calls = 0;
    const transport: Transport = {
      request: async () => {
        calls += 1;
        return { status: 200, headers: {}, body: "" };
      },
    };
    const authorities = { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep };
    await expectRejection(
      () => sendWithRetry(authorities, deliveryRequest(harness.reviewId, { eventId: "evt_secret", secret: "not-a-secret" })),
      400,
      "invalid_secret",
    );
    await expectRejection(
      () => sendWithRetry(authorities, deliveryRequest(harness.reviewId, { eventId: "evt_url", url: "not a url" })),
      400,
      "invalid_callback_url",
    );
    assert.equal(calls, 0);
    assert.equal(harness.store.deliveryAttempts("evt_secret").length, 0);
    assert.equal(harness.store.deliveryAttempts("evt_url").length, 0);
  } finally {
    harness.store.close();
  }
});

test("a cancelled review is never dispatched", async () => {
  const harness = deliveryStore();
  try {
    harness.store.setReviewStatus(harness.reviewId, "cancelled");
    let calls = 0;
    const transport: Transport = {
      request: async () => {
        calls += 1;
        return { status: 200, headers: {}, body: "" };
      },
    };
    await expectRejection(
      () =>
        sendWithRetry(
          { transport, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
          deliveryRequest(harness.reviewId, { eventId: "evt_cancelled" }),
        ),
      409,
      "review_not_dispatchable",
    );
    assert.equal(calls, 0);
  } finally {
    harness.store.close();
  }
});

test("the transport seam owns the HTTPS policy so loopback E2E transports work", async () => {
  const harness = deliveryStore();
  try {
    const seen: string[] = [];
    const loopback: Transport = {
      request: async (request) => {
        seen.push(request.url.href);
        return { status: 200, headers: {}, body: "" };
      },
    };
    const outcome = await sendWithRetry(
      { transport: loopback, store: harness.store, clock: harness.clock.clock, sleep: harness.sleep.sleep },
      deliveryRequest(harness.reviewId, { url: "http://127.0.0.1:47399/hook", eventId: "evt_loopback" }),
    );
    assert.equal(outcome.action, "delivered");
    assert.deepEqual(seen, ["http://127.0.0.1:47399/hook"]);
  } finally {
    harness.store.close();
  }
});
