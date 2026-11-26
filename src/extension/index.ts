/**
 * PiOMO entry point for the dots-reviewer catalog entry.
 *
 * `dist/extension.js` (written by `scripts/build.mjs`) imports this module,
 * injects the host's `createAssistantMessageEventStream`, and exports the
 * factory below as the extension default. Everything here is structural: the
 * package itself declares no dependency on the host.
 */
import { DEFAULT_CONFIG, defaultStateDir } from "../config.js";
import { Problem } from "../contracts.js";
import type { BridgeStatusResponse } from "../contracts.js";
import { BridgeClient, bridgePort } from "./bridge-client.js";
import { createStreamSimple } from "./stream.js";
import type { AiDeps, PiExtensionApi, ProviderConfig, RetryClassification, RetryPolicyProfile } from "./pi-types.js";

export const PROVIDER_ID = "dots-reviewer" as const;

const TERMINAL: RetryClassification = { verdict: "terminal" };

/**
 * Complete no-retry profile (`settings-manager.js:1508-1550` replaces a base
 * profile wholesale, so a partial object would crash or inherit retries).
 * Both stages are disabled with zero retries; auth/quota/transport failures
 * therefore reach the caller without a hidden second request to the Dot VM.
 */
export const COMPLETE_NO_RETRY_PROFILE: RetryPolicyProfile = {
  id: "dots-reviewer",
  providerRequest: {
    enabled: false,
    maxRetries: 0,
    backoff: { baseDelayMs: 500, growthFactor: 2, perAttemptCapMs: 8_000, jitter: { mode: "subtractive", ratio: 0.25 } },
    extractServerHint: (failure) => failure.retryAfterMs,
    serverHint: { mode: "override", acceptZero: true, ceiling: { maxDelayMs: 60_000, onExceeded: "error-with-marker" } },
    classify: () => TERMINAL,
  },
  turn: {
    enabled: false,
    maxRetries: 0,
    backoff: { baseDelayMs: 500, growthFactor: 2, perAttemptCapMs: 8_000, jitter: { mode: "subtractive", ratio: 0.25 } },
    extractServerHint: (failure) => failure.retryAfterMs,
    serverHint: { mode: "override", acceptZero: true, ceiling: { maxDelayMs: 60_000, onExceeded: "error-with-marker" } },
    classify: () => TERMINAL,
  },
  fallback: {
    terminal: "immediate-if-eligible",
    transient: "after-turn-budget",
    rateLimited: "after-turn-budget",
    resetBudgetOnModelChange: true,
  },
};

export interface DotsStatusError {
  readonly error: string;
}

/**
 * Mask anything that could be a connector secret before it reaches a terminal
 * or the session UI: the `/mcp-<secret>` path, 64-hex tokens, Bearer headers.
 */
export function maskDotsText(text: string): string {
  return text
    .replaceAll(/\/mcp-[0-9a-f]{8,}/giu, "/mcp-****")
    .replaceAll(/\b[0-9a-f]{64}\b/giu, "****")
    .replaceAll(/\bBearer\s+[A-Za-z0-9._~+/-]{8,}/gu, "Bearer ****");
}

/** Human-readable `/dots-status` text; the masked MCP URL is the only URL shown. */
export function formatDotsStatus(value: BridgeStatusResponse | DotsStatusError): string {
  if ("error" in value) {
    return maskDotsText(`Dots Reviewer: ${value.error}\nThe local bridge did not answer with a verified identity.`);
  }
  const pairing = value.activePairingUntil === null ? "closed" : new Date(value.activePairingUntil).toISOString();
  return maskDotsText(
    [
      `Dots Reviewer bridge: ${value.state}`,
      `subscriptions: ${value.subscriptionCount}`,
      `pairing window: ${pairing}`,
      `in flight: ${value.inFlightRequestId ?? "none"}`,
      `queued: ${value.queuedCount}`,
      `last hour: ${value.hourlyCount}`,
      `last error: ${value.lastErrorCode ?? "none"}`,
      `mcp: ${value.maskedMcpUrl ?? "(not exposed)"}`,
    ].join("\n"),
  );
}

function providerConfig(client: BridgeClient, aiDeps: AiDeps, baseUrl: string): ProviderConfig {
  return {
    name: "Dots Reviewer (Semi-dot MCP)",
    baseUrl,
    api: "dots-reviewer-mcp",
    apiKey: "dots-reviewer-local",
    localOnly: true,
    fallbackEligible: () => false,
    retryPolicy: COMPLETE_NO_RETRY_PROFILE,
    streamSimple: createStreamSimple(aiDeps, client),
    models: [
      {
        id: "dots-reviewer-pro",
        name: "Dots Reviewer Pro",
        reasoning: false,
        input: ["text"],
        contextWindow: 128_000,
        maxTokens: 16_384,
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      },
    ],
  };
}

/** Extension factory: register the provider and the masked diagnostics command. */
export function createDotsReviewerExtension(aiDeps: AiDeps): (pi: PiExtensionApi) => void {
  return (pi) => {
    const stateDir = defaultStateDir();
    const client = new BridgeClient({ stateDir });
    const baseUrl = `http://127.0.0.1:${bridgePort(stateDir, DEFAULT_CONFIG.port)}`;
    pi.registerProvider(PROVIDER_ID, providerConfig(client, aiDeps, baseUrl));
    if (typeof pi.registerCommand === "function") {
      pi.registerCommand("dots-status", {
        description: "Show the dots-reviewer bridge status with every secret masked",
        handler: async (_args, ctx) => {
          try {
            const status = await client.status();
            ctx.ui?.notify(formatDotsStatus(status), "info");
          } catch (error) {
            const code = error instanceof Problem ? error.code : "status_failed";
            ctx.ui?.notify(formatDotsStatus({ error: code }), "error");
          }
        },
      });
    }
  };
}
