/**
 * Opt-in public tunnel.
 *
 * Nothing here launches unless the CLI was explicitly started with
 * `--tunnel`; `--inspect=false` keeps ngrok's local 4040 inspector off so it
 * cannot expose the secret MCP path. Teardown kills the whole process tree on
 * Windows with `taskkill /PID <pid> /T /F`.
 */
import { spawn, spawnSync } from "node:child_process";
import type { ChildProcess } from "node:child_process";

import { Problem } from "./contracts.js";

export type SpawnFunction = typeof spawn;

export interface TunnelOptions {
  readonly mode: "ngrok" | "external_https";
  readonly port: number;
  readonly ngrokUrl?: string;
  readonly externalUrl?: string;
  readonly onPublicUrl?: (url: string) => void;
  /** Fatal tunnel failure (for example ngrok is not installed). */
  readonly onProblem?: (problem: Problem) => void;
  readonly spawnFn?: SpawnFunction;
  readonly killTreeFn?: (pid: number) => void;
  readonly platform?: NodeJS.Platform;
  readonly ngrokCommand?: string;
}

export interface Tunnel {
  readonly kind: "ngrok" | "external_https";
  publicUrl(): string | null;
  pid(): number | null;
  stop(): Promise<void>;
}

const SAFE_NGROK_URL = /^[A-Za-z0-9][A-Za-z0-9.:/-]{0,252}$/u;
const PUBLIC_URL = /https:\/\/[A-Za-z0-9.-]+/u;
const NGROK_TUNNEL_HOST = /\.(?:ngrok-free\.app|ngrok-free\.dev|ngrok\.app|ngrok\.dev|ngrok\.io)$/iu;

function requirePort(port: number): number {
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) {
    throw new Problem(400, "invalid_port", "the tunnel port must be an integer between 1 and 65535");
  }
  return port;
}

/** `ngrok http <port> --inspect=false [--url <domain>]`. */
export function buildNgrokArgs(port: number, ngrokUrl?: string): readonly string[] {
  const args = ["http", String(requirePort(port)), "--inspect=false"];
  if (ngrokUrl !== undefined) {
    if (!SAFE_NGROK_URL.test(ngrokUrl) || ngrokUrl.startsWith("-")) {
      throw new Problem(400, "invalid_ngrok_url", "ngrokUrl must be a hostname or https URL");
    }
    args.push("--url", ngrokUrl);
  }
  return args;
}

/** Platform teardown command; Windows never reuses a PID as a signal target. */
export function buildTeardownCommand(
  pid: number,
  platform: NodeJS.Platform,
): { readonly command: string; readonly args: readonly string[] } {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Problem(400, "invalid_pid", "pid must be a positive integer");
  return platform === "win32"
    ? { command: "taskkill", args: ["/PID", String(pid), "/T", "/F"] }
    : { command: "kill", args: ["-TERM", String(pid)] };
}

/** Start the configured tunnel. Never called without an explicit CLI flag. */
export function startTunnel(options: TunnelOptions): Tunnel {
  const platform = options.platform ?? process.platform;
  if (options.mode === "external_https") {
    if (options.externalUrl === undefined) {
      throw new Problem(400, "invalid_external_url", "external_https requires an external URL");
    }
    let url: URL;
    try {
      url = new URL(options.externalUrl);
    } catch (error) {
      throw new Problem(400, "invalid_external_url", "the external URL is not absolute", { cause: error });
    }
    if (url.protocol !== "https:") throw new Problem(400, "invalid_external_url", "the external URL must use https");
    options.onPublicUrl?.(url.origin);
    return {
      kind: "external_https",
      publicUrl: () => url.origin,
      pid: () => null,
      stop: async () => undefined,
    };
  }

  requirePort(options.port);
  const spawnFn = options.spawnFn ?? spawn;
  const child: ChildProcess = spawnFn(options.ngrokCommand ?? "ngrok", buildNgrokArgs(options.port, options.ngrokUrl), {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  // A missing ngrok binary is a first-run state, not a crash: surface it as a
  // typed Problem so the CLI can stop the session cleanly.
  child.once("error", (error: Error) => {
    options.onProblem?.(new Problem(503, "tunnel_start_failed", "the ngrok tunnel could not start", { cause: error }));
  });
  let url: string | null =
    options.ngrokUrl === undefined
      ? null
      : options.ngrokUrl.startsWith("https://")
        ? options.ngrokUrl
        : `https://${options.ngrokUrl}`;
  if (url !== null) options.onPublicUrl?.(url);

  const explicitUrl = url;
  let buffer = "";
  const scan = (chunk: Buffer): void => {
    buffer += chunk.toString("utf8");
    const lines = buffer.split(/\r?\n/u);
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      const match = PUBLIC_URL.exec(line);
      if (match === null) continue;
      const candidate = match[0];
      if (!NGROK_TUNNEL_HOST.test(new URL(candidate).hostname)) continue;
      if (explicitUrl !== null || url === candidate) continue;
      url = candidate;
      options.onPublicUrl?.(candidate);
    }
  };
  child.stdout?.on("data", scan);
  child.stderr?.on("data", scan);

  const pidValue = child.pid ?? null;
  let stopped = false;
  return {
    kind: "ngrok",
    publicUrl: () => url,
    pid: () => pidValue,
    stop: async () => {
      if (stopped) return;
      stopped = true;
      if (pidValue === null) return;
      if (options.killTreeFn !== undefined) {
        options.killTreeFn(pidValue);
      } else {
        const command = buildTeardownCommand(pidValue, platform);
        spawnSync(command.command, [...command.args], { stdio: "ignore", windowsHide: true, timeout: 10_000 });
      }
      await new Promise<void>((resolve) => {
        if (child.exitCode !== null || child.signalCode !== null) {
          resolve();
          return;
        }
        const guard = setTimeout(resolve, 3_000);
        guard.unref();
        child.once("exit", () => {
          clearTimeout(guard);
          resolve();
        });
      });
    },
  };
}
