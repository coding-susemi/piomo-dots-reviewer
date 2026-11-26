/**
 * System implementations of the injected time, timer, and delay ports.
 *
 * Production composition roots use these; tests inject deterministic doubles.
 * Kept in one module so the server, the callback transport, and the CLI share
 * exactly one definition instead of drifting copies.
 */
import type { Clock, Sleep, TimerPort } from "./contracts.js";

export const systemClock: Clock = { now: () => Date.now() };

/**
 * Orphan-safe delay: the timer never holds the event loop open. A running
 * bridge is kept alive by its listener, so an abandoned retry backoff must not
 * turn into a zombie process holding a daemon that is otherwise gone.
 */
export const systemSleep: Sleep = {
  sleep: (ms: number): Promise<void> =>
    new Promise((resolve) => {
      const handle = setTimeout(resolve, ms);
      handle.unref();
    }),
};

/**
 * Delay that keeps the process alive. The singleton lock's pre-listen grace and
 * backoff have no listener to hold the loop open: with an unref'd timer a
 * contending `serve` would exit 0 mid-wait, reporting a success it never
 * achieved instead of `bridge_lock_contended`.
 */
export const systemSleepKeepingAlive: Sleep = {
  sleep: (ms: number): Promise<void> =>
    new Promise((resolve) => {
      setTimeout(resolve, ms);
    }),
};

export const systemTimerPort: TimerPort = {
  setTimeout: (ms, handler) => setTimeout(handler, ms),
  clearTimeout: (handle) => clearTimeout(handle as NodeJS.Timeout),
  setInterval: (ms, handler) => setInterval(handler, ms),
  clearInterval: (handle) => clearInterval(handle as NodeJS.Timeout),
};
