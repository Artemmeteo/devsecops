import { DemoError } from "./api.js";

function wait(delay, signal) {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, delay);
    function onAbort() {
      clearTimeout(timer);
      reject(signal.reason);
    }
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function isTemporary(error) {
  return error instanceof DemoError && (error.status === 503 || error.status === 0);
}

export async function pollUntil(request, {
  signal, timeoutMs, intervalMs = 1000, done = () => true, onTemporary = () => {}, retryIf = isTemporary,
}) {
  const deadline = AbortSignal.timeout(timeoutMs);
  const pollingSignal = AbortSignal.any([signal, deadline]);
  while (true) {
    pollingSignal.throwIfAborted();
    let value;
    try {
      value = await request(pollingSignal);
    } catch (error) {
      pollingSignal.throwIfAborted();
      if (!retryIf(error)) throw error;
      onTemporary(error);
      // Larger Retry-After values must not roll over the browser timer's integer range.
      await wait(Math.min(Math.max(250, error.retryAfterMs ?? intervalMs), timeoutMs), pollingSignal);
      continue;
    }
    pollingSignal.throwIfAborted();
    if (done(value)) return value;
    await wait(intervalMs, pollingSignal);
  }
}
