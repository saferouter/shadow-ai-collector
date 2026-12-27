import { createHash } from 'node:crypto';

/*
 * Fixed-window per-key event rate limit (in memory; a restart resets it).
 *
 * Ported from the stack's Rust collector (1c-11), where the same design
 * guards the same route. The cap must cover the whole fleet, not one
 * client: the ingest token is shared by every browser, so the traffic
 * to admit is a post-outage backlog drain (per-device queue cap ×
 * browsers). The old 500/min default — sized for a single client's
 * buffer — turned recovery into a 429 storm (30 browsers flushing a
 * batch of 20 each already exceed it). The reference default is
 * fleet-sized; deployments scale it via SAM_RATE_EVENTS, and
 * createRateLimiter takes the cap directly.
 *
 * The key is the presented ingest token's digest (rotation: a device still
 * sending SAM_TOKEN_PREVIOUS has its own bucket, which is what per-key
 * means), or the shared "open" bucket when ingest auth is opted out.
 */
export const RATE_EVENTS = 20_000; // events per key per minute (default)
export const RATE_WINDOW_MS = 60_000;

export function createRateLimiter(eventsPerMinute = RATE_EVENTS) {
  const hits = new Map(); // key → [windowStartMs, count]

  return {
    /**
     * Rejected batches consume nothing beyond the events they carried:
     * since the 2026-12-26 review, every event in a batch (valid or
     * invalid) is charged to the key's budget, so a hostile reporter
     * cannot drive unbounded rejection writes past the limiter for free.
     * A too-big *batch* (413, answered before any counting) still
     * consumes nothing.
     */
    allow(key, events) {
      const now = Date.now();
      let entry = hits.get(key);
      if (!entry || now - entry[0] >= RATE_WINDOW_MS) {
        entry = [now, 0];
        hits.set(key, entry);
      }
      if (entry[1] + events > eventsPerMinute) return false;
      entry[1] += events;
      return true;
    },

    /**
     * Seconds until the current window rolls, for the Retry-After header
     * (ceiling, so a client that waits exactly that long is inside the
     * next window).
     */
    retryAfter(key) {
      const entry = hits.get(key);
      if (!entry) return 1;
      const elapsed = Date.now() - entry[0];
      if (elapsed >= RATE_WINDOW_MS) return 0;
      return Math.ceil((RATE_WINDOW_MS - elapsed) / 1000);
    },
  };
}

/** The limiter key for a presented bearer credential ('' = open ingest). */
export function rateKey(token) {
  if (!token) return 'open';
  return createHash('sha256').update(token).digest('hex');
}
