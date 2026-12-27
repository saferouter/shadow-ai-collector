/*
 * Shadow AI Monitor collector — event validation.
 *
 * The collector sits on the public-ish side of the perimeter, so it trusts
 * nothing: every field is type-checked, capped, and whitelisted before it
 * reaches the store. Unknown fields are dropped, not rejected — the
 * extension may gain fields ahead of the collector, and dropping them keeps
 * old collectors forward-compatible instead of dead-lettering batches.
 *
 * "Cap" means truncate for free-text-ish fields (app, subject) and reject
 * for identifiers (eventId, relatedEventId, deviceId, submissionId), where a
 * truncated id would silently break dedupe and exception correlation. `site`
 * and class
 * names are stricter still: they are rendered into Slack alerts and CSV
 * cells, so they must be a hostname and a lowercase class key — not free
 * text.
 */

export const EVENT_TYPES = ['paste', 'drop', 'upload', 'visit', 'exception-request'];
export const ACTIONS = ['allowed', 'audited', 'warned', 'blocked'];

// Valid type/action combinations, pinned per current reporter behavior.
// Activity events carry the policy outcome; an exception-request carries
// the *contested* action (the employee is appealing it), which is drawn
// from the same enum. A visit is audit-only — it observes navigation
// with no identifiers on it, and the only emitter (content.js) reports
// it with action 'allowed' — so it admits no other outcome: blocking or
// warning a page the employee merely opened is not a thing the product
// does. An explicit table rejects contract drift on either side — a new
// type or a renamed action must land here deliberately.
const ACTIONS_BY_TYPE = {
  paste: ACTIONS,
  drop: ACTIONS,
  upload: ACTIONS,
  visit: ['allowed'],
  // The contested action set == ACTIONS today; unknown actions are rejected.
  'exception-request': ACTIONS,
};

// RFC 1035 caps a hostname at 253 octets; the rest are generous bounds so a
// buggy or hostile reporter cannot bloat the store with single fields.
const MAX_SITE = 253;
const MAX_APP = 200;
const MAX_ID = 128;
const MAX_AGENT_VERSION = 64;
const MAX_SUBJECT_USER = 200;
const MAX_SUBJECT_EMAIL = 254; // RFC 5321 limit — the agent caps at 200/254
// A safety valve on classes cardinality: the engine knows ~11 classes today;
// 64 leaves room without letting one event carry an unbounded dictionary.
const MAX_CLASS_KEYS = 64;

// Numeric caps: counts and byte sizes must stay readable as JavaScript
// numbers. node:sqlite throws when reading an integer beyond
// Number.MAX_SAFE_INTEGER (~9e15), so one oversized value accepted at
// ingest breaks every read touching that row (dashboard, CSV, OCSF)
// until it is deleted by hand — and anyone holding the ingest token,
// which sits in every browser, can send one. The caps sit far below
// that bound so window sums stay in the safe range too: a per-class
// SUM over the retention window is bounded by events × MAX_COUNT.
const MAX_COUNT = 1_000_000; // identifiers per class per event; counter fields
const MAX_TOTAL = MAX_CLASS_KEYS * MAX_COUNT; // totalIdentifiers is the class sum
const MAX_BYTES = 10_000_000_000; // 10 GB — beyond any realistic browser submission
// Per-field cap for the scalar counters: the byte fields carry the byte
// cap, the identifier counters the count cap.
const NUMERIC_CAPS = {
  bytes: MAX_BYTES,
  strongIdentifiers: MAX_COUNT,
  scannedBytes: MAX_BYTES,
  unscannedFiles: MAX_COUNT,
};

// Site and class keys are rendered into Slack alerts and CSV cells, where a
// crafted string could ping a channel or inject a spreadsheet formula. Both
// fields therefore carry a strict charset, not just a length cap.
const HOSTNAME_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;
const BRACKETED_IPV6_RE = /^\[[0-9a-f:.]+\]$/;
const CLASS_KEY_RE = /^[a-z][a-z0-9_-]{0,63}$/;

// A future ts would otherwise sit outside every retention sweep and every
// window query forever, so anything past the server clock (beyond this small
// tolerance for ordinary clock skew) is clamped to receive time.
const FUTURE_SKEW_MS = 60 * 1000;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isSafeCount(v, max) {
  // Safe-integer AND capped: Number.isSafeInteger alone would admit
  // values whose window sums overflow the safe range; the cap keeps
  // both the stored values and the aggregates readable.
  return Number.isSafeInteger(v) && v >= 0 && v <= max;
}

/**
 * Validate and normalize one event.
 *
 * @param {*} raw the parsed JSON event object
 * @param {Date} now server time, used to coerce a missing/invalid `ts`
 * @returns {{ ok: boolean, event: object, errors: string[] }}
 *   `event` is only meaningful when `ok` is true; it contains exactly the
 *   whitelisted fields, with types coerced to what the store expects.
 */
export function validateEvent(raw, now = new Date()) {
  const errors = [];
  if (!isPlainObject(raw)) {
    return { ok: false, event: {}, errors: ['event: must be a JSON object'] };
  }

  const event = {};

  // --- required identity fields -------------------------------------------
  const eventId = typeof raw.eventId === 'string' ? raw.eventId : '';
  if (!eventId) errors.push('eventId: required');
  else if (eventId.length > MAX_ID) errors.push(`eventId: too long (max ${MAX_ID})`);
  else event.eventId = eventId;

  // Type and action are validated together: each type admits a specific
  // action set (see ACTIONS_BY_TYPE). Both halves must individually parse
  // before the combination check says anything sensible.
  const typeOk = EVENT_TYPES.includes(raw.type);
  if (!typeOk) errors.push(`type: must be one of ${EVENT_TYPES.join('|')}`);
  else event.type = raw.type;

  if (!ACTIONS.includes(raw.action)) {
    errors.push(`action: must be one of ${ACTIONS.join('|')}`);
  } else if (typeOk && !ACTIONS_BY_TYPE[raw.type].includes(raw.action)) {
    errors.push(`action: ${raw.action} is not valid for type ${raw.type}`);
  } else {
    event.action = raw.action;
  }

  if (typeof raw.site !== 'string' || raw.site === '') {
    errors.push('site: required non-empty string');
  } else {
    // Lowercase: hostnames are case-insensitive and the dashboard groups
    // by site, so "ChatGPT.com" and "chatgpt.com" must be one row.
    const site = raw.site.toLowerCase();
    // Sites flow into Slack alerts (where "<!channel>" would ping the
    // channel), CSV cells (Excel formula injection) and SQL-adjacent
    // tooling, so the field must be a hostname, not free text. A real
    // hostname is letters/digits/hyphens/dots (or a bracketed IPv6
    // literal); anything else is rejected, not truncated — the extension
    // always sends location.hostname, so legit reporters pass untouched.
    if (site.length > MAX_SITE || !(HOSTNAME_RE.test(site) || BRACKETED_IPV6_RE.test(site))) {
      errors.push('site: must be a hostname (letters, digits, dots, hyphens)');
    } else {
      event.site = site;
    }
  }

  // --- ts: parseable, else coerce to server time; never in the future ------
  // The reporter sends ISO strings; a clock-skewed device may send garbage.
  // Rather than dropping the whole event we stamp it on arrival, which keeps
  // the timeline roughly right and the event count exact. A *future* ts is
  // clamped to receive time: a far-future timestamp would otherwise never
  // age out of the 24h/7d windows nor ever be removed by retention.
  // Only strings and numbers are parsed: `new Date(obj)` throws for objects
  // with no primitive conversion ({"toString": 1}), which would surface as
  // a 500 instead of a validation error (2026-12-26 review, Low).
  if (raw.ts !== undefined && raw.ts !== null &&
      typeof raw.ts !== 'string' && typeof raw.ts !== 'number') {
    errors.push('ts: must be an ISO 8601 timestamp or a number');
  }
  const parsed = typeof raw.ts === 'string' || typeof raw.ts === 'number'
    ? new Date(raw.ts).getTime()
    : NaN;
  if (Number.isFinite(parsed)) {
    event.ts = parsed > now.getTime() + FUTURE_SKEW_MS ? now.toISOString() : new Date(parsed).toISOString();
  } else {
    event.ts = now.toISOString();
  }

  // --- classes: object of finite, non-negative numbers --------------------
  if (!isPlainObject(raw.classes)) {
    errors.push('classes: required object of class-name → count');
  } else {
    const keys = Object.keys(raw.classes);
    if (keys.length > MAX_CLASS_KEYS) {
      errors.push(`classes: too many keys (max ${MAX_CLASS_KEYS})`);
    } else {
      const classes = {};
      let bad = false;
      for (const k of keys) {
        // The key is checked BEFORE the value, and never appears in an
        // error message unvalidated (2026-12-26 review §1): testing the
        // value first put the unchecked key into the rejection reason,
        // which a hostile reporter could fill with attacker-chosen text
        // that the store then persisted. Once the key passes the charset
        // check it is a bounded, lowercase class name, safe to name.
        if (!CLASS_KEY_RE.test(k)) {
          errors.push('classes: keys must be lowercase class names (letters, digits, _ -)');
          bad = true;
          break;
        }
        const v = raw.classes[k];
        if (!isSafeCount(v, MAX_COUNT)) {
          errors.push(`classes.${k}: must be a non-negative integer (max ${MAX_COUNT})`);
          bad = true;
          break;
        }
        // Class names join hostnames in Slack alerts and CSV cells; the
        // engine's own keys are lowercase words (pan, aadhaar, creditcard…).
        classes[k] = v;
      }
      if (!bad) event.classes = classes;
    }
  }

  // --- numeric counters ----------------------------------------------------
  // Missing totals are derived from classes; a *provided* total must agree
  // with the class counts — silently overwriting it would hide a buggy or
  // tampering reporter, and a disagreeing total corrupts every aggregate.
  const classSum = event.classes
    ? Object.values(event.classes).reduce((n, v) => n + v, 0)
    : 0;
  if (raw.totalIdentifiers === undefined) {
    event.totalIdentifiers = classSum;
  } else if (!isSafeCount(raw.totalIdentifiers, MAX_TOTAL)) {
    errors.push(`totalIdentifiers: must be a non-negative integer (max ${MAX_TOTAL})`);
  } else if (raw.totalIdentifiers !== classSum) {
    errors.push(`totalIdentifiers: ${raw.totalIdentifiers} does not match the class sum (${classSum})`);
  } else {
    event.totalIdentifiers = raw.totalIdentifiers;
  }

  for (const key of Object.keys(NUMERIC_CAPS)) {
    const v = raw[key];
    if (v === undefined || v === null) {
      // The extension always sends bytes; defaulting it to 0 keeps the
      // NOT NULL column honest for hand-rolled reporters.
      if (key === 'bytes') event.bytes = 0;
      continue;
    }
    if (!isSafeCount(v, NUMERIC_CAPS[key])) {
      errors.push(`${key}: must be a non-negative integer (max ${NUMERIC_CAPS[key]})`);
    } else {
      event[key] = v;
    }
  }

  // --- strongClasses: per-class strong counts (1c-2) -----------------------
  // The engine knows which matched identifiers are strong *per class*; an
  // event-level strongIdentifiers alone cannot be split back apart, which
  // made per-class aggregation double-count multi-class events. Optional:
  // reporters without it aggregate under the store's legacy rule (event
  // level counts attributed to class rows only for single-class events).
  if (raw.strongClasses !== undefined && raw.strongClasses !== null) {
    if (!isPlainObject(raw.strongClasses)) {
      errors.push('strongClasses: must be an object of class-name → count');
    } else {
      const keys = Object.keys(raw.strongClasses);
      if (keys.length > MAX_CLASS_KEYS) {
        errors.push(`strongClasses: too many keys (max ${MAX_CLASS_KEYS})`);
      } else {
        const strongClasses = {};
        let bad = false;
        for (const k of keys) {
          // Same rule as classes: validate the key first, never echo an
          // unchecked key into a rejection reason.
          if (!CLASS_KEY_RE.test(k)) {
            errors.push('strongClasses: keys must be lowercase class names (letters, digits, _ -)');
            bad = true;
            break;
          }
          const v = raw.strongClasses[k];
          if (!isSafeCount(v, MAX_COUNT)) {
            errors.push(`strongClasses.${k}: must be a non-negative integer (max ${MAX_COUNT})`);
            bad = true;
            break;
          }
          // Every strong class is by definition a counted class.
          if (!event.classes || !(k in event.classes)) {
            errors.push(`strongClasses.${k}: not present in classes`);
            bad = true;
            break;
          }
          if (v > event.classes[k]) {
            errors.push(`strongClasses.${k}: must not exceed the class count (${event.classes[k]})`);
            bad = true;
            break;
          }
          strongClasses[k] = v;
        }
        if (!bad) {
          const strongSum = Object.values(strongClasses).reduce((n, v) => n + v, 0);
          if (event.strongIdentifiers === undefined) {
            // Derived, not required: a reporter that carries the split need
            // not repeat the total (same rule as totalIdentifiers).
            event.strongIdentifiers = strongSum;
          } else if (strongSum !== event.strongIdentifiers) {
            errors.push(`strongClasses: sum (${strongSum}) does not match strongIdentifiers (${event.strongIdentifiers})`);
            bad = true;
          }
          if (!bad) event.strongClasses = strongClasses;
        }
      }
    }
  }

  // Subset invariants: a "strong" count above the total, or scanned bytes
  // above the payload, is not an event — it is a broken or lying reporter.
  if (event.strongIdentifiers !== undefined && event.totalIdentifiers !== undefined
      && event.strongIdentifiers > event.totalIdentifiers) {
    errors.push('strongIdentifiers: must not exceed totalIdentifiers');
  }
  if (event.scannedBytes !== undefined && event.bytes !== undefined
      && event.scannedBytes > event.bytes) {
    errors.push('scannedBytes: must not exceed bytes');
  }

  // --- strings that are optional ------------------------------------------
  if (raw.app === undefined || raw.app === null || raw.app === '') {
    event.app = event.site || ''; // the extension defaults app to site too
  } else if (typeof raw.app !== 'string') {
    errors.push('app: must be a string');
  } else {
    event.app = raw.app.slice(0, MAX_APP);
  }

  if (raw.relatedEventId !== undefined && raw.relatedEventId !== null) {
    if (raw.relatedEventId === '') {
      // An empty link is no link; the Rust mirror rejects it too.
      errors.push('relatedEventId: must be a non-empty string');
    } else if (typeof raw.relatedEventId !== 'string' || raw.relatedEventId.length > MAX_ID) {
      errors.push(`relatedEventId: must be a string of at most ${MAX_ID} chars`);
    } else {
      event.relatedEventId = raw.relatedEventId;
    }
  }

  if (raw.submissionId !== undefined && raw.submissionId !== null) {
    // Identifies the submission, not the event: one file submission reports
    // at most two events (the settled report and a late-block addendum) and
    // both carry the same submissionId, so collectors group by
    // (deviceId, submissionId) instead of event ordering. Truncated ids
    // would silently split one submission into two, so oversize is rejected
    // like the other identifiers.
    if (raw.submissionId === '') {
      // An empty id is no id; the reporter omits the field instead.
      errors.push('submissionId: must be a non-empty string');
    } else if (typeof raw.submissionId !== 'string' || raw.submissionId.length > MAX_ID) {
      errors.push(`submissionId: must be a string of at most ${MAX_ID} chars`);
    } else {
      event.submissionId = raw.submissionId;
    }
  }

  if (raw.deviceId !== undefined && raw.deviceId !== null) {
    if (raw.deviceId === '') {
      errors.push('deviceId: must be a non-empty string or null');
    } else if (typeof raw.deviceId !== 'string' || raw.deviceId.length > MAX_ID) {
      errors.push(`deviceId: must be a string of at most ${MAX_ID} chars or null`);
    } else {
      event.deviceId = raw.deviceId;
    }
  }

  if (raw.agentVersion === undefined || raw.agentVersion === null) {
    event.agentVersion = 'unknown';
  } else if (raw.agentVersion === '') {
    errors.push('agentVersion: must be a non-empty string');
  } else if (typeof raw.agentVersion !== 'string') {
    errors.push('agentVersion: must be a string');
  } else {
    event.agentVersion = raw.agentVersion.slice(0, MAX_AGENT_VERSION);
  }

  // --- per-type semantics (1c-10) ------------------------------------------
  // The envelope is one shape for five event kinds; these rules pin what
  // each kind means, so contract drift on either side is rejected here
  // instead of silently aggregating into wrong numbers. They encode what
  // the extension's emitters already do (content.js): an appeal always
  // names the event it contests, a visit observes navigation only, and
  // only file submissions — drop and upload — are scanned on-device.
  if (event.type === 'exception-request' && !event.relatedEventId) {
    errors.push('relatedEventId: required for exception-request');
  }
  if (event.type === 'visit' && event.totalIdentifiers !== 0) {
    errors.push('visit: must not carry identifier counts');
  }
  // scannedBytes/unscannedFiles describe the on-device file scan;
  // submissionId links the events of one file submission. All three ride
  // file submissions only — on paste, visit, or exception-request they are
  // reporter drift.
  for (const key of ['scannedBytes', 'unscannedFiles', 'submissionId']) {
    if (event[key] !== undefined && event.type !== 'upload' && event.type !== 'drop') {
      errors.push(`${key}: only valid on upload and drop events`);
    }
  }

  // --- subject (managed-policy identity, may appear later) -----------------
  if (raw.subject !== undefined && raw.subject !== null) {
    if (!isPlainObject(raw.subject)) {
      errors.push('subject: must be an object { user, email }');
    } else {
      const subject = {};
      let bad = false;
      for (const k of ['user', 'email']) {
        const v = raw.subject[k];
        if (v === undefined || v === null) continue;
        if (typeof v !== 'string') {
          errors.push(`subject.${k}: must be a string`);
          bad = true;
          break;
        }
        subject[k] = v.slice(0, k === 'email' ? MAX_SUBJECT_EMAIL : MAX_SUBJECT_USER);
      }
      if (!bad) event.subject = subject;
    }
  }

  // --- schemaVersion -------------------------------------------------------
  // The envelope carries it too; here we only refuse a *different* version,
  // since absent means "the reporter predates the field" and is still 1.
  if (raw.schemaVersion !== undefined && raw.schemaVersion !== 1) {
    errors.push('schemaVersion: only 1 is supported');
  }

  return { ok: errors.length === 0, event, errors };
}
