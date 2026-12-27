/*
 * Collector test suite — small, focused, all against an in-memory store on
 * an ephemeral port, with webhook delivery stubbed. Runs in well under 5s:
 * no disk I/O beyond SQLite's own, no external network, no sleeps.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createServer } from '../server.js';
import { RATE_EVENTS, RATE_WINDOW_MS, createRateLimiter, rateKey } from '../ratelimit.js';

// --- helpers ---------------------------------------------------------------

// Explicit options everywhere so a stray SAM_* env var in the environment
// cannot flip a test's premise (no webhooks, retention on). Open ingest is
// now an explicit opt-in — unauthenticated tests must pass
// allowOpenIngest: true; token tests pass a token instead.
async function start(overrides = {}) {
  const server = createServer({
    dbPath: ':memory:',
    token: '',
    allowOpenIngest: true,
    slackUrl: '',
    teamsUrl: '',
    maxDays: 180,
    adminToken: 'adm',
    log: () => {},
    fetchImpl: async () => ({ ok: true, status: 200 }),
    ...overrides,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return { server, base: `http://127.0.0.1:${port}` };
}

function makeEvent(overrides = {}) {
  // Derive totalIdentifiers from the classes unless a test overrides it
  // explicitly — the real reporter derives it too, and a stale default
  // would now (correctly) trip the totals invariant.
  const classes = overrides.classes || { email: 1 };
  const total = overrides.totalIdentifiers ?? Object.values(classes).reduce((n, v) => n + v, 0);
  return {
    schemaVersion: 1,
    eventId: randomUUID(),
    ts: new Date().toISOString(),
    site: 'chatgpt.com',
    app: 'ChatGPT',
    type: 'paste',
    action: 'audited',
    classes,
    totalIdentifiers: total,
    bytes: 100,
    deviceId: 'device-1',
    agentVersion: '0.4.0',
    ...overrides,
  };
}

function post(base, path, body, headers = {}) {
  return fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function envelope(events) {
  return { schemaVersion: 1, events };
}

async function stop(server) {
  if (server) await server.stop();
}

// Read APIs are admin-guarded; tests fetch them with the admin token on.
const ADMIN = { authorization: 'Bearer adm' };
const get = (base, path, opts = {}) =>
  fetch(base + path, { ...opts, headers: { ...ADMIN, ...opts.headers } });

// --- ingest ----------------------------------------------------------------

test('accepts a batch of events and reports counts', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', envelope([makeEvent(), makeEvent(), makeEvent()]));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body, { accepted: 3, duplicates: 0, invalid: 0, storageFailed: 0, errors: [] });

    const stats = await (await get(base, `/api/stats`)).json();
    assert.equal(stats.totals.events, 3);
  } finally {
    await stop(server);
  }
});

test('counts duplicate eventIds as duplicates, not double-stored', async () => {
  const { server, base } = await start();
  try {
    const event = makeEvent();
    const first = await (await post(base, '/events', envelope([event]))).json();
    assert.equal(first.accepted, 1);
    const second = await (await post(base, '/events', envelope([event]))).json();
    assert.deepEqual(
      { accepted: second.accepted, duplicates: second.duplicates },
      { accepted: 0, duplicates: 1 },
      'the retried batch must be recognized, not re-stored'
    );

    // Same id twice within one batch behaves the same way.
    const twin = makeEvent();
    const once = await (await post(base, '/events', envelope([twin, twin]))).json();
    assert.deepEqual({ accepted: once.accepted, duplicates: once.duplicates }, { accepted: 1, duplicates: 1 });

    const rows = await (await get(base, `/api/events`)).json();
    assert.equal(rows.length, 2, 'exactly one row per distinct eventId');
  } finally {
    await stop(server);
  }
});

test('rejects invalid events with reasons and still accepts the valid ones', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', envelope([
      makeEvent(),
      makeEvent({ eventId: randomUUID(), type: 'exfiltrate' }), // bad type
      { ...makeEvent({ eventId: randomUUID() }), eventId: undefined }, // missing id
      makeEvent({ eventId: randomUUID(), classes: { pan: 'two' } }), // non-numeric count
    ]));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.accepted, 1);
    assert.equal(body.invalid, 3);
    assert.equal(body.errors.length, 3);
    for (const e of body.errors) {
      assert.equal(typeof e.error, 'string');
      assert.ok(e.error.length > 0, 'each rejection carries a reason');
    }
    assert.ok(body.errors.some((e) => /type:/.test(e.error)));
    assert.ok(body.errors.some((e) => /eventId/.test(e.error)));
    assert.ok(body.errors.some((e) => /classes/.test(e.error)));

    const stats = await (await get(base, `/api/stats`)).json();
    assert.equal(stats.totals.events, 1, 'only the valid event is stored');
    assert.equal(stats.ingest.invalidEvents, 3, 'rejections are counted, not just dropped');
    for (const e of body.errors) {
      assert.equal(e.kind, 'schema', 'validation rejections are marked as schema (permanent)');
    }
  } finally {
    await stop(server);
  }
});

test('storage failures are reported separately from invalid and stay retryable', async () => {
  const { server, base } = await start();
  try {
    // Force the storage layer to fail per-event the way a disk-full or a
    // locked database does — the event passed validation, so it must NOT
    // be counted as permanently invalid (the reporter treats `invalid`
    // as never-retry and would drop an event it could have delivered).
    const a = makeEvent();
    const b = makeEvent();
    const realInsert = server.store.insertEvents.bind(server.store);
    server.store.insertEvents = (events, receivedAt) => {
      const result = realInsert(events, receivedAt);
      if (events.some((e) => e.eventId === b.eventId)) {
        result.accepted -= 1;
        result.acceptedEvents = result.acceptedEvents.filter((e) => e.eventId !== b.eventId);
        result.errors.push({ eventId: b.eventId, error: 'storage: database is locked', });
      }
      return result;
    };
    const res = await post(base, '/events', envelope([a, b]));
    assert.equal(res.status, 200, 'a storage failure is not a 4xx');
    const body = await res.json();
    assert.equal(body.accepted, 1, 'the event that stored cleanly is still accepted');
    assert.equal(body.invalid, 0, 'a storage failure must not be counted as permanently invalid');
    assert.equal(body.storageFailed, 1, 'the retryable failure is reported separately');
    assert.deepEqual(body.errors, [{ eventId: b.eventId, error: 'storage: database is locked', kind: 'storage' }]);

    const stats = await (await get(base, `/api/stats`)).json();
    assert.equal(stats.ingest.invalidEvents, 0);
    assert.equal(stats.ingest.storageFailures, 1, 'storage failures have their own counter');
    assert.deepEqual(
      stats.ingest.topRejectionReasons,
      [{ reason: 'storage', count: 1 }],
      'the storage reason is visible among the rejection reasons (fixed code, not the SQLite message)'
    );
  } finally {
    await stop(server);
  }
});

test('rejection reasons are counted per event and surfaced in stats as fixed codes', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([
      makeEvent({ eventId: randomUUID(), type: 'exfiltrate' }),
      makeEvent({ eventId: randomUUID(), type: 'exfiltrate' }),
      makeEvent({ eventId: randomUUID(), classes: { pan: 'two' } }),
      // Attacker-chosen text must never reach the stored reason: the key
      // is checked before the value and never echoed (2026-12-26 review §1).
      makeEvent({ eventId: 'attacker-key', classes: { 'jane@example.com': -1 } }),
      makeEvent({ eventId: 'attacker-key2', classes: { '<script>alert(1)</script>': 0 } }),
    ]));
    const stats = await (await get(base, `/api/stats`)).json();
    const reasons = Object.fromEntries(stats.ingest.topRejectionReasons.map((r) => [r.reason, r.count]));
    assert.equal(reasons['type'], 2, 'the same failure class accumulates under its fixed code');
    assert.equal(reasons['classes'], 3, 'class rejections count under the classes code');
    assert.equal(Object.values(reasons).reduce((n, v) => n + v, 0), 5, 'one reason row per rejected event');
    // The persisted vocabulary is closed: field names only.
    for (const key of Object.keys(reasons)) {
      assert.match(key, /^[a-zA-Z][a-zA-Z0-9]*$/, `reason key "${key}" is a field name, not reporter text`);
    }
  } finally {
    await stop(server);
  }
});

test('caps reported errors at 20 while counting every invalid event', async () => {
  const { server, base } = await start();
  try {
    const bad = Array.from({ length: 25 }, () => makeEvent({ type: 'nope' }));
    const body = await (await post(base, '/events', envelope(bad))).json();
    assert.equal(body.invalid, 25);
    assert.equal(body.errors.length, 20, 'reason list is capped at 20');
  } finally {
    await stop(server);
  }
});

test('tolerates a single bare event object without the envelope', async () => {
  const { server, base } = await start();
  try {
    const body = await (await post(base, '/events', makeEvent())).json();
    assert.equal(body.accepted, 1);
    const rows = await (await get(base, `/api/events`)).json();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].site, 'chatgpt.com');
  } finally {
    await stop(server);
  }
});

test('rejects unparseable JSON and non-object payloads', async () => {
  const { server, base } = await start();
  try {
    assert.equal((await post(base, '/events', '{not json')).status, 400);
    assert.equal((await post(base, '/events', '[1,2,3]')).status, 400);
  } finally {
    await stop(server);
  }
});

test('rejects batches larger than 1 MB with 413', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', 'x'.repeat(1024 * 1024 + 1));
    assert.equal(res.status, 413);
  } finally {
    await stop(server);
  }
});

// --- auth ------------------------------------------------------------------

test('enforces bearer auth when a token is configured', async () => {
  const { server, base } = await start({ token: 's3cret' });
  try {
    const noHeader = await post(base, '/events', envelope([makeEvent()]));
    assert.equal(noHeader.status, 401);

    const wrong = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer wrong',
    });
    assert.equal(wrong.status, 401);

    const right = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer s3cret',
    });
    assert.equal(right.status, 200);
    assert.equal((await right.json()).accepted, 1);
  } finally {
    await stop(server);
  }
});

// --- startup posture (fail closed) -----------------------------------------

test('refuses to start with no ingest token unless open ingest is opted in', () => {
  assert.throws(
    () =>
      createServer({
        dbPath: ':memory:',
        token: '',
        log: () => {},
      }),
    /refusing to start.*SAM_TOKEN/s
  );
});

test('open ingest requires the explicit opt-in and warns loudly', async () => {
  const logs = [];
  const { server } = await start({
    log: (...parts) => logs.push(parts.join(' ')),
  });
  try {
    assert.ok(
      logs.some((l) => /opt-in.*development only/.test(l)),
      `expected a loud open-ingest warning, got: ${JSON.stringify(logs)}`
    );
  } finally {
    await stop(server);
  }
});

test('the opt-in also works through the environment variable', async () => {
  process.env.SAM_ALLOW_UNAUTHENTICATED_INGEST = 'true';
  const logs = [];
  let server;
  try {
    server = createServer({ dbPath: ':memory:', token: '', log: (...p) => logs.push(p.join(' ')) });
    assert.ok(logs.some((l) => /opt-in/.test(l)));
  } finally {
    delete process.env.SAM_ALLOW_UNAUTHENTICATED_INGEST;
    await stop(server);
  }
});

test('a short ingest token draws a weak-token warning but starts', async () => {
  const logs = [];
  const { server } = await start({
    token: 'short',
    log: (...parts) => logs.push(parts.join(' ')),
  });
  try {
    assert.ok(logs.some((l) => /weak ingest token/.test(l)));
    assert.ok(!logs.some((l) => /opt-in/.test(l)));
  } finally {
    await stop(server);
  }
});

test('`node server.js` exits non-zero with an actionable message when unconfigured', () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const r = spawnSync(process.execPath, ['server.js'], {
    cwd: root,
    encoding: 'utf8',
    timeout: 15000,
    env: {
      ...process.env,
      SAM_TOKEN: '',
      SAM_TOKEN_PREVIOUS: '',
      SAM_ALLOW_UNAUTHENTICATED_INGEST: '',
    },
  });
  assert.notEqual(r.status, 0, 'unconfigured server must not exit cleanly');
  assert.match(`${r.stderr}${r.stdout}`, /refusing to start/);
});

test('refuses to start when the admin token is an ingest token', async () => {
  // The ingest token sits in every browser; if it also read the APIs,
  // every employee could read everyone's telemetry.
  assert.throws(
    () => createServer({ dbPath: ':memory:', token: 'shared-secret', adminToken: 'shared-secret', log: () => {} }),
    /refusing to start.*SAM_ADMIN_TOKEN must differ/s
  );
  // The rotation token counts too — it is also deployed to devices.
  assert.throws(
    () => createServer({ dbPath: ':memory:', token: 'current', previousToken: 'shared-secret', adminToken: 'shared-secret', log: () => {} }),
    /refusing to start/s
  );
  // Distinct tokens start fine.
  const server = createServer({ dbPath: ':memory:', token: 'current', adminToken: 'other', log: () => {} });
  await stop(server);
});

// --- aggregation -----------------------------------------------------------

// --- aggregation -----------------------------------------------------------

test('aggregates stats correctly for a crafted mix', async () => {
  const { server, base } = await start();
  try {
    const now = new Date();
    const twoDaysAgo = new Date(now.getTime() - 48 * 60 * 60 * 1000);
    await post(base, '/events', envelope([
      makeEvent({ ts: now.toISOString(), action: 'audited', classes: { email: 1 }, deviceId: 'd1' }),
      makeEvent({ ts: now.toISOString(), action: 'blocked', classes: { pan: 2 }, deviceId: 'd2' }),
      makeEvent({ ts: twoDaysAgo.toISOString(), action: 'blocked', classes: { aadhaar: 3 }, deviceId: 'd1' }),
      makeEvent({
        ts: twoDaysAgo.toISOString(),
        site: 'gemini.google.com',
        action: 'audited',
        classes: { aadhaar: 2, pan: 1 },
        strongIdentifiers: 1,
        deviceId: 'd3',
      }),
      // 1c-2: a multi-class event WITH the per-class split must contribute
      // its strong counts once per class, not once per class occurrence.
      makeEvent({
        ts: now.toISOString(),
        action: 'warned',
        classes: { pan: 2, email: 1 },
        strongClasses: { pan: 1, email: 1 },
        deviceId: 'd4',
      }),
      // 1c-2 legacy fallback: a SINGLE-class event without the split still
      // attributes its event-level strong total to its one class.
      makeEvent({
        ts: now.toISOString(),
        action: 'allowed',
        classes: { aadhaar: 1 },
        strongIdentifiers: 1,
        deviceId: 'd5',
      }),
    ]));

    const stats = await (await get(base, `/api/stats?days=7`)).json();
    assert.deepEqual(stats.totals, { events: 6, blocked: 2, devices: 5 });
    // NEW-18: windows measure received_at — every event here arrived now,
    // so the 48h-old *ts* rows are inside last24h too (their age shows in
    // byDay, which buckets by the reporter's ts). The arrival-clock
    // boundary itself is pinned by the NEW-18 test below.
    assert.deepEqual(stats.last24h, { events: 6, blocked: 2 });
    assert.deepEqual(stats.last7d, { events: 6, blocked: 2, devices: 5 });

    assert.deepEqual(stats.byDay, [
      { day: twoDaysAgo.toISOString().slice(0, 10), events: 2, blocked: 1 },
      { day: now.toISOString().slice(0, 10), events: 4, blocked: 1 },
    ]);

    assert.deepEqual(stats.bySite, [
      { site: 'chatgpt.com', events: 5, blocked: 2, topClass: 'aadhaar' },
      { site: 'gemini.google.com', events: 1, blocked: 0, topClass: 'aadhaar' },
    ]);

    // Per-class strong (1c-2): the multi-class gemini event carries NO
    // per-class split, so its event-level strong 1 contributes nothing to
    // either class row (the old code counted it into both); the split
    // event's pan/email counts land on their own rows; the single-class
    // legacy event's total attributes to its only class.
    assert.deepEqual(stats.byClass, [
      { klass: 'aadhaar', events: 3, strong: 1 },
      { klass: 'pan', events: 3, strong: 1 },
      { klass: 'email', events: 2, strong: 1 },
    ]);
  } finally {
    await stop(server);
  }
});

test('an appeal (exception-request+blocked) never inflates enforcement metrics', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([
      // One real enforcement block and one appeal of a block — the appeal
      // carries the contested action for context only.
      makeEvent({ eventId: 'ev-enforced', action: 'blocked', classes: { pan: 1 }, totalIdentifiers: 1 }),
      makeEvent({ eventId: 'ev-appeal', type: 'exception-request', action: 'blocked', relatedEventId: 'ev-enforced' }),
    ]));

    const stats = await (await get(base, '/api/stats?days=7')).json();
    assert.equal(stats.totals.events, 2, 'both events are stored');
    assert.equal(stats.totals.blocked, 1, 'the appeal is not a blocked count');
    assert.equal(stats.last24h.blocked, 1);
    assert.equal(stats.last7d.blocked, 1);
    assert.equal(stats.byDay[0].blocked, 1, 'byDay excludes appeals from blocked');
    assert.equal(stats.bySite[0].blocked, 1, 'bySite excludes appeals from blocked');

    // flagged keeps its meaning: appeals remain their own triage category.
    const flagged = await (await get(base, '/api/events?flagged=1')).json();
    assert.deepEqual(flagged.map((e) => e.eventId).sort(), ['ev-appeal', 'ev-enforced']);
    const byType = await (await get(base, '/api/events?type=exception-request')).json();
    assert.equal(byType.length, 1, 'appeals remain listed and filterable — nothing is dropped');

    const findings = await (await get(base, '/api/ocsf?days=7')).json();
    const appeal = findings.find((f) => f.finding_info.uid === 'ev-appeal');
    assert.ok(appeal, 'the appeal is exported — a review trail, not deleted');
    assert.equal(appeal.severity_id, 1, 'appeals export as informational, never High');
    assert.equal(appeal.severity, 'Informational');
    const enforced = findings.find((f) => f.finding_info.uid === 'ev-enforced');
    assert.equal(enforced.severity_id, 4, 'real blocks keep their severity');
  } finally {
    await stop(server);
  }
});

test('type/action combinations are validated at ingest', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'ok-paste', action: 'warned' }),
      makeEvent({ eventId: 'ok-appeal', type: 'exception-request', action: 'audited', relatedEventId: 'ok-paste' }),
      makeEvent({ eventId: 'bad-type', type: 'exfiltrate' }), // unknown type
      makeEvent({ eventId: 'bad-action', action: 'denied' }), // unknown action
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 2, 'valid combos pass');
    assert.equal(body.invalid, 2);
    assert.match(body.errors.map((e) => e.error).join(' '), /type: must be one of/);
    assert.match(body.errors.map((e) => e.error).join(' '), /action: must be one of/);
  } finally {
    await stop(server);
  }
});

// --- validation invariants (SPEC-9) -----------------------------------------

test('class counts must be non-negative integers', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'ok-int', classes: { pan: 2 }, totalIdentifiers: 2 }),
      makeEvent({ eventId: 'frac', classes: { pan: 1.5 }, totalIdentifiers: 1.5 }),
      makeEvent({ eventId: 'neg', classes: { pan: -1 }, totalIdentifiers: -1 }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 1);
    assert.equal(body.invalid, 2);
    const msgs = body.errors.map((e) => e.error).join(' ');
    assert.match(msgs, /classes\.pan: must be a non-negative integer/);
  } finally {
    await stop(server);
  }
});

test('oversized counts and bytes are rejected, not stored', async () => {
  // node:sqlite throws when reading an integer past MAX_SAFE_INTEGER, so
  // one oversized value accepted at ingest breaks every read touching the
  // row until it is deleted by hand — and the ingest token sits in every
  // browser. The caps reject it at the door.
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'huge-bytes', bytes: 9e18 }),
      makeEvent({ eventId: 'huge-count', classes: { pan: 9e18 }, totalIdentifiers: 9e18 }),
      makeEvent({ eventId: 'over-cap', bytes: 10_000_000_001 }),
      makeEvent({ eventId: 'at-cap-bytes', bytes: 10_000_000_000 }),
      makeEvent({ eventId: 'at-cap-count', classes: { pan: 1_000_000 }, totalIdentifiers: 1_000_000 }),
    ]));
    const body = await ins.json();
    assert.equal(body.invalid, 3, '9e18 bytes, a 9e18 class count, and one byte over the cap are rejected');
    assert.equal(body.accepted, 2, 'the cap values themselves are accepted');
    const msgs = body.errors.map((e) => e.error).join(' ');
    assert.match(msgs, /bytes: must be a non-negative integer \(max 10000000000\)/);
    assert.match(msgs, /classes\.pan: must be a non-negative integer \(max 1000000\)/);
    // The regression this guards: a read of the stored rows must not throw.
    const listed = await (await get(base, '/api/events')).json();
    assert.ok(Array.isArray(listed) && listed.length === 2, 'every stored row reads back');
  } finally {
    await stop(server);
  }
});

test('a provided totalIdentifiers must equal the class sum', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'wrong-total', classes: { aadhaar: 100 }, totalIdentifiers: 0 }),
      makeEvent({ eventId: 'right-total', classes: { aadhaar: 100 }, totalIdentifiers: 100 }),
      makeEvent({ eventId: 'derived', classes: { aadhaar: 7 } }), // absent total: derived
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 2, 'correct and absent totals are accepted');
    assert.equal(body.invalid, 1);
    const wrong = body.errors[0];
    assert.match(wrong.error, /totalIdentifiers: 0 does not match the class sum \(100\)/);
    assert.equal(wrong.eventId, 'wrong-total');
  } finally {
    await stop(server);
  }
});

test('strongIdentifiers must not exceed totalIdentifiers', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'ok-strong', classes: { pan: 3 }, totalIdentifiers: 3, strongIdentifiers: 3 }),
      makeEvent({ eventId: 'too-strong', classes: { pan: 3 }, totalIdentifiers: 3, strongIdentifiers: 4 }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 1);
    assert.match(body.errors[0].error, /strongIdentifiers: must not exceed totalIdentifiers/);
  } finally {
    await stop(server);
  }
});

test('scannedBytes must not exceed bytes', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'ok-scan', type: 'upload', bytes: 1000, scannedBytes: 500 }),
      makeEvent({ eventId: 'bad-scan', type: 'upload', bytes: 100, scannedBytes: 101 }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 1);
    assert.match(body.errors[0].error, /scannedBytes: must not exceed bytes/);
  } finally {
    await stop(server);
  }
});

test('submissionId links the events of one file submission', async () => {
  const { server, base } = await start();
  try {
    const SUB = '11111111-1111-4111-8111-111111111111';
    const ins = await post(base, '/events', envelope([
      // The settled report and its late-block addendum share the id; each
      // keeps its own eventId.
      makeEvent({ eventId: 'sub-report', type: 'upload', action: 'audited', submissionId: SUB }),
      makeEvent({ eventId: 'sub-addendum', type: 'upload', action: 'blocked', classes: { pan: 1 }, totalIdentifiers: 1, submissionId: SUB }),
      makeEvent({ eventId: 'sub-drop', type: 'drop', action: 'allowed', classes: {}, totalIdentifiers: 0, submissionId: '22222222-2222-4222-8222-222222222222' }),
      // Paste and visit are one-event submissions: the field is drift there.
      makeEvent({ eventId: 'bad-paste-sub', submissionId: '33333333-3333-4333-8333-333333333333' }),
      makeEvent({ eventId: 'bad-visit-sub', type: 'visit', action: 'allowed', classes: {}, totalIdentifiers: 0, submissionId: 'x' }),
      // Identifier discipline: empty is no id; oversize is rejected, not
      // truncated (a truncated id would silently split one submission in
      // two); a number is not an id.
      makeEvent({ eventId: 'bad-empty-sub', submissionId: '' }),
      makeEvent({ eventId: 'bad-long-sub', type: 'upload', submissionId: 's'.repeat(129) }),
      makeEvent({ eventId: 'bad-num-sub', type: 'upload', submissionId: 42 }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 3);
    assert.equal(body.invalid, 5);
    const errors = body.errors.map((e) => e.error);
    assert.match(errors[0], /submissionId: only valid on upload and drop events/);
    assert.match(errors[1], /submissionId: only valid on upload and drop events/);
    assert.match(errors[2], /submissionId: must be a non-empty string/);
    assert.match(errors[3], /submissionId: must be a string of at most 128 chars/);
    assert.match(errors[4], /submissionId: must be a string of at most 128 chars/);

    const listed = await (await get(base, '/api/events')).json();
    const report = listed.find((e) => e.eventId === 'sub-report');
    const addendum = listed.find((e) => e.eventId === 'sub-addendum');
    assert.equal(report.submissionId, SUB);
    assert.equal(addendum.submissionId, SUB, 'both events of one submission carry the same id');
    assert.notEqual(addendum.eventId, report.eventId, 'each event keeps its own eventId');
    assert.equal(listed.find((e) => e.eventId === 'sub-drop').submissionId, '22222222-2222-4222-8222-222222222222');
    assert.ok(listed.every((e) => e.type !== 'upload' || e.submissionId), 'every stored upload carries the field');

    // The CSV export carries the column, so an export can group a
    // submission's events too.
    const csv = await (await get(base, '/api/events.csv')).text();
    const lines = csv.trimEnd().split('\r\n');
    assert.ok(lines[0].includes('submission_id'));
    assert.ok(lines.find((l) => l.startsWith('sub-report,'))?.includes(SUB), 'the id rides the row');
  } finally {
    await stop(server);
  }
});

test('per-type semantics: appeals link, visits observe, scans ride file submissions', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      // An appeal that names its event is the only kind there is.
      makeEvent({ eventId: 'ok-appeal-link', type: 'exception-request', action: 'blocked', relatedEventId: 'ev-1' }),
      makeEvent({ eventId: 'bad-appeal-orphan', type: 'exception-request', action: 'blocked' }),
      // A visit observes navigation: no identifiers on it, ever — and
      // audit-only: the only outcome a visit can carry is 'allowed'
      // (P2-8). The other activity types take the full outcome enum.
      makeEvent({ eventId: 'ok-visit', type: 'visit', action: 'allowed', classes: {}, totalIdentifiers: 0 }),
      makeEvent({ eventId: 'bad-visit-ids', type: 'visit', action: 'allowed', classes: { pan: 1 }, totalIdentifiers: 1 }),
      makeEvent({ eventId: 'bad-visit-action', type: 'visit', action: 'blocked', classes: {}, totalIdentifiers: 0 }),
      // scannedBytes/unscannedFiles describe the on-device file scan;
      // drop and upload scan files, nothing else does.
      makeEvent({ eventId: 'ok-dropscan', type: 'drop', bytes: 500, scannedBytes: 400, unscannedFiles: 1 }),
      makeEvent({ eventId: 'bad-pastescan', scannedBytes: 50 }),
      makeEvent({ eventId: 'bad-appealscan', type: 'exception-request', action: 'warned', relatedEventId: 'ev-2', unscannedFiles: 2 }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 3);
    assert.equal(body.invalid, 5);
    const errors = body.errors.map((e) => e.error);
    assert.match(errors[0], /relatedEventId: required for exception-request/);
    assert.match(errors[1], /visit: must not carry identifier counts/);
    assert.match(errors[2], /action: blocked is not valid for type visit/);
    assert.match(errors[3], /scannedBytes: only valid on upload and drop events/);
    assert.match(errors[4], /unscannedFiles: only valid on upload and drop events/);
  } finally {
    await stop(server);
  }
});

test('empty identity strings are rejected, matching the Rust mirror', async () => {
  const { server, base } = await start();
  try {
    const ins = await post(base, '/events', envelope([
      makeEvent({ eventId: 'ok-empty-app', app: '' }), // app falls back to site
      makeEvent({ eventId: 'bad-empty-link', relatedEventId: '' }),
      makeEvent({ eventId: 'bad-empty-device', deviceId: '' }),
      makeEvent({ eventId: 'bad-empty-version', agentVersion: '' }),
    ]));
    const body = await ins.json();
    assert.equal(body.accepted, 1);
    assert.equal(body.invalid, 3);
    const errors = body.errors.map((e) => e.error);
    assert.match(errors[0], /relatedEventId: must be a non-empty string/);
    assert.match(errors[1], /deviceId: must be a non-empty string or null/);
    assert.match(errors[2], /agentVersion: must be a non-empty string/);
  } finally {
    await stop(server);
  }
});

test('a batch over the event-count cap is a 413', async () => {
  const { server, base } = await start();
  try {
    // 500 is the cap; the byte size here is far under 1 MB, so only the
    // count cap can reject it.
    const tooMany = Array.from({ length: 501 }, (_, i) => makeEvent({ eventId: `ev-${i}` }));
    const res = await post(base, '/events', envelope(tooMany));
    assert.equal(res.status, 413);
    assert.match((await res.json()).error, /batch exceeds 500 events/);

    const ok = await post(base, '/events', envelope(
      Array.from({ length: 500 }, (_, i) => makeEvent({ eventId: `ok-${i}` }))
    ));
    assert.equal((await ok.json()).accepted, 500, 'the cap is inclusive');
  } finally {
    await stop(server);
  }
});

test('filters /api/events by action, type and flagged', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([
      makeEvent({ action: 'blocked' }),
      makeEvent({ type: 'exception-request', action: 'allowed', relatedEventId: 'abc' }),
      makeEvent({ action: 'audited' }),
    ]));

    const blocked = await (await get(base, `/api/events?action=blocked`)).json();
    assert.equal(blocked.length, 1);
    assert.equal(blocked[0].action, 'blocked');

    const exceptions = await (await get(base, `/api/events?type=exception-request`)).json();
    assert.equal(exceptions.length, 1);
    assert.equal(exceptions[0].relatedEventId, 'abc');

    const flagged = await (await get(base, `/api/events?flagged=1`)).json();
    assert.deepEqual(
      flagged.map((e) => e.type).sort(),
      ['exception-request', 'paste'],
      'flagged = blocked or exception-request, newest first'
    );

    assert.equal((await get(base, `/api/events?action=nope`)).status, 400);
  } finally {
    await stop(server);
  }
});

// --- exports ---------------------------------------------------------------

test('exports CSV with a header and one row per event', async () => {
  const { server, base } = await start();
  try {
    // Distinct timestamps so newest-first row order is deterministic.
    const now = Date.now();
    await post(base, '/events', envelope([
      makeEvent({ ts: new Date(now).toISOString(), classes: { aadhaar: 2, pan: 1 } }),
      makeEvent({ ts: new Date(now - 1000).toISOString(), site: 'gemini.google.com', classes: {} }),
    ]));
    const res = await get(base, `/api/events.csv`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/csv/);
    const csv = await res.text();
    const lines = csv.trimEnd().split('\r\n');
    assert.equal(lines.length, 3, 'header + 2 rows');
    assert.equal(
      lines[0],
      'event_id,ts,site,app,type,action,classes,total_identifiers,strong_identifiers,bytes,scanned_bytes,unscanned_files,related_event_id,submission_id,device_id,agent_version,subject,received_at'
    );
    // Multi-class JSON lands in one quoted cell with doubled quotes.
    assert.ok(lines[1].includes('"{""aadhaar"":2,""pan"":1}"'), lines[1]);
    assert.ok(lines[1].includes(',chatgpt.com,'), 'site column present');
  } finally {
    await stop(server);
  }
});

test('maps events to OCSF findings with severity and epoch-ms time', async () => {
  const { server, base } = await start();
  try {
    const ts = new Date().toISOString();
    await post(base, '/events', envelope([
      makeEvent({ ts, action: 'allowed' }),
      makeEvent({ ts, action: 'blocked' }),
      makeEvent({ ts, action: 'audited' }),
      makeEvent({ ts, action: 'warned' }),
    ]));

    const findings = await (await get(base, `/api/ocsf?days=30`)).json();
    assert.equal(findings.length, 4);

    for (const f of findings) {
      assert.equal(f.class_uid, 2006, 'Data Security Finding (not 2017 DLP)');
      assert.equal(f.class_name, 'Data Security Finding');
      assert.equal(f.category_uid, 2, 'Findings category');
      assert.equal(f.activity_id, 1);
      assert.equal(f.activity_name, 'Create');
      assert.equal(f.type_uid, 200601);
      assert.equal(f.time, Date.parse(ts), 'epoch milliseconds');
      assert.equal(f.metadata.product.name, 'Shadow AI Monitor');
      assert.equal(f.metadata.product.version, '0.4.0');
      assert.match(f.metadata.uid, /^[0-9a-f-]{36}$/);
      assert.equal(f.finding_info.uid, f.metadata.uid, 'finding_info carries the dedupe key');
      assert.equal(f.resources[0].name, 'chatgpt.com');
    }
    const severity = (action) => findings.find((f) => f.message.startsWith(action)).severity_id;
    assert.equal(severity('Allowed'), 1);
    assert.equal(severity('Audited'), 2);
    assert.equal(severity('Warned'), 3);
    assert.equal(severity('Blocked'), 4);
    assert.equal(findings.find((f) => f.severity_id === 4).severity, 'High');
  } finally {
    await stop(server);
  }
});

// --- webhooks --------------------------------------------------------------

test('notifies webhooks only for blocked events and only when configured', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, status: 200 };
  };

  // Without URLs configured: even a blocked batch must not call out.
  const quiet = await start({ fetchImpl });
  try {
    await post(quiet.base, '/events', envelope([makeEvent({ action: 'blocked' })]));
    assert.equal(calls.length, 0, 'no webhook configured, no call');
  } finally {
    await stop(quiet.server);
  }

  const wired = await start({
    fetchImpl,
    slackUrl: 'http://slack.example/hook',
    teamsUrl: 'http://teams.example/hook',
  });
  try {
    await post(wired.base, '/events', envelope([
      makeEvent({ action: 'allowed', site: 'docs.google.com' }),
      makeEvent({ action: 'blocked', site: 'chatgpt.com' }),
      // An appeal of a block is not an enforcement event: it must not page.
      // (It names the event it contests — the validator requires that.)
      makeEvent({ type: 'exception-request', action: 'blocked', site: 'chatgpt.com', relatedEventId: 'ev-enforced' }),
    ]));
    assert.equal(calls.length, 2, 'one call per configured webhook');
    assert.deepEqual(
      calls.map((c) => new URL(c.url).host).sort(),
      ['slack.example', 'teams.example']
    );
    const text = JSON.parse(calls[0].opts.body).text;
    assert.match(text, /1 blocked event/);
    assert.match(text, /chatgpt\.com/, 'the summary names the site');
    assert.doesNotMatch(text, /docs\.google\.com/, 'allowed events are not in a blocked alert');

    await post(wired.base, '/events', envelope([makeEvent({ action: 'audited' })]));
    assert.equal(calls.length, 2, 'allowed-only batches never alert');
  } finally {
    await stop(wired.server);
  }
});

// --- retention ---------------------------------------------------------------

test('retention sweep deletes rows by received_at, not by the reporter ts', async () => {
  const { server, base } = await start({ maxDays: 1 });
  try {
    const old = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString();
    // A row *received* three days ago must expire...
    const staleEvent = {
      eventId: randomUUID(),
      schemaVersion: 1,
      ts: new Date().toISOString(), // a fresh ts does not save it
      site: 'chatgpt.com',
      app: 'ChatGPT',
      type: 'paste',
      action: 'audited',
      classes: {},
      totalIdentifiers: 0,
      bytes: 0,
      agentVersion: 'test',
    };
    server.store.insertEvents([staleEvent], old);
    // ...and an old *reporter* ts received today must not expire early.
    await post(base, '/events', envelope([makeEvent({ ts: old })]));

    let stats = await (await get(base, `/api/stats`)).json();
    assert.equal(stats.totals.events, 2);

    server.sweepRetentionNow();
    stats = await (await get(base, `/api/stats`)).json();
    assert.equal(stats.totals.events, 1, 'the 3-day-old received row is gone; the stale-ts row is not');
  } finally {
    await stop(server);
  }
});

// --- static + misc -----------------------------------------------------------

test('serves the dashboard, health, and 404s anything else', async () => {
  const { server, base } = await start();
  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.match(home.headers.get('content-type') || '', /text\/html/);
    const html = await home.text();
    assert.match(html, /Shadow AI Monitor/);
    // The SafeRouter branding sits next to the diagnostics, not instead of
    // them: app.js writes its counters into #footer, so the brand block is a
    // sibling that textContent cannot wipe.
    assert.match(html, /SafeRouter/);
    assert.match(html, /saferouter\.in/);
    assert.match(html, /shadow-ai-collector/);
    assert.match(html, /id="footer"/);

    const js = await fetch(`${base}/app.js`);
    assert.match(js.headers.get('content-type') || '', /text\/javascript/);
    const css = await fetch(`${base}/style.css`);
    assert.match(css.headers.get('content-type') || '', /text\/css/);

    const health = await (await fetch(`${base}/health`)).json();
    assert.deepEqual(health, { ok: true });

    assert.equal((await fetch(`${base}/nope`)).status, 404);
    assert.equal((await fetch(`${base}/../etc/passwd`)).status, 404);
    assert.equal((await get(base, `/api/stats`, { method: 'POST' })).status, 405);
  } finally {
    await stop(server);
  }
});

// --- CORS ---------------------------------------------------------------------

test('answers a CORS preflight without auth', async () => {
  const { server, base } = await start({ token: 's3cret' });
  try {
    const res = await fetch(base + '/events', { method: 'OPTIONS' });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    const allow = (res.headers.get('access-control-allow-headers') || '').toLowerCase();
    assert.ok(allow.includes('authorization'), 'the preflight must allow the Authorization header');
    assert.ok(allow.includes('content-type'), 'the preflight must allow the content-type header');
  } finally {
    await stop(server);
  }
});

// --- read auth ----------------------------------------------------------------

test('read APIs fail closed without an admin token and 401 on a wrong one', async () => {
  const closed = await start({ adminToken: '' });
  try {
    const res = await fetch(`${closed.base}/api/stats`);
    assert.equal(res.status, 403, 'no admin token configured: no reads');
  } finally {
    await stop(closed.server);
  }

  const guarded = await start({ adminToken: 'adm' });
  try {
    assert.equal((await fetch(`${guarded.base}/api/stats`)).status, 401);
    assert.equal(
      (await fetch(`${guarded.base}/api/stats`, { headers: { authorization: 'Bearer wrong' } })).status,
      401
    );
    assert.equal((await get(guarded.base, '/api/stats')).status, 200);
  } finally {
    await stop(guarded.server);
  }
});

// --- token rotation -------------------------------------------------------------

test('ingest accepts the previous token during rotation', async () => {
  const { server, base } = await start({ token: 'new-token', previousToken: 'old-token' });
  try {
    const prev = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer old-token',
    });
    assert.equal(prev.status, 200, 'devices still on the old token keep reporting');
    assert.equal((await prev.json()).accepted, 1);

    const next = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer new-token',
    });
    assert.equal(next.status, 200);

    const other = await post(base, '/events', envelope([makeEvent()]), {
      authorization: 'Bearer something-else',
    });
    assert.equal(other.status, 401);
  } finally {
    await stop(server);
  }
});

// --- input hardening -------------------------------------------------------------

test('rejects non-hostname sites and non-class-name class keys', async () => {
  const { server, base } = await start();
  try {
    const body = await post(base, '/events', envelope([
      makeEvent(), // control
      makeEvent({ site: '<!channel>' }), // a Slack ping in an alert
      makeEvent({ site: 'not a host' }), // free text
      makeEvent({ classes: { '<b>x': 1 } }), // HTML-ish class key
    ])).then((r) => r.json());
    assert.equal(body.accepted, 1);
    assert.equal(body.invalid, 3);
  } finally {
    await stop(server);
  }
});

test('a far-future ts is clamped to receive time', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([makeEvent({ ts: '2999-01-01T00:00:00Z' })]));
    const rows = await get(base, '/api/events').then((r) => r.json());
    const age = Math.abs(Date.parse(rows[0].ts) - Date.now());
    assert.ok(age < 60000, `expected receive time, got ${rows[0].ts}`);
  } finally {
    await stop(server);
  }
});


// --- incremental cursor -------------------------------------------------------

test('received_after returns only events that arrived after it', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope([makeEvent()]));
    const first = await get(base, '/api/events').then((r) => r.json());
    assert.equal(first.length, 1);
    const receivedAt = first[0].receivedAt;
    assert.ok(receivedAt, 'rows expose receivedAt');

    // strictly-after: the same instant yields nothing new...
    const again = await get(base, `/api/events?received_after=${encodeURIComponent(receivedAt)}`)
      .then((r) => r.json());
    assert.equal(again.length, 0);

    // ...an older cursor yields the event...
    const older = await get(base, '/api/events?received_after=2000-01-01T00:00:00Z')
      .then((r) => r.json());
    assert.equal(older.length, 1);

    // ...garbage is a 400, and the cursor also filters csv and ocsf exports.
    assert.equal((await get(base, '/api/events?received_after=nonsense')).status, 400);
    const csv = await get(base, '/api/events.csv?received_after=2000-01-01T00:00:00Z').then((r) => r.text());
    assert.equal(csv.trimEnd().split('\r\n').length - 1, 1, 'one data row');
    const ocsf = await get(base, '/api/ocsf?received_after=2000-01-01T00:00:00Z').then((r) => r.json());
    assert.equal(ocsf.length, 1);
    // The days window applies on top of the cursor and measures
    // received_at (NEW-18, in lockstep with the Rust collector): both
    // events arrived now, so the 5-day-old *ts* is inside days=1 too.
    // The arrival-clock boundary itself is pinned by the NEW-18 test.
    const oldTs = new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString();
    await post(base, '/events', envelope([makeEvent({ eventId: 'old-1', ts: oldTs })]));
    const wide = await get(base, '/api/ocsf?received_after=2000-01-01T00:00:00Z&days=30').then((r) => r.json());
    assert.equal(wide.length, 2);
    const narrow = await get(base, '/api/ocsf?received_after=2000-01-01T00:00:00Z&days=1').then((r) => r.json());
    assert.equal(narrow.length, 2, 'days windows measure the arrival clock, not the reporter ts');
  } finally {
    await stop(server);
  }
});

test('the keyset cursor walks every event exactly once across pages', async () => {
  const { server, base } = await start();
  try {
    // One batch: every event shares a single received_at instant — the
    // case a timestamp-only cursor cannot page through.
    const batch = [];
    for (let i = 0; i < 250; i++) {
      batch.push(makeEvent({ eventId: `page-${String(i).padStart(3, '0')}`, ts: new Date(Date.now() - i * 1000).toISOString() }));
    }
    const ins = await post(base, '/events', envelope(batch));
    assert.equal((await ins.json()).accepted, 250);

    // Walk the whole set through pages of 60. walk=1 starts the walk; a
    // cursor then implies it.
    const seen = [];
    let cursor;
    for (;;) {
      const url = `/api/events?limit=60&walk=1${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`;
      const res = await get(base, url);
      const rows = await res.json();
      assert.ok(Array.isArray(rows));
      seen.push(...rows.map((e) => e.eventId));
      cursor = res.headers.get('x-next-cursor');
      if (rows.length < 60) break;
    }
    assert.equal(seen.length, 250, 'no skips, no repeats across pages');
    assert.equal(new Set(seen).size, 250);
    // Arrival order ascending, event id breaking ties within the batch.
    assert.deepEqual(seen, [...seen].sort());
    const last = await get(base, '/api/events?limit=60&cursor=!!!garbage');
    assert.equal(last.status, 400, 'a malformed cursor is rejected');
  } finally {
    await stop(server);
  }
});

test('cursor walks are immune to client-supplied ts ordering', async () => {
  const { server, base } = await start();
  try {
    // Older ts arriving after newer ts: a ts-ordered cursor would skip.
    const now = Date.now();
    await post(base, '/events', envelope([
      makeEvent({ eventId: 'late-old', ts: new Date(now - 60000).toISOString() }),
      makeEvent({ eventId: 'early-new', ts: new Date(now).toISOString() }),
    ]));
    const seen = [];
    let cursor;
    for (;;) {
      const res = await get(base, `/api/events?limit=1&walk=1${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`);
      const rows = await res.json();
      seen.push(...rows.map((e) => e.eventId));
      cursor = res.headers.get('x-next-cursor');
      if (rows.length < 1) break;
    }
    assert.deepEqual(seen.sort(), ['early-new', 'late-old'], 'both arrive exactly once, in arrival order');
  } finally {
    await stop(server);
  }
});

test('CSV and OCSF exports honour the cursor and advertise x-next-cursor', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope(
      Array.from({ length: 25 }, (_, i) => makeEvent({ eventId: `exp-${String(i).padStart(2, '0')}` }))
    ));
    // CSV walk, limit 10 at a time (CSV_CAP is 10000, so page size here is
    // exercised through /api/events for limit; CSV uses one page below).
    const csv = await get(base, '/api/events.csv');
    const text = await csv.text();
    assert.equal(text.trimEnd().split('\r\n').length - 1, 25, 'all rows in one CSV page (under the cap)');

    const first = await get(base, '/api/events?limit=10&walk=1');
    const firstRows = await first.json();
    assert.equal(firstRows.length, 10);
    const next = first.headers.get('x-next-cursor');
    assert.ok(next, 'a full page advertises the continuation cursor');
    const second = await get(base, `/api/events?limit=10&cursor=${encodeURIComponent(next)}`);
    const secondRows = await second.json();
    assert.equal(secondRows.length, 10);
    const overlap = secondRows.filter((e) => firstRows.some((f) => f.eventId === e.eventId));
    assert.equal(overlap.length, 0, 'no overlap between pages');

    const ocsf = await get(base, `/api/ocsf?cursor=${encodeURIComponent(next)}`);
    assert.ok((await ocsf.json()).length > 0, 'OCSF export accepts the cursor');
  } finally {
    await stop(server);
  }
});

test('x-next-cursor is sent only for arrival-order walks', async () => {
  // The cursor orders by arrival; following it in the default newest-first
  // view would switch ordering mid-pull and skip or repeat events. The
  // default view therefore never advertises a cursor — a walk does.
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope(
      Array.from({ length: 5 }, (_, i) => makeEvent({ eventId: `nx-${i}` }))
    ));

    const plain = await get(base, '/api/events?limit=3');
    assert.equal((await plain.json()).length, 3, 'a full default page still returns rows');
    assert.equal(plain.headers.get('x-next-cursor'), null, 'newest-first view sends no cursor');

    const walk = await get(base, '/api/events?limit=3&walk=1');
    const cursor = walk.headers.get('x-next-cursor');
    assert.ok(cursor, 'walk=1 full page advertises the continuation');

    const second = await get(base, `/api/events?limit=3&cursor=${encodeURIComponent(cursor)}`);
    assert.equal((await second.json()).length, 2, 'the walk finishes on the second page');
    assert.equal(second.headers.get('x-next-cursor'), null, 'a short page ends the walk');
  } finally {
    await stop(server);
  }
});

test('CSV neutralizes spreadsheet formula injection', async () => {
  const { server, base } = await start();
  try {
    // A formula payload that also triggers RFC-4180 quoting (comma +
    // quotes): the old implementation checked the *quoted* string for a
    // formula prefix, saw the leading double-quote and waved it through —
    // spreadsheets unwrap the quotes on parse and evaluate the formula.
    await post(base, '/events', envelope([
      makeEvent({ relatedEventId: '=cmd', type: 'exception-request', action: 'allowed' }),
      makeEvent({
        eventId: 'ev-quoted',
        type: 'exception-request',
        action: 'allowed',
        relatedEventId: '=HYPERLINK("http://evil","x")',
      }),
      makeEvent({ eventId: 'ev-plus', type: 'exception-request', action: 'allowed', relatedEventId: '+cmd|calc' }),
      makeEvent({ eventId: 'ev-at', type: 'exception-request', action: 'allowed', relatedEventId: '@evil' }),
      makeEvent({ eventId: 'ev-minus', type: 'exception-request', action: 'allowed', relatedEventId: '-cmd' }),
      makeEvent({ eventId: 'ev-tab', type: 'exception-request', action: 'allowed', relatedEventId: '\tcmd' }),
      makeEvent({ eventId: 'ev-cr', type: 'exception-request', action: 'allowed', relatedEventId: '\rcmd' }),
      makeEvent({ eventId: 'ev-benign', type: 'paste', action: 'audited', relatedEventId: 'plain, with comma' }),
    ]));
    const csv = await get(base, '/api/events.csv').then((r) => r.text());
    // Column indexes: event_id=0, …, related_event_id=12 in CSV_COLUMNS.
    const cellOf = (row) => {
      const parts = [];
      // Parse respecting quotes so the benign comma cell survives.
      let cur = '', inQ = false;
      for (let i = 0; i < row.length; i++) {
        const ch = row[i];
        if (inQ) {
          if (ch === '"' && row[i + 1] === '"') { cur += '"'; i++; }
          else if (ch === '"') inQ = false;
          else cur += ch;
        } else if (ch === '"') inQ = true;
        else if (ch === ',') { parts.push(cur); cur = ''; }
        else cur += ch;
      }
      parts.push(cur);
      return parts[12];
    };
    // A simple id → row map from the raw text (event_id is column 0).
    const byId = new Map();
    for (const row of csv.trimEnd().split('\r\n').slice(1)) {
      byId.set(row.slice(0, row.indexOf(',')), row);
    }
    const quoted = cellOf(byId.get('ev-quoted'));
    assert.equal(quoted, "'=HYPERLINK(\"http://evil\",\"x\")", 'quoted formula is neutralized');
    assert.match(cellOf(byId.get('ev-plus')), /^'\+cmd/);
    assert.match(cellOf(byId.get('ev-at')), /^'@/);
    assert.match(cellOf(byId.get('ev-minus')), /^'-cmd/);
    assert.equal(cellOf(byId.get('ev-tab')), "'\tcmd", 'leading tab stripped by spreadsheets, neutralized here');
    assert.equal(cellOf(byId.get('ev-cr')), "'\rcmd", 'leading CR neutralized');
    assert.match(cellOf(byId.get('ev-benign')), /^plain, with comma$/, 'benign values keep RFC 4180 quoting');
    assert.match(cellOf(byId.get('ev-benign')), /,/, 'benign comma value is still quoted, not mangled');
  } finally {
    await stop(server);
  }
});

// --- 1c-2: per-class strong counts (strongClasses) --------------------------

test('strongClasses round-trip: stored, listed, and exported per class', async () => {
  const { server, base } = await start();
  try {
    const ev = makeEvent({ classes: { pan: 2, email: 1 }, strongClasses: { pan: 1, email: 1 } });
    const res = await post(base, '/events', envelope([ev]));
    assert.equal(res.status, 200, await res.text());

    const listed = await (await get(base, '/api/events')).json();
    assert.equal(listed.length, 1);
    assert.deepEqual(listed[0].strongClasses, { pan: 1, email: 1 }, 'the split survives the store');

    const findings = await (await get(base, '/api/ocsf?days=7')).json();
    assert.deepEqual(findings[0].attrs.strong_classes, { email: 1, pan: 1 }, 'the split rides in the OCSF export');
  } finally {
    await stop(server);
  }
});

test('strongClasses validation: subset, bounds, and total agreement', async () => {
  const { server, base } = await start();
  try {
    // Per-event validation failures ride in the 200 response as
    // invalid/errors — the batch contract (only an envelope/schema breach
    // is a 400).
    const bad = async (overrides, message) => {
      const res = await post(base, '/events', envelope([makeEvent(overrides)]));
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.invalid, 1, JSON.stringify(body));
      assert.match(body.errors[0].error, message);
    };
    await bad({ classes: { pan: 2 }, strongClasses: { email: 1 } }, /strongClasses\.email: not present in classes/);
    await bad({ classes: { pan: 2 }, strongClasses: { pan: 3 } }, /strongClasses\.pan: must not exceed the class count \(2\)/);
    await bad({ classes: { pan: 2 }, strongClasses: { pan: 1 }, strongIdentifiers: 2 }, /strongClasses: sum \(1\) does not match strongIdentifiers \(2\)/);
    await bad({ classes: { pan: 2 }, strongClasses: { pan: 'x' } }, /strongClasses\.pan: must be a non-negative integer/);

    // Derived total: the split alone is enough.
    const res = await post(base, '/events', envelope([makeEvent({ classes: { pan: 2 }, strongClasses: { pan: 1 } })]));
    assert.equal(res.status, 200, await res.text());
    const listed = await (await get(base, '/api/events')).json();
    assert.equal(listed[0].strongIdentifiers, 1, 'strongIdentifiers derives from the split');
  } finally {
    await stop(server);
  }
});

test('a pre-1c-2 store migrates in place and legacy rows aggregate honestly', async () => {
  // Build a v1-shape store by hand (no strong_classes column), reopen it
  // through openStore, and confirm the migration plus the legacy
  // single-class attribution rule.
  const { DatabaseSync } = await import('node:sqlite');
  const path = `${process.env.TMPDIR || '/tmp'}/sr-migrate-${randomUUID()}.db`;
  // The stats window is rolling (received_at >= now - days), so the legacy
  // fixture must sit inside it: pinning absolute dates here made the test
  // start failing seven days after the date was written.
  const legacyAt = new Date(Date.now() - 86_400_000).toISOString();
  const old = new DatabaseSync(path);
  old.exec(`CREATE TABLE events (
    event_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, ts TEXT NOT NULL,
    site TEXT NOT NULL, app TEXT NOT NULL, type TEXT NOT NULL, action TEXT NOT NULL,
    classes TEXT NOT NULL, total_identifiers INTEGER NOT NULL, strong_identifiers INTEGER,
    bytes INTEGER NOT NULL, scanned_bytes INTEGER, unscanned_files INTEGER,
    related_event_id TEXT, device_id TEXT, agent_version TEXT NOT NULL, subject TEXT,
    received_at TEXT NOT NULL)`);
  old.prepare(`INSERT INTO events VALUES (?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    'legacy-1', legacyAt, 'chatgpt.com', 'ChatGPT', 'paste', 'blocked',
    JSON.stringify({ aadhaar: 1 }), 1, 1, 100, null, null, null, 'dev', '0.4.0', null, legacyAt
  );
  old.close();

  const { openStore } = await import('../store.js');
  const store = openStore(path);
  store.insertEvents([
    makeEvent({
      ts: new Date(Date.now() - 60_000).toISOString(),
      classes: { pan: 2, email: 1 },
      strongClasses: { pan: 1, email: 1 },
    }),
    // The submission column migrates the same way: a post-migration insert
    // carries it and reads it back.
    makeEvent({
      eventId: 'migrated-sub',
      ts: new Date(Date.now() - 30_000).toISOString(),
      type: 'upload',
      classes: {},
      totalIdentifiers: 0,
      submissionId: '44444444-4444-4444-8444-444444444444',
    }),
  ]);
  const stats = store.stats(7);
  assert.deepEqual(stats.byClass, [
    { klass: 'aadhaar', events: 1, strong: 1 },
    { klass: 'email', events: 1, strong: 1 },
    { klass: 'pan', events: 1, strong: 1 },
  ]);
  const listed = store.listEvents({});
  assert.equal(listed.find((e) => e.eventId === 'legacy-1').strongClasses, undefined, 'legacy rows carry no split');
  assert.equal(listed.find((e) => e.eventId === 'migrated-sub').submissionId, '44444444-4444-4444-8444-444444444444', 'the submission column migrated too');
  store.close();
  // The (device_id, submission_id) index exists after the migration.
  const reopened = new DatabaseSync(path);
  assert.ok(
    reopened.prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_events_submission'`).get(),
    'the submission index is created on migrated stores'
  );
  reopened.close();
});

// ---- 1c-11: per-key rate limits (the Rust collector's design, upstream) --

test('the rate limiter counts events per key; rejections consume nothing', () => {
  const rl = createRateLimiter();
  // Half the budget is spent.
  assert.equal(rl.allow('k', RATE_EVENTS / 2), true);
  // A too-big batch is rejected and consumes nothing: the window is not
  // poisoned for the next legitimate flush (the add-then-check limiter
  // would be).
  assert.equal(rl.allow('k', RATE_EVENTS), false);
  assert.equal(rl.allow('k', RATE_EVENTS / 2), true); // budget now exactly full
  assert.equal(rl.allow('k', 1), false); // the next event waits for the window
  // Retry-After is a sane ceiling for the remaining window.
  const retry = rl.retryAfter('k');
  assert.ok(retry >= 1 && retry <= RATE_WINDOW_MS / 1000, `retryAfter=${retry}`);
  // A different key is unaffected.
  assert.equal(rl.allow('other', RATE_EVENTS), true);
});

test('rate limiting rejects the batch that crosses the window with a 429 + Retry-After', async () => {
  // The shipped default is fleet-sized (20k/min) and one batch is capped
  // at 500 events, so the arithmetic is driven by an injected small cap —
  // the same code path the default runs.
  const { server, base } = await start({ adminToken: 'adm', rateEvents: 30 });
  try {
    const full = [];
    for (let i = 0; i < 30; i++) full.push(makeEvent({ eventId: `rl-full-${i}` }));
    const first = await post(base, '/events', envelope(full));
    assert.equal((await first.json()).accepted, 30);

    // The next event waits for the window: 429, Retry-After set, nothing
    // stored (the window holds exactly the first batch).
    const second = await post(base, '/events', envelope([makeEvent({ eventId: 'rl-next' })]));
    assert.equal(second.status, 429);
    const retry = second.headers.get('retry-after');
    assert.ok(retry !== null && /^\d+$/.test(retry) && Number(retry) >= 1, `retry-after=${retry}`);
    const body = await second.json();
    assert.match(body.error, /rate limited: max 30 events per key per minute/);
    // The rejected event must not have been written: the store holds only
    // the first batch's ids.
    const listed = await (await get(base, '/api/events')).json();
    assert.ok(Array.isArray(listed) && !listed.some((e) => e.eventId === 'rl-next'), 'the rejected event is not stored');
  } finally {
    await stop(server);
  }
});

test('the rate cap is configurable per deployment', () => {
  // SAM_RATE_EVENTS / opts.rateEvents scale the fleet-sized default.
  const rl = createRateLimiter(5);
  assert.equal(rl.allow('k', 5), true, 'a full small window is admitted');
  assert.equal(rl.allow('k', 1), false, 'the next event waits');
  assert.equal(rl.allow('other', 5), true, 'per key');
});

test('Retry-After is exposed cross-origin (the extension has no host permissions)', async () => {
  const { server, base } = await start({ adminToken: 'adm', rateEvents: 1 });
  try {
    await post(base, '/events', envelope([makeEvent()]));
    const second = await post(base, '/events', envelope([makeEvent()]));
    assert.equal(second.status, 429);
    assert.match(second.headers.get('access-control-expose-headers'), /retry-after/);
    const preflight = await fetch(base + '/events', { method: 'OPTIONS' });
    assert.match(preflight.headers.get('access-control-expose-headers'), /retry-after/);
  } finally {
    await stop(server);
  }
});

test('the rate key is the presented token, not the configured one', () => {
  // Rotation: a device still on the previous token has its own bucket —
  // and the digest, not the raw token, is the key (logs must not leak it).
  assert.equal(rateKey(''), 'open');
  assert.notEqual(rateKey('secret-token'), 'secret-token');
  assert.equal(rateKey('a'), rateKey('a'));
  assert.notEqual(rateKey('a'), rateKey('b'));
});

test('server timeouts are explicit, not node defaults', async () => {
  const { server } = await start();
  try {
    // 1c-11: a service whose requests are <=1 MiB posts should not inherit
    // node's 5-minute request timeout.
    assert.equal(server.requestTimeout, 30_000);
    assert.equal(server.headersTimeout, 10_000);
    assert.equal(server.keepAliveTimeout, 5_000);
  } finally {
    await stop(server);
  }
});

// --- enrollment and fleet (docs/ENROLLMENT.md in the agent repo) -----------

const SHARED = 'shared-ingest-token-0123456789';
const bearer = (t) => ({ authorization: `Bearer ${t}` });

async function mintInvite(base, body = {}) {
  const res = await post(base, '/api/enrollment-tokens', body, ADMIN);
  assert.equal(res.status, 200);
  return res.json();
}

async function enroll(base, inviteToken, overrides = {}) {
  return post(base, '/enroll', {
    schemaVersion: 1,
    platform: 'browser',
    deviceId: 'profile-1',
    agentVersion: '0.6.1',
    ...overrides,
  }, bearer(inviteToken));
}

test('an enrollment token is exchanged for a device credential that ingests events', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base, { note: 'pilot', ttlDays: 30 });
    assert.match(invite.token, /^saie_/, 'the plaintext invitation is shown once');

    const res = await enroll(base, invite.token);
    assert.equal(res.status, 200);
    const { credential } = await res.json();
    assert.match(credential, /^said_/);

    const ev = await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(credential));
    assert.equal(ev.status, 200);
    assert.equal((await ev.json()).accepted, 1, 'the device credential is an ingest bearer');

    const shared = await post(base, '/events', envelope([makeEvent()]), bearer(SHARED));
    assert.equal(shared.status, 200, 'the shared token keeps working alongside');

    // An invitation is not a badge.
    const wrong = await post(base, '/events', envelope([makeEvent()]), bearer(invite.token));
    assert.equal(wrong.status, 401);

    const devices = await (await get(base, '/api/devices')).json();
    assert.equal(devices.length, 1);
    assert.equal(devices[0].deviceId, 'profile-1');
    assert.equal(devices[0].revokedAt, null);
    assert.ok(devices[0].lastSeenAt, 'enrollment stamps last_seen');
    assert.equal('credentialHash' in devices[0], false, 'never credential material');
  } finally {
    await stop(server);
  }
});

test('a revoked device is refused at enroll until an administrator allows it back', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base, { maxUses: 5 });
    const first = await (await enroll(base, invite.token)).json();
    const [device] = await (await get(base, '/api/devices')).json();

    assert.equal((await post(base, `/api/devices/${device.id}/revoke`, {}, ADMIN)).status, 200);
    const afterRevoke = await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(first.credential));
    assert.equal(afterRevoke.status, 401, 'a revoked credential never authenticates');
    // Revoking the device also revokes the invitation that enrolled it
    // (2026-12-26 review §2): a copy of the invitation must not mint a
    // credential for a NEW device id, and cannot re-open this one either.
    assert.equal((await enroll(base, invite.token)).status, 401,
      'the revoked device’s invitation is revoked with it');
    assert.equal((await enroll(base, invite.token, { deviceId: 'profile-2' })).status, 401,
      'the cascade protects new device ids too');
    // With a still-valid invitation (one minted before the revocation),
    // the revoked device itself is refused with 403 until an administrator
    // allows it back.
    const other = await mintInvite(base, { maxUses: 5 });
    assert.equal((await enroll(base, other.token)).status, 403,
      'a revoked device cannot silently re-enroll');

    assert.equal((await post(base, `/api/devices/${device.id}/allow-reenrollment`, {}, ADMIN)).status, 200);
    // The original invitation died with the revocation, so the
    // administrator mints a fresh one to re-open the device.
    const fresh = await mintInvite(base, { maxUses: 5 });
    const again = await enroll(base, fresh.token);
    assert.equal(again.status, 200);
    const second = await again.json();
    assert.notEqual(second.credential, first.credential);
    assert.equal((await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(first.credential))).status, 401);
    assert.equal((await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(second.credential))).status, 200);

    const devices = await (await get(base, '/api/devices')).json();
    assert.equal(devices.length, 1, 're-enrollment keeps the device row');
    assert.equal(devices[0].id, device.id);
    assert.equal(devices[0].revokedAt, null);
  } finally {
    await stop(server);
  }
});

test('re-enrolling replaces the credential in place: the old one stops working', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base, { maxUses: 5 });
    const a = await (await enroll(base, invite.token)).json();
    const [device] = await (await get(base, '/api/devices')).json();
    // Replacing a credential requires the CURRENT credential (2026-12-26
    // review §2): the invitation plus a known deviceId must not be enough
    // to cut the real browser off.
    assert.equal((await enroll(base, invite.token)).status, 403,
      'no proof, no replacement');
    assert.equal((await enroll(base, invite.token, { credential: 'said_wrong' })).status, 403,
      'a wrong credential is not proof');
    const b = await (await enroll(base, invite.token, { credential: a.credential })).json();
    assert.notEqual(a.credential, b.credential);

    assert.equal((await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(a.credential))).status, 401);
    assert.equal((await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(b.credential))).status, 200);
    const devices = await (await get(base, '/api/devices')).json();
    assert.equal(devices.length, 1);
    assert.equal(devices[0].id, device.id);
  } finally {
    await stop(server);
  }
});

test('an enrollment invitation is single-use by default and its limit is visible in the listing', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base, { note: 'one-shot' });
    assert.equal(invite.maxUses, 1, 'single-use is the default');
    assert.equal((await enroll(base, invite.token)).status, 200);
    assert.equal((await enroll(base, invite.token, { deviceId: 'profile-2' })).status, 401,
      'a spent invitation enrolls nothing');
    const list = await (await get(base, '/api/enrollment-tokens')).json();
    assert.equal(list[0].uses, 1);
    assert.equal(list[0].maxUses, 1);
    assert.equal(list[0].exhausted, true, 'the listing shows the invitation is spent');
  } finally {
    await stop(server);
  }
});

test('a device credential cannot report for another device', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base);
    const { credential } = await (await enroll(base, invite.token)).json();
    const res = await post(base, '/events', envelope([makeEvent({ deviceId: 'somebody-else' })]), bearer(credential));
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.accepted, 0);
    assert.equal(body.invalid, 1);
    assert.match(body.errors[0].error, /deviceId does not match/);
  } finally {
    await stop(server);
  }
});

test('enrollment tokens: mint needs admin, listing hides material, revoke refuses enroll', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const noAuth = await post(base, '/api/enrollment-tokens', {});
    assert.equal(noAuth.status, 401, 'minting is an admin write');

    const invite = await mintInvite(base, { note: 'n1' });
    const list = await (await get(base, '/api/enrollment-tokens')).json();
    assert.equal(list.length, 1);
    assert.equal(list[0].id, invite.id);
    assert.equal(list[0].note, 'n1');
    assert.equal('token' in list[0] || 'tokenHash' in list[0], false, 'never token material');

    assert.equal((await post(base, `/api/enrollment-tokens/${invite.id}/revoke`, {}, ADMIN)).status, 200);
    assert.equal((await enroll(base, invite.token)).status, 401, 'a revoked invitation enrolls nothing');
  } finally {
    await stop(server);
  }
});

// --- governance decisions --------------------------------------------------

const decision = (overrides = {}) => ({
  subject: { kind: 'class', key: 'pan' },
  status: 'approved',
  owner: 'Security',
  reviewDue: '2030-01-01',
  reason: 'Expected business PANs',
  decidedBy: 'priya',
  ...overrides,
});

test('an approval requires a review date and reports expiry without rewriting the record', async () => {
  const { server, base } = await start();
  try {
    const missing = await post(base, '/api/decisions', decision({ reviewDue: null }), ADMIN);
    assert.equal(missing.status, 400, 'no approval without an expiry');
    assert.match((await missing.json()).error, /reviewDue is required/);

    const created = await post(base, '/api/decisions', decision({ reviewDue: '2020-01-01' }), ADMIN);
    assert.equal(created.status, 200);
    const row = await created.json();
    assert.equal(row.status, 'reviewing', 'an expired approval reports as reviewing');
    assert.equal(row.storedStatus, 'approved', 'the stored decision is shown alongside');
    assert.equal(row.expired, true);
    assert.ok(row.expiredDays > 0);

    const stored = await (await get(base, `/api/decisions/${row.id}`)).json();
    assert.equal(stored.storedStatus, 'approved', 'reading does not rewrite history');

    const reviewing = await (await get(base, '/api/decisions?status=reviewing')).json();
    assert.equal(reviewing.length, 1);
    const approved = await (await get(base, '/api/decisions?status=approved')).json();
    assert.equal(approved.length, 0, 'filtering is on the effective status');
    assert.equal((await get(base, '/api/decisions?status=bogus')).status, 400);

    const updated = await (await post(base, `/api/decisions/${row.id}`, { status: 'not_approved', reviewDue: null, decidedBy: 'aman' }, ADMIN)).json();
    assert.equal(updated.status, 'not_approved');
    assert.equal(updated.decidedBy, 'aman');
    assert.equal(updated.expired, false);
    assert.equal(updated.createdAt, row.createdAt, 'the record keeps its origin');
  } finally {
    await stop(server);
  }
});

test('governance decisions are admin-only writes and reads', async () => {
  const { server, base } = await start();
  try {
    assert.equal((await post(base, '/api/decisions', decision())).status, 401);
    assert.equal((await fetch(base + '/api/decisions')).status, 401);
    assert.equal((await post(base, '/api/decisions', decision(), ADMIN)).status, 200);
    assert.equal((await get(base, '/api/decisions')).status, 200);
  } finally {
    await stop(server);
  }
});

test('a JSON null admin body is answered, not left hanging', async () => {
  const { server, base } = await start();
  try {
    // null is valid JSON, so it is a successful read with an empty body:
    // enrollment-tokens mints with defaults; a decision fails validation.
    assert.equal((await post(base, '/api/enrollment-tokens', 'null', ADMIN)).status, 200);
    const d = await post(base, '/api/decisions', 'null', ADMIN);
    assert.equal(d.status, 400);
    assert.match((await d.json()).error, /status must be one of/);
  } finally {
    await stop(server);
  }
});

// --- heartbeat (optional envelope field) -----------------------------------

test('a heartbeat batch is a no-op for events and records liveness', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', {
      schemaVersion: 1,
      events: [],
      heartbeat: { deviceId: 'dev-9', agentVersion: '0.6.1', ts: new Date().toISOString() },
    });
    assert.equal(res.status, 200, 'an old-style empty batch with an unknown field is still accepted');
    const body = await res.json();
    assert.equal(body.accepted, 0);
    assert.equal(body.invalid, 0, 'a heartbeat is not an event');

    assert.equal((await (await get(base, '/api/events')).json()).length, 0, 'nothing stored as an event');
    const hb = await (await get(base, '/api/heartbeats')).json();
    assert.equal(hb.length, 1);
    assert.equal(hb[0].deviceId, 'dev-9');
    assert.equal(hb[0].agentVersion, '0.6.1');
    assert.ok(hb[0].lastSeenAt);
    assert.equal(hb[0].firstSeenAt, hb[0].lastSeenAt);

    // A second ping refreshes last_seen without a second row.
    await post(base, '/events', { events: [], heartbeat: { deviceId: 'dev-9' } });
    assert.equal((await (await get(base, '/api/heartbeats')).json()).length, 1);
  } finally {
    await stop(server);
  }
});

test('a malformed heartbeat never rejects the batch, and a bare empty batch is a no-op', async () => {
  const { server, base } = await start();
  try {
    const res = await post(base, '/events', {
      schemaVersion: 1,
      events: [makeEvent()],
      heartbeat: { deviceId: 42 },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.accepted, 1, 'the events are unaffected');
    assert.equal(body.invalid, 0);
    assert.equal((await (await get(base, '/api/heartbeats')).json()).length, 0, 'the bad ping is ignored, not stored');

    const empty = await post(base, '/events', { schemaVersion: 1, events: [] });
    assert.equal(empty.status, 200);
    assert.equal((await empty.json()).accepted, 0);
  } finally {
    await stop(server);
  }
});

test('an enrolled device credential cannot record a heartbeat for another device', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base);
    const { credential } = await (await enroll(base, invite.token)).json();

    // A heartbeat claiming another device is ignored, not recorded.
    const spoof = await post(base, '/events', {
      schemaVersion: 1,
      events: [],
      heartbeat: { deviceId: 'somebody-else', agentVersion: '9.9.9' },
    }, bearer(credential));
    assert.equal(spoof.status, 200);
    assert.equal((await spoof.json()).invalid, 0, 'a rejected heartbeat is not an event');
    assert.equal((await (await get(base, '/api/heartbeats')).json()).length, 0,
      'the spoofed heartbeat is ignored');

    // The device's own heartbeat is recorded normally.
    const own = await post(base, '/events', {
      schemaVersion: 1,
      events: [],
      heartbeat: { deviceId: 'profile-1', agentVersion: '0.6.1' },
    }, bearer(credential));
    assert.equal(own.status, 200);
    const hbs = await (await get(base, '/api/heartbeats')).json();
    assert.equal(hbs.length, 1);
    assert.equal(hbs[0].deviceId, 'profile-1');

    // Shared-token reporters are not individually authenticated; their
    // heartbeat behaviour is unchanged.
    const shared = await post(base, '/events', {
      schemaVersion: 1,
      events: [],
      heartbeat: { deviceId: 'shared-device' },
    }, bearer(SHARED));
    assert.equal(shared.status, 200);
    assert.equal((await (await get(base, '/api/heartbeats')).json()).length, 2);
  } finally {
    await stop(server);
  }
});

// NEW-18 (fixed in lockstep with the Rust collector's summarize): summary
// windows measure received_at — the collector's arrival clock, the same
// one retention sweeps — never the reporter-supplied ts. A device with a
// stale clock keeps reporting events that retention (correctly) keeps but
// that ts windows would hide from every dashboard; the inverse row shows
// the summary agreeing with retention about what is too old.
test('summary windows measure received_at, not the reporter clock (NEW-18)', async () => {
  const path = `${process.env.TMPDIR || '/tmp'}/sr-new18-${randomUUID()}.db`;
  const { server, base } = await start({ dbPath: path });
  try {
    const DAY = 24 * 60 * 60 * 1000;
    const now = Date.now();
    // Stale reporter clock: the event claims to be 40 days old but arrives
    // now. received_at is collector-set, never from the payload.
    const stale = makeEvent({
      eventId: randomUUID(),
      site: 'stale-clock.test',
      ts: new Date(now - 40 * DAY).toISOString(),
    });
    // The inverse: a fresh ts, but the row arrived 40 days ago (rewritten
    // directly below — the store stamps arrival itself, so the test needs
    // a direct write to make arrival older than the window).
    const ancient = makeEvent({ eventId: randomUUID(), site: 'ancient-arrival.test' });
    const res = await post(base, '/events', envelope([stale, ancient]));
    assert.equal(res.status, 200);
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(path);
    db.prepare('UPDATE events SET received_at = ? WHERE event_id = ?')
      .run(new Date(now - 40 * DAY).toISOString(), ancient.eventId);
    db.close();

    const stats = await (await get(base, '/api/stats?days=1')).json();
    assert.equal(stats.totals.events, 1, 'the stale-clock event counts — it arrived inside the window');
    assert.equal(stats.bySite.find((s) => s.site === 'stale-clock.test')?.events, 1);
    assert.equal(
      stats.bySite.find((s) => s.site === 'ancient-arrival.test'),
      undefined,
      'an ancient arrival is outside every summary window, like retention'
    );
    // Display stays on the reporter clock (lockstep with the Rust
    // collector's last_ts): the byDay bucket is the day the event claims
    // to have happened, even when that day label sits outside the window.
    assert.ok(
      stats.byDay.some((d) => d.day === stale.ts.slice(0, 10) && d.events === 1),
      'byDay buckets by the event\u2019s own ts'
    );

    // The OCSF feed applies the same collector clock to its days window.
    const findings = await (await get(base, '/api/ocsf?days=1')).json();
    assert.ok(Array.isArray(findings) && findings.length === 1, 'only the recent arrival is in the feed');
    assert.equal(findings[0].finding_info.uid, stale.eventId);
  } finally {
    await stop(server);
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(path + suffix, { force: true });
  }
});

// --- 2026-12-26 review fixes -------------------------------------------------

test('the shared token cannot claim an enrolled device’s deviceId (review §3)', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base);
    const { credential } = await (await enroll(base, invite.token)).json();

    // The device's own credential reports for it — normal.
    const own = await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(credential));
    assert.equal((await own.json()).accepted, 1);

    // The shared token is not that device: claiming its id is impersonation.
    const spoof = await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(SHARED));
    assert.equal(spoof.status, 200);
    const body = await spoof.json();
    assert.equal(body.accepted, 0);
    assert.equal(body.invalid, 1);
    assert.match(body.errors[0].error, /enrolled device/);

    // A revoked device id is equally protected — its id is still known.
    const [device] = await (await get(base, '/api/devices')).json();
    await post(base, `/api/devices/${device.id}/revoke`, {}, ADMIN);
    const revokedSpoof = await post(base, '/events', envelope([makeEvent({ deviceId: 'profile-1' })]), bearer(SHARED));
    assert.equal((await revokedSpoof.json()).accepted, 0, 'a revoked device id cannot be claimed via the shared token either');

    // The impersonation guard extends to liveness pings.
    const ping = await post(base, '/events', { events: [], heartbeat: { deviceId: 'profile-1' } }, bearer(SHARED));
    assert.equal(ping.status, 200);
    const hbs = await (await get(base, '/api/heartbeats')).json();
    assert.equal(hbs.length, 0, 'a shared-token ping for an enrolled device is ignored');

    // An unenrolled device id keeps working via the shared token.
    const fresh = await post(base, '/events', envelope([makeEvent({ deviceId: 'not-enrolled' })]), bearer(SHARED));
    assert.equal((await fresh.json()).accepted, 1);
  } finally {
    await stop(server);
  }
});

test('a credentialed batch without a deviceId is stamped with the enrolled device (review §6)', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base);
    const { credential } = await (await enroll(base, invite.token)).json();
    const ev = makeEvent();
    delete ev.deviceId;
    const res = await post(base, '/events', envelope([ev]), bearer(credential));
    assert.equal((await res.json()).accepted, 1);
    const rows = await (await get(base, '/api/events')).json();
    assert.equal(rows[0].deviceId, 'profile-1', 'the event is that device’s, not an anonymous one');
  } finally {
    await stop(server);
  }
});

test('rejected events consume rate-limit budget (review §1)', async () => {
  const { server, base } = await start({ rateEvents: 5 });
  try {
    // Five invalid events spend the window exactly as five valid ones would.
    const bad = Array.from({ length: 5 }, (_, i) => makeEvent({ eventId: `bad-${i}`, type: 'nope' }));
    const first = await post(base, '/events', envelope(bad));
    assert.equal(first.status, 200);
    assert.equal((await first.json()).invalid, 5);

    const next = await post(base, '/events', envelope([makeEvent()]));
    assert.equal(next.status, 429, 'invalid events are charged, not free');
  } finally {
    await stop(server);
  }
});

test('in open-ingest mode the rate bucket is shared, whatever bearer a client invents (review, Low)', async () => {
  const { server, base } = await start({ rateEvents: 2 });
  try {
    const first = await post(base, '/events', envelope([makeEvent(), makeEvent()]), bearer('invented-1'));
    assert.equal((await first.json()).accepted, 2);
    const second = await post(base, '/events', envelope([makeEvent()]), bearer('invented-2'));
    assert.equal(second.status, 429, 'a new bearer value must not mint a new budget');
    const bare = await post(base, '/events', envelope([makeEvent()]));
    assert.equal(bare.status, 429, 'the bare (no-auth) bucket is the same one');
  } finally {
    await stop(server);
  }
});

test('an object ts and a null enrollment body answer validation errors, not 500 (review, Low)', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    // {"toString": 1} throws inside new Date() without the type guard.
    const weird = await post(base, '/events', envelope([makeEvent({ ts: { toString: 1, valueOf: 1 } })]), bearer(SHARED));
    assert.equal(weird.status, 200);
    const body = await weird.json();
    assert.equal(body.invalid, 1, 'the event is rejected, not a server error');
    assert.match(body.errors[0].error, /ts:/);

    const invite = await mintInvite(base);
    const nullBody = await post(base, '/enroll', 'null', bearer(invite.token));
    assert.equal(nullBody.status, 400, 'a null enrollment body is a 400');
  } finally {
    await stop(server);
  }
});

test('reviewDue must be a real calendar date (review, Low)', async () => {
  const { server, base } = await start();
  try {
    // Date.parse('2026-02-31') is lenient (March 3rd) — the old check passed it.
    const res = await post(base, '/api/decisions', decision({ reviewDue: '2026-02-31' }), ADMIN);
    assert.equal(res.status, 400);
    assert.match((await res.json()).error, /real calendar date/);
    assert.equal((await post(base, '/api/decisions', decision({ reviewDue: '2026-02-28' }), ADMIN)).status, 200);
  } finally {
    await stop(server);
  }
});

test('/enroll applies the event contract’s 128-char deviceId cap (review, Low)', async () => {
  const { server, base } = await start({ token: SHARED, adminToken: 'adm' });
  try {
    const invite = await mintInvite(base);
    const long = await enroll(base, invite.token, { deviceId: 'd'.repeat(129) });
    assert.equal(long.status, 400, 'a deviceId that every event would reject cannot enroll');
    assert.equal((await (await get(base, '/api/enrollment-tokens')).json())[0].uses, 0, 'the failed attempt spends nothing');
    const ok = await enroll(base, invite.token, { deviceId: 'd'.repeat(128) });
    assert.equal(ok.status, 200, 'the cap is inclusive');
  } finally {
    await stop(server);
  }
});

test('capped exports advertise x-results-capped (review, Low)', async () => {
  const { server, base } = await start();
  try {
    await post(base, '/events', envelope(
      Array.from({ length: 3 }, (_, i) => makeEvent({ eventId: `cap-${i}` }))
    ));
    const events = await get(base, '/api/events?limit=2');
    assert.equal(events.headers.get('x-results-capped'), 'true', 'a full page may not be everything');
    const uncapped = await get(base, '/api/events?limit=5');
    assert.equal(uncapped.headers.get('x-results-capped'), null, 'a short page is the whole store');
  } finally {
    await stop(server);
  }
});

test('decision updates save the subject and every revision lands in history (review §4, §5)', async () => {
  const { server, base } = await start();
  try {
    const created = await post(base, '/api/decisions', decision(), ADMIN);
    const row = await created.json();

    // The API used to answer with the new subject while the store kept the
    // old one (replaceDecision never touched the subject columns).
    const updated = await post(base, `/api/decisions/${row.id}`, {
      subject: { kind: 'site', key: 'chatgpt.com' },
      status: 'not_approved',
    }, ADMIN);
    assert.equal(updated.status, 200);
    assert.equal((await updated.json()).subject.key, 'chatgpt.com');
    const stored = await (await get(base, `/api/decisions/${row.id}`)).json();
    assert.deepEqual(stored.subject, { kind: 'site', key: 'chatgpt.com' }, 'the subject change is saved');

    await post(base, `/api/decisions/${row.id}`, { status: 'reviewing' }, ADMIN);

    const history = await (await get(base, `/api/decisions/${row.id}/history`)).json();
    assert.equal(history.length, 3, 'creation + both revisions are on the trail');
    assert.deepEqual(history[0].subject, { kind: 'class', key: 'pan' });
    assert.equal(history[1].status, 'not_approved', 'the middle revision is preserved');
    assert.equal(history[2].status, 'reviewing');
    assert.equal(await (await get(base, `/api/decisions/unknown/history`)).status, 404);
  } finally {
    await stop(server);
  }
});

test('heartbeats age out of the store with the same retention window (review §1)', async () => {
  const path = `${process.env.TMPDIR || '/tmp'}/sr-hb-${randomUUID()}.db`;
  const { server, base } = await start({ dbPath: path, maxDays: 1 });
  try {
    await post(base, '/events', { events: [], heartbeat: { deviceId: 'gone' } });
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(path);
    db.prepare('UPDATE heartbeats SET last_seen_at = ?')
      .run(new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString());
    db.close();
    server.sweepRetentionNow();
    assert.equal((await (await get(base, '/api/heartbeats')).json()).length, 0,
      'a heartbeat not seen within the window is pruned');
  } finally {
    await stop(server);
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(path + suffix, { force: true });
  }
});

test('webhook failures are logged and Teams receives an Adaptive Card (review §8, §9)', async () => {
  const calls = [];
  const logs = [];
  const { server, base } = await start({
    fetchImpl: async (url, opts) => {
      calls.push({ url, opts });
      return { ok: false, status: 500 };
    },
    log: (...parts) => logs.push(parts.join(' ')),
    slackUrl: 'http://slack.example/hook',
    teamsUrl: 'http://teams.example/hook',
  });
  try {
    await post(base, '/events', envelope([makeEvent({ action: 'blocked' })]));
    // Fire-and-forget: give the promises a tick.
    await new Promise((r) => setImmediate(r));
    assert.equal(calls.length, 2);
    const teams = calls.find((c) => new URL(c.url).host === 'teams.example');
    const card = JSON.parse(teams.opts.body);
    assert.equal(card.type, 'message');
    assert.match(card.attachments[0].contentType, /adaptive/i, 'Teams gets an Adaptive Card (Workflows, not O365 connectors)');
    assert.match(card.attachments[0].content.body[0].text, /1 blocked event/);
    const slack = calls.find((c) => new URL(c.url).host === 'slack.example');
    assert.match(JSON.parse(slack.opts.body).text, /1 blocked event/, 'Slack keeps the plain text body');
    assert.ok(
      logs.some((l) => /webhook alert failed: teams → HTTP 500/.test(l)) &&
      logs.some((l) => /webhook alert failed: slack → HTTP 500/.test(l)),
      `failures must be logged, got: ${JSON.stringify(logs)}`
    );
  } finally {
    await stop(server);
  }
});
