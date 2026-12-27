/*
 * Shadow AI Monitor collector — HTTP service.
 *
 * The smallest thing that makes the extension's metadata events actionable:
 * one ingest endpoint, a few aggregate/read endpoints, a dashboard. Node's
 * built-in http and sqlite modules only — no runtime dependencies — because
 * this is meant to be auditable in one sitting and deployable air-gapped.
 *
 * Concurrency model: one Node process, one SQLite database, synchronous
 * queries. At small-firm scale (tens of browsers, minute-scale batches) that
 * is comfortably fast and removes every locking question. If this ever needs
 * to scale horizontally, the answer is a real queue + warehouse, not clever
 * hacks here.
 */

import http from 'node:http';
import fs from 'node:fs/promises';
import { timingSafeEqual, createHash, randomBytes, randomUUID } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { openStore } from './store.js';
import { validateEvent, ACTIONS, EVENT_TYPES } from './validate.js';
import { createRateLimiter, rateKey, RATE_EVENTS } from './ratelimit.js';
import { notifyWebhooks } from './alerts.js';
import { toOcsf } from './ocsf.js';

// Batches are ≤20 events of well under a KB each; 1 MB is a generous ceiling
// that still bounds memory against a hostile client.
const MAX_BODY_BYTES = 1024 * 1024;
// A separate *event-count* cap: 1 MB of tiny events would otherwise admit
// ~100k rows, and a brute-force reporter could hammer the store and the
// dedupe index with garbage. The extension sends 20/batch; 500 leaves 25×
// headroom for future batching while bounding a single request's work.
const MAX_BATCH_EVENTS = 500;
const MAX_ERRORS_REPORTED = 20; // per response; `invalid` counts them all
const MAX_ENROLL_BYTES = 16 * 1024; // enrollment bodies are tiny
const MAX_ADMIN_BYTES = 16 * 1024;
const EVENTS_CAP = 500;
const CSV_CAP = 10000;
const OCSF_CAP = 1000;
const RETENTION_INTERVAL_MS = 6 * 60 * 60 * 1000; // sweep every 6 hours
const DAY = 24 * 60 * 60 * 1000;
const DEFAULT_PORT = 8787;

const PUBLIC_FILES = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/style.css': { file: 'style.css', type: 'text/css; charset=utf-8' },
};

const DEFAULT_PUBLIC_DIR = fileURLToPath(new URL('./public/', import.meta.url));

// The extension runs without host permissions for the collector, so its
// POST (Authorization + content-type headers) triggers a CORS preflight the
// collector must answer, or every report dies in the browser. Browsers send
// no Authorization on the preflight itself, so OPTIONS is answered before
// auth. `*` is safe: the bearer token is the credential, and wildcard ACAO
// is ignored for credentialed requests.
const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type',
  // The extension has no host permissions for the collector, so the
  // browser only exposes whitelisted headers cross-origin: without this,
  // Retry-After on a 429 is invisible to the reporter and the
  // server-requested wait is lost.
  'access-control-expose-headers': 'retry-after, x-next-cursor, x-results-capped',
  'access-control-max-age': '86400',
};

const CSV_COLUMNS = [
  'event_id', 'ts', 'site', 'app', 'type', 'action', 'classes',
  'total_identifiers', 'strong_identifiers', 'bytes', 'scanned_bytes',
  'unscanned_files', 'related_event_id', 'submission_id', 'device_id',
  'agent_version', 'subject', 'received_at',
];

/**
 * Create the collector HTTP server (not yet listening).
 *
 * @param {object} [opts]
 * @param {string}   [opts.token]     bearer token; falls back to SAM_TOKEN. Unset ⇒ the server refuses to start unless open ingest is opted in.
 * @param {boolean}  [opts.allowOpenIngest] explicit opt-in to unauthenticated ingest (development); falls back to SAM_ALLOW_UNAUTHENTICATED_INGEST=true.
 * @param {string}   [opts.dbPath]    SQLite file path or ':memory:'; falls back to SAM_DB.
 * @param {number}   [opts.maxDays]   retention window in days; falls back to SAM_MAX_DAYS (default 180, 0 disables).
 * @param {number}   [opts.rateEvents] ingest rate cap per key per minute; falls back to SAM_RATE_EVENTS (default RATE_EVENTS — fleet-sized, see ratelimit.js).
 * @param {string}   [opts.slackUrl]  falls back to SAM_SLACK_WEBHOOK.
 * @param {string}   [opts.teamsUrl]  falls back to SAM_TEAMS_WEBHOOK.
 * @param {Function} [opts.fetchImpl] injectable fetch for webhook alerts (tests).
 * @param {string}   [opts.publicDir] dashboard assets (tests).
 * @param {Function} [opts.log]       logger (tests silence this).
 */
export function createServer(opts = {}) {
  const token = opt(opts.token, process.env.SAM_TOKEN, '');
  const previousToken = opt(opts.previousToken, process.env.SAM_TOKEN_PREVIOUS, '');
  const adminToken = opt(opts.adminToken, process.env.SAM_ADMIN_TOKEN, '');
  // Open ingest is an explicit contract, never a default. Without a token,
  // anyone who can reach the port can submit (and fabricate) events, so a
  // deployment must say out loud that it wants to run that way.
  const allowOpenIngest =
    opts.allowOpenIngest !== undefined
      ? opts.allowOpenIngest === true
      : process.env.SAM_ALLOW_UNAUTHENTICATED_INGEST === 'true';
  const dbPath = opt(opts.dbPath, process.env.SAM_DB, './collector.db');
  const maxDays = intOr(opt(opts.maxDays, process.env.SAM_MAX_DAYS, 180), 180);
  const slackUrl = opt(opts.slackUrl, process.env.SAM_SLACK_WEBHOOK, '');
  const teamsUrl = opt(opts.teamsUrl, process.env.SAM_TEAMS_WEBHOOK, '');
  const fetchImpl = opts.fetchImpl || ((...a) => fetch(...a));
  const publicDir = opts.publicDir || DEFAULT_PUBLIC_DIR;
  const log = opts.log || ((...a) => console.log('[collector]', ...a));
  // Per-key fixed-window event rate limit (1c-11; the Rust collector's
  // design). Fleet-sized by default and deployment-configurable;
  // injectable so tests can drive exact budget arithmetic.
  const rateEvents = Math.max(1, intOr(opt(opts.rateEvents, process.env.SAM_RATE_EVENTS, RATE_EVENTS), RATE_EVENTS));
  const rateLimiter = opts.rateLimiter || createRateLimiter(rateEvents);

  // Fail closed before touching the database: an accidentally exposed
  // deployment must not come up accepting events from the whole network.
  if (!token && !allowOpenIngest) {
    throw new Error(
      'refusing to start: no ingest token configured. Set SAM_TOKEN, or set ' +
        'SAM_ALLOW_UNAUTHENTICATED_INGEST=true to deliberately run without ' +
        'ingest auth (development only).'
    );
  }

  // The ingest token lives in every employee's browser. If the admin
  // token is the same value, the read APIs are effectively
  // unauthenticated — every employee could read everyone's telemetry —
  // so refuse to start rather than run that way by accident. (These are
  // deployment config values, not request credentials: a plain
  // comparison is correct here.)
  if (adminToken && (adminToken === token || (!!previousToken && adminToken === previousToken))) {
    throw new Error(
      'refusing to start: SAM_ADMIN_TOKEN must differ from the ingest token(s). ' +
        'The ingest token sits in every browser; if it also read the APIs, ' +
        'the read side would be open to everyone holding it.'
    );
  }

  const store = openStore(dbPath);

  if (!token) {
    // Reachable only through the explicit opt-in. One startup warning, not
    // per-request noise — but it must be impossible to miss in the logs.
    log(
      'ingest auth disabled by opt-in (SAM_ALLOW_UNAUTHENTICATED_INGEST=true): ' +
        'any client that can reach this port can submit events — development only'
    );
  } else if (token.length < 16) {
    log('weak ingest token: use a long random secret (rotate via SAM_TOKEN_PREVIOUS)');
  }
  if (!adminToken) {
    // Fail closed: read APIs answer 403 until an admin token is configured,
    // rather than exposing subject emails and device ids to the network.
    log('read APIs disabled: set SAM_ADMIN_TOKEN to serve /api/* and the dashboard data');
  }
  log(`db: ${dbPath}`);

  // --- retention -----------------------------------------------------------
  const sweep = () => {
    try {
      const removed = store.sweepRetention(maxDays);
      if (removed > 0) log(`retention: removed ${removed} event(s) older than ${maxDays}d`);
    } catch (err) {
      log('retention sweep failed:', err?.message || err);
    }
  };
  let retentionTimer = null;
  if (maxDays > 0) {
    sweep(); // a restart must not wait six hours to reclaim old rows
    retentionTimer = setInterval(sweep, RETENTION_INTERVAL_MS);
    // Never hold the process open just for the next sweep.
    retentionTimer.unref();
  } else {
    log('retention disabled (maxDays <= 0)');
  }

  // --- plumbing ------------------------------------------------------------
  function sendJson(res, status, obj, extraHeaders) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      ...CORS_HEADERS,
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'x-content-type-options': 'nosniff',
      ...extraHeaders,
    });
    res.end(body);
  }

  function readBody(req, maxBytes) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let settled = false;
      req.on('data', (chunk) => {
        if (settled) return;
        size += chunk.length;
        if (size > maxBytes) {
          settled = true;
          req.pause(); // stop buffering; the handler decides what to send
          const err = new Error('payload too large');
          err.statusCode = 413;
          reject(err);
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (!settled) {
          settled = true;
          resolve(Buffer.concat(chunks).toString('utf8'));
        }
      });
      req.on('error', (err) => {
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
    });
  }

  // Constant-time compare so a wrong token costs the same as a nearly-right
  // one. Length mismatch short-circuits; that leaks length, not secrets.
  function bearerOf(req) {
    const m = /^bearer\s+(.+)$/i.exec((req.headers.authorization || '').trim());
    return m ? m[1] : null;
  }

  function matches(given, expected) {
    if (!expected) return false;
    const g = Buffer.from(given);
    const e = Buffer.from(expected);
    return g.length === e.length && timingSafeEqual(g, e);
  }

  // How the request authenticated: 'device' (a device credential —
  // authenticates one browser profile), 'shared' (the fleet token), or
  // null. Open ingest counts as shared: nothing individually identifies
  // the reporter.
  function authKind(req) {
    if (!token) return 'shared';
    const given = bearerOf(req);
    if (!given) return null;
    if (matches(given, token) || (!!previousToken && matches(given, previousToken))) return 'shared';
    return deviceFor(req) ? 'device' : null;
  }

  // Only a hash of a token or credential is ever stored or compared. The
  // plaintext is shown once, at mint, and never again.
  function hashSecret(value) {
    return createHash('sha256').update(String(value)).digest('hex');
  }

  // A device credential is a badge: it authenticates one browser profile for
  // ingest and nothing else. A revoked device never authenticates, even with
  // a credential it still holds.
  function deviceFor(req) {
    const given = bearerOf(req);
    if (!given || given.length > 512) return null;
    const row = store.deviceByCredentialHash(hashSecret(given));
    if (!row || row.revoked_at) return null;
    return row;
  }

  // Reads are guarded by a separate admin credential — the ingest token
  // sits in every employee's browser and must not read the dashboard.
  function authorizedAdmin(req) {
    const given = bearerOf(req);
    return !!given && matches(given, adminToken);
  }

  // --- routes --------------------------------------------------------------
  async function handleIngest(req, res) {
    const kind = authKind(req);
    if (!kind) {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    // A batch authenticated by a device credential belongs to that device:
    // its last_seen stays useful without a write per batch, and an event
    // claiming another deviceId is spoofing, not data.
    const device = kind === 'device' ? deviceFor(req) : null;
    if (device) store.touchDevice(device.id, null);

    let raw;
    try {
      raw = await readBody(req, MAX_BODY_BYTES);
    } catch (err) {
      if (err.statusCode === 413) {
        res.writeHead(413, { 'content-type': 'application/json; charset=utf-8', connection: 'close' });
        res.end(JSON.stringify({ error: 'batch exceeds 1 MB' }), () => req.destroy());
        return;
      }
      throw err;
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 400, { error: 'invalid JSON' });
    }

    // The extension posts { schemaVersion, events }; a bare single event is
    // tolerated because hand-rolled reporters (curl, cron scripts) get this
    // wrong constantly and there is no reason to make them read docs.
    let events;
    if (Array.isArray(parsed?.events)) {
      if (rejectedSchema(parsed)) return sendJson(res, 400, { error: 'unsupported schemaVersion' });
      events = parsed.events;
      if (events.length > MAX_BATCH_EVENTS) {
        // 413 like the byte cap: this is a request-shape problem, not a
        // per-event validation problem — there is nothing valid to report.
        store.bumpCounter('rejected_batches');
        return sendJson(res, 413, { error: `batch exceeds ${MAX_BATCH_EVENTS} events` });
      }
    } else if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      if (rejectedSchema(parsed)) return sendJson(res, 400, { error: 'unsupported schemaVersion' });
      events = [parsed];
    } else {
      store.bumpCounter('rejected_batches');
      return sendJson(res, 400, { error: 'expected {schemaVersion, events: [...]} or a single event object' });
    }

    const now = new Date();
    // Optional liveness metadata rides the envelope, never the events array:
    // a collector that does not know the field ignores it (with no events the
    // batch is a normal no-op), and a malformed one is ignored rather than
    // rejecting the batch. Metadata only: device id, version, arrival time.
    const heartbeat =
      parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed.heartbeat : null;
    // A device credential can only heartbeat its own device. Shared-token
    // reporters are not individually authenticated, so they cannot claim a
    // device id that is enrolled — a spoofed liveness ping is exactly the
    // impersonation path (2026-12-26 review §3) — and their ping for an
    // unknown device id is recorded as before.
    let heartbeatOk = null;
    if (heartbeat && typeof heartbeat === 'object' &&
        typeof heartbeat.deviceId === 'string' &&
        heartbeat.deviceId.length >= 1 && heartbeat.deviceId.length <= 128) {
      const claimed = !device || heartbeat.deviceId === device.device_id;
      const notEnrolled = !store.deviceByDeviceId(heartbeat.deviceId);
      if (claimed && (device || notEnrolled)) {
        heartbeatOk = {
          deviceId: heartbeat.deviceId,
          agentVersion:
            typeof heartbeat.agentVersion === 'string' ? heartbeat.agentVersion.slice(0, 64) : null,
          at: now.toISOString(),
        };
      }
    }
    const valid = [];
    const errors = []; // { eventId, error, kind }, capped in the response
    let invalid = 0;
    for (const candidate of events) {
      const v = validateEvent(candidate, now);
      if (!v.ok) {
        invalid += 1;
        // Per-event reason, persisted so the dashboard can show contract
        // drift as it happens. The stored key is a FIXED reason code —
        // the validated field name, never reporter-controlled text
        // (2026-12-26 review §1: a hostile batch must not be able to write
        // attacker-chosen strings into rejection_reasons). The full
        // message still rides the per-batch response to the reporter.
        store.bumpReason(reasonCode(v.errors[0]));
        if (errors.length < MAX_ERRORS_REPORTED) {
          errors.push({ eventId: candidate?.eventId ?? null, error: v.errors.join('; '), kind: 'schema' });
        }
        continue;
      }
      // A credential authenticates one device; it cannot report for another.
      if (device && v.event.deviceId !== undefined && v.event.deviceId !== device.device_id) {
        invalid += 1;
        store.bumpReason(reasonCode('deviceId does not match the enrolled device'));
        if (errors.length < MAX_ERRORS_REPORTED) {
          errors.push({
            eventId: v.event.eventId,
            error: 'deviceId does not match the enrolled device',
            kind: 'schema',
          });
        }
        continue;
      }
      // The shared token is the fleet token: it does not authenticate a
      // device, so an event claiming a device id that is enrolled is
      // impersonation, not data (2026-12-26 review §3) — the enrolled
      // browser reports under its own credential. Revoked devices are
      // equally protected: their id stays known to the store.
      if (!device && v.event.deviceId !== undefined && store.deviceByDeviceId(v.event.deviceId)) {
        invalid += 1;
        store.bumpReason(reasonCode('deviceId belongs to an enrolled device; events for it must use its device credential'));
        if (errors.length < MAX_ERRORS_REPORTED) {
          errors.push({
            eventId: v.event.eventId,
            error: 'deviceId belongs to an enrolled device; events for it must use its device credential',
            kind: 'schema',
          });
        }
        continue;
      }
      // A credentialed batch with no deviceId on the event is still that
      // device's event (2026-12-26 review §6): stamp it, rather than
      // storing fleet events with no device.
      if (device && v.event.deviceId === undefined) v.event.deviceId = device.device_id;
      valid.push(v.event);
    }

    // Rate limit AFTER per-event validation and BEFORE storage. Every
    // event in the batch is charged — valid or invalid — and a recorded
    // heartbeat counts as one event: free rejection writes would let a
    // hostile reporter grow rejection_reasons (and heartbeat rows) without
    // bound (2026-12-26 review §1). The key is the presented token's
    // digest, so a device still on the previous token has its own bucket;
    // open ingest shares one bucket, whatever bearer value a client
    // invents (a per-value bucket would hand out fresh budgets).
    const rateKeyUsed = token ? rateKey(bearerOf(req) || '') : 'open';
    if (!rateLimiter.allow(rateKeyUsed, events.length + (heartbeatOk ? 1 : 0))) {
      store.bumpCounter('rate_limited_batches');
      res.setHeader('retry-after', String(rateLimiter.retryAfter(rateKeyUsed)));
      return sendJson(res, 429, { error: `rate limited: max ${rateEvents} events per key per minute` });
    }

    // Past the limiter: record the ping (it paid one event of budget).
    if (heartbeatOk) {
      store.recordHeartbeat({ deviceId: heartbeatOk.deviceId, agentVersion: heartbeatOk.agentVersion, at: heartbeatOk.at });
      if (device) store.touchDevice(device.id, heartbeatOk.agentVersion, heartbeatOk.at);
    }

    const stored = store.insertEvents(valid);
    // Storage failures (disk full, locked database) are NOT validation
    // rejections: they are retryable, so they must not ride `invalid` —
    // the reporter treats `invalid` as never-retry and would drop events
    // it could have delivered (2026-12-20 review §1-ter follow-up 1).
    // They are counted and reported separately; the Rust collector gives
    // the same condition a 500 (whole-batch transaction), which the
    // reporter retries — same semantics, finer grain here.
    const storageFailed = stored.errors.length;
    if (storageFailed > 0) {
      store.bumpCounter('storage_failures', storageFailed);
      for (const e of stored.errors) {
        // The SQLite message is Node-controlled text, but the stored code is
        // still the fixed field name; the full message rides the response.
        store.bumpReason(reasonCode(e.error));
        if (errors.length < MAX_ERRORS_REPORTED) errors.push({ ...e, kind: 'storage' });
      }
    }
    if (invalid > 0) store.bumpCounter('invalid_events', invalid);

    // Notify before responding so the 200 means "accepted and handed off";
    // notifyWebhooks never throws and the caller does not await it. The
    // results are logged (2026-12-26 review §8): a broken Slack or Teams
    // webhook used to fail silently forever.
    if (stored.acceptedEvents.length > 0) {
      notifyWebhooks({ events: stored.acceptedEvents, fetchImpl, slackUrl, teamsUrl })
        .then((results) => {
          for (const r of results) {
            if (!r.ok) {
              log(`webhook alert failed: ${r.target}` +
                (r.status !== undefined ? ` → HTTP ${r.status}` : '') +
                (r.error ? ` (${r.error})` : ''));
            }
          }
        })
        .catch((err) => log('webhook alert failed:', err?.message || err));
    }

    return sendJson(res, 200, {
      accepted: stored.accepted,
      duplicates: stored.duplicates,
      invalid,
      storageFailed,
      errors: errors.slice(0, MAX_ERRORS_REPORTED),
    });
  }

  function rejectedSchema(obj) {
    return obj.schemaVersion !== undefined && obj.schemaVersion !== 1;
  }

  // The fixed reason code for a rejection: the field the message is about
  // ('classes.email: too long…' → 'classes'), never reporter-controlled
  // text. rejection_reasons is a persisted table, so its keys must come
  // from a closed vocabulary (2026-12-26 review §1); the full message still
  // goes back to the reporter in the per-batch errors.
  function reasonCode(message) {
    const field = String(message).split(':', 1)[0].split('.', 1)[0].trim();
    return field || 'unknown';
  }

  async function readJsonBody(req, maxBytes) {
    const raw = await readBody(req, maxBytes);
    try {
      return JSON.parse(raw);
    } catch {
      const err = new Error('invalid JSON');
      err.statusCode = 400;
      throw err;
    }
  }

  // --- enrollment ----------------------------------------------------------
  // An enrollment token is an invitation; the exchanged credential is the
  // device's badge. Both are bearer secrets, stored only as sha-256 hashes.
  // The contract is docs/ENROLLMENT.md in the agent repo; the agent derives
  // this URL as the event endpoint origin + /enroll.
  async function handleEnroll(req, res) {
    const given = bearerOf(req);
    if (!given) return sendJson(res, 401, { error: 'unauthorized' });
    const invite = store.enrollmentTokenByHash(hashSecret(given));
    if (!invite || invite.revoked_at ||
        (invite.expires_at && Date.parse(invite.expires_at) <= Date.now())) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    // Use limits (2026-12-26 review §2): an invitation that has spent its
    // uses is dead. max_uses 0 = unlimited (legacy invitations created
    // before limits existed).
    if (invite.max_uses > 0 && invite.uses >= invite.max_uses) {
      return sendJson(res, 401, { error: 'enrollment token has no uses left' });
    }
    let body;
    try {
      body = await readJsonBody(req, MAX_ENROLL_BYTES);
    } catch (err) {
      if (err.statusCode === 413) return sendJson(res, 413, { error: 'enrollment body exceeds 16 KB' });
      return sendJson(res, 400, { error: 'invalid JSON' });
    }
    if (!isPlainObject(body)) return sendJson(res, 400, { error: 'expected a JSON object' });
    if (rejectedSchema(body)) return sendJson(res, 400, { error: 'unsupported schemaVersion' });
    const platform = typeof body?.platform === 'string' && /^[a-z][a-z0-9_-]{0,31}$/.test(body.platform)
      ? body.platform
      : null;
    // Same 128-char cap the event contract applies to deviceId (2026-12-26
    // review, Low): a longer id would enroll and then have every one of
    // its events rejected.
    const deviceId = typeof body?.deviceId === 'string' &&
      body.deviceId.length >= 1 && body.deviceId.length <= 128
      ? body.deviceId
      : null;
    if (!platform || !deviceId) {
      return sendJson(res, 400, { error: 'platform and deviceId are required (deviceId at most 128 chars)' });
    }
    const agentVersion = typeof body.agentVersion === 'string' ? body.agentVersion.slice(0, 100) : null;
    // Replacing a credential needs proof of who is replacing it
    // (2026-12-26 review §2): anyone holding the invitation and another
    // device's deviceId could otherwise take that device over and cut its
    // real browser off. Three ways past:
    //   - the body carries the device's CURRENT credential (a lost-credential
    //     re-enroll cannot, and needs the administrator path instead),
    //   - the device is revoked and an administrator allowed re-enrollment
    //     (the flag is consumed by the next successful enroll), or
    //   - the device does not exist yet (first enrollment).
    const existing = store.deviceByDeviceId(deviceId);
    const needsProof = existing && !existing.revoked_at && !existing.reenroll_allowed;
    if (needsProof) {
      const presented = typeof body.credential === 'string' ? body.credential : '';
      if (!presented || hashSecret(presented) !== existing.credential_hash) {
        return sendJson(res, 403, {
          error: 'this device is already enrolled; re-enrollment requires its current credential or an administrator',
        });
      }
    }
    // The plaintext credential exists only in this response; the store keeps
    // its hash.
    const credential = `said_${randomBytes(32).toString('base64url')}`;
    const result = store.enrollDevice({
      platform,
      deviceId,
      credentialHash: hashSecret(credential),
      enrollmentTokenId: invite.id,
      agentVersion,
      now: new Date().toISOString(),
    });
    if (result.refused) {
      // The invitation is valid; the device was cut off on purpose. Only an
      // administrator can allow it back.
      return sendJson(res, 403, { error: 'device revoked; an administrator must allow re-enrollment' });
    }
    store.recordEnrollmentUse(invite.id);
    log(`device ${result.reenrolled ? 're-enrolled' : 'enrolled'}: ${result.device.id} (${platform})`);
    return sendJson(res, 200, { schemaVersion: 1, credential });
  }

  const DECISION_STATUSES = ['approved', 'not_approved', 'reviewing'];
  const SUBJECT_KINDS = ['tool', 'site', 'class', 'event'];

  // An approval past its review date reports as reviewing, "was approved".
  // The stored record is never rewritten: a clock ticking over is not a
  // decision, and the history has to keep saying what a human decided.
  function effectiveDecision(d) {
    const today = new Date().toISOString().slice(0, 10);
    if (d.status === 'approved' && d.reviewDue && d.reviewDue < today) {
      const days = Math.floor((Date.parse(today) - Date.parse(d.reviewDue)) / DAY);
      return { ...d, storedStatus: 'approved', status: 'reviewing', expired: true, expiredDays: days };
    }
    return { ...d, storedStatus: d.status, expired: false };
  }

  // Validate one decision body, merged over an existing record on update.
  // Returns { error } or { record }.
  function decisionFrom(body, existing) {
    const src = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const pick = (k, fallback) => (src[k] !== undefined ? src[k] : fallback);
    const status = pick('status', existing?.status);
    if (!DECISION_STATUSES.includes(status)) {
      return { error: `status must be one of ${DECISION_STATUSES.join(', ')}` };
    }
    const subject = pick('subject', existing?.subject);
    const kind = subject && SUBJECT_KINDS.includes(subject.kind) ? subject.kind : null;
    const key = subject && typeof subject.key === 'string' ? subject.key.trim() : '';
    if (!kind || !key || key.length > 200) {
      return { error: 'subject must be {kind: tool|site|class|event, key: 1-200 chars}' };
    }
    const reviewDue = pick('reviewDue', existing?.reviewDue ?? null);
    if (reviewDue !== null && reviewDue !== '') {
      if (typeof reviewDue !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(reviewDue)) {
        return { error: 'reviewDue must be YYYY-MM-DD' };
      }
      // A real calendar date, not merely a parseable one: '2026-02-31'
      // parses (leniently) to March 3rd, which would silently move the
      // review deadline (2026-12-26 review, Low).
      const [y, m, d] = reviewDue.split('-').map(Number);
      const asUtc = new Date(Date.UTC(y, m - 1, d));
      if (asUtc.getUTCFullYear() !== y || asUtc.getUTCMonth() !== m - 1 || asUtc.getUTCDate() !== d) {
        return { error: 'reviewDue must be a real calendar date (YYYY-MM-DD)' };
      }
    }
    if (status === 'approved' && !reviewDue) {
      return { error: 'reviewDue is required on an approved decision' };
    }
    const text = (k, max) => {
      const v = pick(k, existing?.[k] ?? null);
      if (v === null || v === undefined) return null;
      if (typeof v !== 'string') return undefined;
      return v.slice(0, max);
    };
    const owner = text('owner', 200);
    const reason = text('reason', 2000);
    const policyRef = text('policyRef', 500);
    const decidedBy = text('decidedBy', 200);
    if (owner === undefined || reason === undefined || policyRef === undefined || decidedBy === undefined) {
      return { error: 'owner, reason, policyRef and decidedBy must be strings when present' };
    }
    const now = new Date().toISOString();
    const changed = !existing ||
      status !== existing.status || reviewDue !== existing.reviewDue || owner !== existing.owner ||
      reason !== existing.reason || policyRef !== existing.policyRef;
    return {
      record: {
        id: existing?.id || randomUUID(),
        subjectKind: kind,
        subjectKey: key,
        status,
        owner,
        reviewDue: reviewDue || null,
        reason,
        policyRef,
        decidedBy: decidedBy ?? existing?.decidedBy ?? null,
        decidedAt: changed ? now : existing.decidedAt,
        createdAt: existing?.createdAt || now,
        updatedAt: now,
      },
    };
  }

  // A decision record uses subjectKind/subjectKey; the API shape (and a
  // GET) uses a `subject` object — write responses answer in the same
  // shape so a client never sees one shape from reads and another from
  // writes.
  function withSubject(record) {
    return { ...record, subject: { kind: record.subjectKind, key: record.subjectKey } };
  }

  // Reads the body of an admin write. Returns { body } on success (a JSON
  // `null` body is still a successful read) or null after answering an error.
  async function readAdminBody(req, res) {
    try {
      return { body: await readJsonBody(req, MAX_ADMIN_BYTES) };
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.statusCode === 413 ? 'body exceeds 16 KB' : err.message });
      return null;
    }
  }

  async function handleApi(url, req, res) {
    // Fail closed: no admin token configured means no reads at all.
    if (!adminToken) return sendJson(res, 403, { error: 'read access disabled: set SAM_ADMIN_TOKEN' });
    if (!authorizedAdmin(req)) return sendJson(res, 401, { error: 'unauthorized' });

    const p = url.pathname;
    const method = req.method;

    // --- fleet / enrollment administration ---------------------------------
    if (p === '/api/enrollment-tokens') {
      if (method === 'GET') return sendJson(res, 200, store.listEnrollmentTokens());
      if (method !== 'POST') return sendJson(res, 405, { error: 'GET or POST' });
      const read = await readAdminBody(req, res);
      if (!read) return;
      const body = read.body;
      const note = typeof body?.note === 'string' ? body.note.slice(0, 200) : '';
      const ttlDays = clampInt(body?.ttlDays, 180, 1, 3650);
      // Use-limited invitations (2026-12-26 review §2): single-use by
      // default, because an invitation rides browser policy and may sit
      // on more machines than the operator handed it to. maxUses 0 is
      // not accepted here — new invitations always carry a limit.
      const maxUses = clampInt(body?.maxUses, 1, 1, 1000);
      const token = `saie_${randomBytes(32).toString('base64url')}`;
      const id = randomUUID();
      const now = new Date().toISOString();
      const expiresAt = new Date(Date.now() + ttlDays * DAY).toISOString();
      store.insertEnrollmentToken({ id, tokenHash: hashSecret(token), note, createdAt: now, expiresAt, maxUses });
      // The plaintext token is shown once; only its hash is stored.
      return sendJson(res, 200, { id, token, note, createdAt: now, expiresAt, maxUses });
    }
    const inviteOp = /^\/api\/enrollment-tokens\/([^/]+)\/revoke$/.exec(p);
    if (inviteOp) {
      if (method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
      const n = store.revokeEnrollmentToken(decodeURIComponent(inviteOp[1]));
      return n ? sendJson(res, 200, { revoked: true }) : sendJson(res, 404, { error: 'not found' });
    }
    if (p === '/api/devices') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      return sendJson(res, 200, store.listDevices());
    }
    if (p === '/api/heartbeats') {
      if (method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      return sendJson(res, 200, store.listHeartbeats());
    }
    const deviceOp = /^\/api\/devices\/([^/]+)\/(revoke|allow-reenrollment)$/.exec(p);
    if (deviceOp) {
      if (method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
      const id = decodeURIComponent(deviceOp[1]);
      const n = deviceOp[2] === 'revoke' ? store.revokeDevice(id) : store.allowReenroll(id);
      return n ? sendJson(res, 200, { ok: true }) : sendJson(res, 404, { error: 'not found' });
    }

    // --- governance decisions ----------------------------------------------
    if (p === '/api/decisions') {
      if (method === 'GET') {
        const wanted = url.searchParams.get('status');
        if (wanted && !DECISION_STATUSES.includes(wanted)) {
          return sendJson(res, 400, { error: `unknown status: ${wanted}` });
        }
        let rows = store.listDecisions().map(effectiveDecision);
        if (wanted) rows = rows.filter((d) => d.status === wanted);
        return sendJson(res, 200, rows);
      }
      if (method !== 'POST') return sendJson(res, 405, { error: 'GET or POST' });
      const read = await readAdminBody(req, res);
      if (!read) return;
      const parsed = decisionFrom(read.body, null);
      if (parsed.error) return sendJson(res, 400, { error: parsed.error });
      store.insertDecision(parsed.record);
      return sendJson(res, 200, effectiveDecision(withSubject(parsed.record)));
    }
    const decisionOp = /^\/api\/decisions\/([^/]+)$/.exec(p);
    if (decisionOp) {
      const id = decodeURIComponent(decisionOp[1]);
      const existing = store.decisionById(id);
      if (!existing) return sendJson(res, 404, { error: 'not found' });
      if (method === 'GET') return sendJson(res, 200, effectiveDecision(existing));
      if (method !== 'POST') return sendJson(res, 405, { error: 'GET or POST' });
      const read = await readAdminBody(req, res);
      if (!read) return;
      const parsed = decisionFrom(read.body, existing);
      if (parsed.error) return sendJson(res, 400, { error: parsed.error });
      store.replaceDecision(parsed.record);
      return sendJson(res, 200, effectiveDecision(withSubject(parsed.record)));
    }
    const decisionHistoryOp = /^\/api\/decisions\/([^/]+)\/history$/.exec(p);
    if (decisionHistoryOp) {
      if (method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      const id = decodeURIComponent(decisionHistoryOp[1]);
      if (!store.decisionById(id)) return sendJson(res, 404, { error: 'not found' });
      // Every revision of the decision, oldest first: the audit trail of
      // who decided what before the current record (2026-12-26 review §5).
      return sendJson(res, 200, store.decisionHistory(id));
    }

    if (method !== 'GET') return sendJson(res, 405, { error: 'GET only' });

    // Incremental pulls have two cursor forms:
    //  - `cursor`: opaque keyset on (received_at, event_id) — collector-owned
    //    fields, ordered exactly as filtered. A whole batch can share one
    //    arrival instant, so a timestamp-only cursor can skip same-batch
    //    rows; the event id breaks the tie. This is the one integrations
    //    should use.
    //  - `received_after`: deprecated timestamp filter, approximate under
    //    paging (documented; kept for simple one-shot pulls).
    const cursorParam = url.searchParams.get('received_after');
    let receivedAfter;
    if (cursorParam) {
      const t = new Date(cursorParam);
      if (Number.isNaN(t.getTime())) return sendJson(res, 400, { error: 'received_after: must be an ISO 8601 timestamp' });
      receivedAfter = t.toISOString();
    }
    const pageParam = url.searchParams.get('cursor');
    let page;
    if (pageParam) {
      page = decodeCursor(pageParam);
      if (!page) return sendJson(res, 400, { error: 'cursor: malformed; use the opaque value from x-next-cursor' });
    }
    // A keyset walk (`walk=1`; any cursor implies it) orders pages by
    // collector arrival order — the only ordering a cursor can continue.
    // The default view stays newest-first for the dashboard.
    const arrival = page !== undefined || url.searchParams.get('walk') === '1';

    if (p === '/api/stats') {
      const days = clampInt(url.searchParams.get('days'), 30, 1, 365);
      return sendJson(res, 200, store.stats(days));
    }
    if (p === '/api/events') {
      const limit = clampInt(url.searchParams.get('limit'), 50, 1, EVENTS_CAP);
      const action = url.searchParams.get('action') || undefined;
      const type = url.searchParams.get('type') || undefined;
      // Unknown enum values are a client bug; fail loudly rather than
      // silently returning an unfiltered list that looks like data.
      if (action && !ACTIONS.includes(action)) return sendJson(res, 400, { error: `unknown action: ${action}` });
      if (type && !EVENT_TYPES.includes(type)) return sendJson(res, 400, { error: `unknown type: ${type}` });
      const flagged = url.searchParams.get('flagged') === '1';
      const rows = store.listEvents({ limit, action, type, flagged, receivedAfter, cursor: page, arrival });
      const headers = {};
      // The cursor continues an arrival-order walk only: following it in
      // the default newest-first view would switch the page's ordering
      // mid-pull and skip or repeat events. Only a walk (walk=1, or any
      // cursor) gets the header.
      if (arrival && rows.length === limit) {
        const last = rows[rows.length - 1];
        headers['x-next-cursor'] = encodeCursor(last.receivedAt, last.eventId);
      } else if (rows.length === limit) {
        // The default view is capped at `limit`; say so, instead of leaving
        // the client to assume the store ran dry (2026-12-26 review, Low).
        headers['x-results-capped'] = 'true';
      }
      return sendJson(res, 200, rows, headers);
    }
    if (p === '/api/events.csv') {
      const rows = store.rawEvents(CSV_CAP, receivedAfter, page, arrival);
      const extra = {};
      if (arrival && rows.length === CSV_CAP) { // walk-only cursor (see /api/events)
        extra['x-next-cursor'] = encodeCursor(rows[rows.length - 1].received_at, rows[rows.length - 1].event_id);
      } else if (rows.length === CSV_CAP) {
        extra['x-results-capped'] = 'true';
      }
      return sendCsv(res, rows, extra);
    }
    if (p === '/api/ocsf') {
      const days = clampInt(url.searchParams.get('days'), 30, 1, 365);
      // listEvents orders newest-first (oldest-first under a cursor) and
      // caps (OCSF_CAP bounds the scan); the days window is then filtered
      // in JS. The window is measured on receivedAt — the collector's
      // arrival clock, the same rule as /api/stats and the retention sweep
      // (NEW-18): a skewed reporter clock must not decide membership, or
      // the feed disagrees with what the store actually keeps.
      const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
      const recent = store.listEvents({ limit: OCSF_CAP, receivedAfter, cursor: page, arrival });
      const extra = {};
      if (arrival && recent.length === OCSF_CAP) { // walk-only cursor (see /api/events)
        extra['x-next-cursor'] = encodeCursor(recent[recent.length - 1].receivedAt, recent[recent.length - 1].eventId);
      } else if (recent.length === OCSF_CAP) {
        extra['x-results-capped'] = 'true';
      }
      return sendJson(res, 200, recent.filter((e) => e.receivedAt >= since).map(toOcsf), extra);
    }
    return sendJson(res, 404, { error: 'not found' });
  }

  function sendCsv(res, rows, extraHeaders) {
    const lines = [CSV_COLUMNS.join(',')];
    for (const r of rows) {
      // Raw rows carry the stored JSON text for classes/subject; it goes
      // into one (quoted) cell verbatim.
      lines.push(CSV_COLUMNS.map((col) => csvEscape(r[col])).join(','));
    }
    // RFC 4180 line endings; Excel and LibreOffice both cope fine.
    const body = lines.join('\r\n') + '\r\n';
    res.writeHead(200, {
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': 'attachment; filename="events.csv"',
      ...extraHeaders,
    });
    res.end(body);
  }

  function csvEscape(v) {
    if (v === null || v === undefined) return '';
    const s = String(v);
    // Spreadsheet formula injection: Excel/LibreOffice evaluate cells that
    // start with =, +, - or @ (and strip leading tabs). The check runs on
    // the *raw* value — a value containing a comma/quote/newline gets
    // RFC-4180-quoted below, and testing the quoted string would see a
    // leading double-quote and miss the formula inside it. Plain negative
    // numbers are exempt (Excel treats a bare `-5` as a number, not a
    // formula), so exports stay sortable/filterable as numbers.
    const neutral = /^[=+@\t\r]/.test(s) || (/^-/.test(s) && !/^-?\d+(\.\d+)?$/.test(s))
      ? `'${s}`
      : s;
    const quoted = /[",\r\n]/.test(neutral) ? `"${neutral.replaceAll('"', '""')}"` : neutral;
    return quoted;
  }

  async function handleStatic(pathname, req, res) {
    const entry = PUBLIC_FILES[pathname];
    if (!entry) return sendJson(res, 404, { error: 'not found' });
    // The whitelist is exactly three literal filenames, so there is no
    // traversal surface to worry about.
    try {
      const body = await fs.readFile(`${publicDir}${entry.file}`);
      res.writeHead(200, {
        ...CORS_HEADERS,
        'content-type': entry.type,
        'content-length': body.length,
        'cache-control': 'no-cache', // tiny files; always fresh beats stale dashboards
        // The dashboard loads scripts/styles from itself only, and connects
        // only to its own origin's APIs.
        'content-security-policy':
          "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
      });
      res.end(body);
    } catch {
      sendJson(res, 404, { error: `missing dashboard asset: ${entry.file}` });
    }
  }

  async function route(req, res) {
    const url = new URL(req.url, 'http://localhost'); // base is irrelevant; only pathname/search matter
    const p = url.pathname;

    // CORS preflight: browsers send no Authorization here, so this is
    // answered before any auth check, for any path.
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    if (p === '/events') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
      return handleIngest(req, res);
    }
    if (p === '/enroll') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'POST only' });
      return handleEnroll(req, res);
    }
    if (p === '/health') {
      if (req.method !== 'GET') return sendJson(res, 405, { error: 'GET only' });
      return sendJson(res, 200, { ok: true });
    }
    if (p.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'POST') {
        return sendJson(res, 405, { error: 'GET or POST only' });
      }
      return handleApi(url, req, res);
    }
    if (req.method === 'GET') return handleStatic(p, req, res);
    return sendJson(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    route(req, res).catch((err) => {
      log('request failed:', err?.message || err);
      if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
      else res.destroy();
    });
  });

  // Explicit server timeouts (1c-11): node's defaults are generous to a
  // fault (a 5-minute request timeout) for a service whose requests are
  // ≤1 MiB ingest posts and small reads, and a slow client should not hold
  // a socket for minutes.
  server.headersTimeout = 10_000; // 10s to receive the request headers
  server.requestTimeout = 30_000; // 30s for the whole request/response
  server.keepAliveTimeout = 5_000;

  // --- lifecycle hooks (tests + graceful shutdown) -------------------------
  server.store = store;
  server.sweepRetentionNow = sweep;
  server.stop = async () => {
    if (retentionTimer) clearInterval(retentionTimer);
    // Drop keep-alive sockets (undici pools them) so close() can finish.
    server.closeAllConnections?.();
    await new Promise((resolve) => {
      if (server.listening) server.close(resolve);
      else resolve();
    });
    store.close();
  };

  return server;
}

// Auto-start when run directly (`node server.js`); importing for tests or
// embedding does not bind a port. A config refusal must exit non-zero with
// an actionable message, not a stack trace.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let server;
  try {
    server = createServer();
  } catch (err) {
    console.error(`[collector] ${err.message}`);
    process.exit(1);
  }
  const port = intOr(process.env.SAM_PORT, DEFAULT_PORT);
  const host = process.env.SAM_HOST || '127.0.0.1';
  server.listen(port, host, () => {
    console.log(`[collector] listening on http://${host}:${port}`);
  });
  const shutdown = async (signal) => {
    console.log(`[collector] ${signal}, shutting down`);
    await server.stop();
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

// Opaque keyset cursor over (received_at, event_id): collector-owned
// fields, and the same pair the page is ordered and filtered by. Garbage
// in decodes to null and answers a 400.
function encodeCursor(receivedAt, eventId) {
  return Buffer.from(`${receivedAt}\t${eventId}`, 'utf8').toString('base64url');
}

function decodeCursor(value) {
  try {
    const [receivedAt, eventId] = Buffer.from(value, 'base64url').toString('utf8').split('\t');
    if (!receivedAt || !eventId) return null;
    return { receivedAt, eventId };
  } catch (e) {
    return null;
  }
}

function opt(given, envValue, fallback) {
  if (given !== undefined) return given;
  if (envValue !== undefined && envValue !== '') return envValue;
  return fallback;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function intOr(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function clampInt(v, fallback, min, max) {
  // `Number(null)` is 0, not NaN — an absent param must fall back, not
  // clamp to the minimum.
  if (v === null || v === undefined || v === '') return fallback;
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}
