# Shadow AI Collector

[![test](https://github.com/saferouter/shadow-ai-collector/actions/workflows/test.yml/badge.svg)](https://github.com/saferouter/shadow-ai-collector/actions/workflows/test.yml)
[![License](https://img.shields.io/github/license/saferouter/shadow-ai-collector)](LICENSE)
[![Version](https://img.shields.io/github/package-json/v/saferouter/shadow-ai-collector)](package.json)
[![Node.js 22.13+](https://img.shields.io/badge/Node.js-22.13%2B-339933?logo=nodejs&logoColor=white)](package.json)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)](Dockerfile)

An open-source, self-hosted event collector for AI usage monitoring and
governance. Maintained by [SafeRouter](https://saferouter.in).

Shadow AI Collector receives metadata events from browser-based AI monitoring
agents, stores them locally in SQLite, and provides a dashboard and APIs for
security teams to understand AI usage across their organisation.

It provides a lightweight ingestion and reporting layer for shadow-AI
activity monitoring, sensitive-information exposure events, browser-agent
fleet visibility, policy enforcement reporting, and security analytics and
SIEM integration.

The collector is designed to be independent of any particular AI monitoring
product. It implements a versioned event-ingestion contract that can be
shared by different agents and collector implementations.

[Quick start](#quick-start) · [API reference](#http-api) ·
[Event contract](#the-event-contract) · [Deployment](#deployment) ·
[Security](#security) · [Contributing](#contributing)

Apache-2.0 licensed.

---

## Why Shadow AI Collector?

Monitoring AI usage is only useful if organisations can reliably collect,
store and analyse the resulting events.

A browser agent may detect a sensitive-information submission, apply a local
policy and generate an event. Organisations need somewhere to receive that
event, preserve it, correlate it with a device or user, and make it available
to their security systems. Shadow AI Collector provides that layer without
requiring a large observability platform or an external SaaS service.

It is designed around four principles:

- **Self-hosted** — your event data remains in infrastructure you control.
- **Metadata-only** — the collector receives detection results and activity
  metadata, not prompts or uploaded documents.
- **Interoperable** — a versioned event contract separates the collector
  from individual monitoring agents.
- **Auditable** — a small Node.js service with SQLite, **zero runtime
  dependencies** (Node's built-in `http` and `node:sqlite` only), and a
  documented API. The whole service is small enough to audit in one sitting.

## What it provides

### 1. Event ingestion

Accepts versioned JSON event batches over HTTP:

- Bearer-token authentication.
- Schema validation and unknown-field filtering — the endpoint is deliberately
  narrow: it accepts known event metadata, not arbitrary payloads.
- Event deduplication using `eventId`.
- At-least-once delivery compatibility and retry-friendly acknowledgements.
- Batch ingestion (a single bare event object is also tolerated).
- CORS preflight support for browser-based agents.
- Rate limiting.
- Optional device enrollment.

### 2. Local event storage

Events are stored in SQLite (`node:sqlite`):

- Persistent local storage under the operator's control.
- Event deduplication; event timestamps and server-side receipt timestamps.
- Configurable retention.
- Indexed queries and aggregation.
- WAL mode for concurrent readers during dashboard queries.
- CSV and OCSF-style exports (see below).

### 3. Security dashboard

A lightweight dashboard, served directly by the collector, shows:

- Total events, blocked events and distinct reporting devices.
- Activity over the last 24 hours and seven days.
- Activity by site and by detected identifier class.
- The most recent blocked events and exception requests **with their
  `relatedEventId` and subject**, so a request can be triaged against the
  event it contests.

The dashboard is intentionally simple: no external CDN or frontend framework
dependencies, so it works in restricted or air-gapped environments. It
prompts for the admin token, keeps it in `sessionStorage`, refreshes every
30 seconds, and uses UTC day windows. It authenticates with the admin token,
never the employee-facing ingest token.

Device inventory and governance decisions are **API-only in this version** —
manage them with the documented endpoints until the dashboard grows panels
for them. The dashboard currently provides useful event analytics, but it is
not yet a complete fleet-management or security operations console.

### 4. Device enrollment and management

Shared bearer tokens are convenient for initial deployments but not ideal for
managing a fleet of browser agents. The optional enrollment mechanism
provides:

- One-time enrollment invitations. Invitations are **single-use by
  default** (`maxUses` on mint) — a use-limited invitation cannot mint
  additional credentials once spent.
- Per-browser-profile credentials, individually revocable. Revoking a
  device also revokes the invitation that enrolled it.
- Device inventory with last-seen information and agent-version tracking.
- Controlled re-enrollment after revocation. Replacing a live device's
  credential requires the device's **current credential** (or an
  administrator's `allow-reenrollment` for a revoked device), so an
  invitation plus a known device id cannot take a device over.

Credentials are stored as hashes; the plaintext device credential is shown
only once, during enrollment. Shared-token authentication remains supported
for simpler deployments and migration.

### 5. Governance decisions

The collector supports recording decisions against employee exception
requests. Administrators can review requests and record approval, rejection
or review status, assign an owner, specify a review deadline, record the
reason and a policy reference, and record the name of the decision maker.

Approved decisions require a review deadline. Expired approvals are treated
as requiring review rather than remaining indefinitely effective (the stored
record is never rewritten by expiry). Every revision is appended to a
decision history (`GET /api/decisions/:id/history`), so who decided what
before the current record is preserved.

These endpoints provide a basic governance record, not a complete enterprise
approval workflow or authenticated multi-user administration system.

### 6. SIEM integration and OCSF-style export

The collector exposes an OCSF-style findings export, mapping incoming events
into OCSF Data Security Finding records against the **pinned OCSF 1.6.0
schema**. It also provides CSV export, JSON APIs, incremental event
retrieval, stable event identifiers for deduplication, and device and subject
information where available.

The OCSF output is a pragmatic integration format, not a claim of certified
OCSF producer conformance. See [OCSF mapping](#ocsf-mapping).

---

## Architecture

```text
       Browser AI monitoring agent
                    |
                    | HTTPS
                    | POST /events
                    v
          +-------------------+
          |  Event collector  |
          |                   |
          | Authentication    |
          | Schema validation |
          | Deduplication     |
          | Rate limiting     |
          +-------------------+
                    |
                    v
             +-------------+
             |   SQLite    |
             |             |
             | Events      |
             | Devices     |
             | Decisions   |
             | Heartbeats  |
             +-------------+
                    |
          +---------+---------+
          |         |         |
          v         v         v
       Dashboard  REST API  Exports
                            CSV / OCSF
                                |
                                v
                         Security systems
```

The collector is independent of the monitoring agent: any agent that
implements the documented ingestion contract can send events to a compatible
collector. The reference implementation is Node.js using built-in HTTP and
SQLite functionality; the Rust production collector in the SafeRouter stack
implements the same surface.

---

## Quick start

### Requirements

- Node.js 22.13 or later (SQLite via the built-in `node:sqlite` module).
- Docker and Docker Compose for the recommended small-team deployment.

### Option A: run directly with Node.js

```sh
git clone https://github.com/saferouter/shadow-ai-collector.git
cd shadow-ai-collector

SAM_TOKEN=change-me \
SAM_ADMIN_TOKEN=admin-change-me \
node server.js
```

The collector listens on `http://127.0.0.1:8787`. Open the dashboard at
`http://localhost:8787/` and authenticate with the admin token.

> **Important:** the ingest and admin tokens serve different purposes. The
> ingest token is used by browser agents; the admin token protects the
> dashboard and read APIs.

### Option B: small-team deployment with Docker Compose

The supplied Compose stack includes the collector, a Caddy reverse proxy with
automatic HTTPS, persistent SQLite storage and WAL-safe scheduled backups.

```sh
git clone https://github.com/saferouter/shadow-ai-collector.git
cd shadow-ai-collector/deploy

cp .env.example .env

# generate two DISTINCT random tokens
openssl rand -hex 32
openssl rand -hex 32
# set them as SAM_TOKEN and SAM_ADMIN_TOKEN in .env
# and configure your collector hostname: COLLECTOR_DOMAIN=collector.example.com

docker compose up -d
docker compose ps
curl -fsS https://collector.example.com/health
```

Open `https://collector.example.com/` — the dashboard prompts for the admin
token. For the complete procedure, LAN/VPN-only configuration, backups,
upgrades and browser-agent setup, see [QUICKSTART.md](QUICKSTART.md).

---

## Connecting a monitoring agent

Shadow AI Collector is not restricted to Shadow AI Monitor — any compatible
agent can send events to it.

For Shadow AI Monitor, configure:

| Setting        | Value                                        |
| -------------- | -------------------------------------------- |
| Event endpoint | `https://collector.example.com/events`        |
| Bearer token   | Value of `SAM_TOKEN`                          |
| Admin token    | Never configured in the browser agent         |

The endpoint must include `/events`. The agent sends:

```text
POST /events
Authorization: Bearer <ingest-token>
Content-Type: application/json
```

Example event envelope:

```json
{
  "schemaVersion": 1,
  "events": [
    {
      "schemaVersion": 1,
      "eventId": "event-id",
      "ts": "2026-12-22T10:00:00Z",
      "site": "chatgpt.com",
      "app": "ChatGPT",
      "type": "paste",
      "action": "blocked",
      "classes": { "pan": 2 },
      "totalIdentifiers": 2,
      "bytes": 120,
      "deviceId": "device-id",
      "agentVersion": "0.7.0"
    }
  ]
}
```

The collector validates incoming events, stores accepted events and returns a
structured acknowledgement:

```json
{
  "accepted": 1,
  "duplicates": 0,
  "invalid": 0,
  "storageFailed": 0,
  "errors": []
}
```

The acknowledgement is important: agents must distinguish successful storage
from an arbitrary HTTP 200 response. The envelope may also carry an optional
`heartbeat` object (`{deviceId, agentVersion, ts}`) — liveness metadata, not
an event: it is never counted in `accepted` or `invalid`, and a zero-event
batch with a heartbeat is a valid no-op. See
[the event contract](#the-event-contract) for the complete schema and
delivery requirements.

---

## HTTP API

The read APIs are guarded by the **admin token** — the ingest token lives in
every employee's browser and must not be able to read the dashboard. Reads
fail closed: with no `SAM_ADMIN_TOKEN` configured they answer 403.

### Ingestion and health

| Method & path   | Purpose                                                              |
| --------------- | -------------------------------------------------------------------- |
| `OPTIONS /events` | CORS preflight, answered without auth: 204, `Access-Control-Allow-Origin: *`, allowed headers `authorization, content-type`. |
| `POST /events`    | Event ingestion. Bearer auth when `SAM_TOKEN` is set. Bodies over 1 MB are rejected with 413. Rate limited to `SAM_RATE_EVENTS` events per key per minute (fixed window, in memory) — every event in a batch is charged, valid or invalid, and a recorded heartbeat counts as one; a batch that would cross the cap gets 429 + `Retry-After` and nothing is stored. The key is the presented token, so a device still on the previous token during rotation has its own bucket (in open-ingest mode all clients share one bucket). Once a device id is enrolled, the shared token can no longer report events or heartbeats for it — the device's own credential is required. |
| `POST /enroll`    | Optional device enrollment: enrollment token in the `Authorization` header, body `{schemaVersion, platform, deviceId, agentVersion}` (`deviceId` at most 128 chars, as in events). Answers `{schemaVersion:1, credential}` (shown once) or 401/403. Re-enrolling an already-enrolled, non-revoked device requires the body to carry the device's **current credential**; a spent or revoked invitation is refused. The credential then works as the `POST /events` bearer in place of the shared token. |
| `GET /health`     | `{"ok":true}`.                                                       |

### Administration

All administration endpoints require the admin bearer token.

| Method & path                          | Purpose                     |
| -------------------------------------- | --------------------------- |
| `GET / POST /api/enrollment-tokens`     | List or create enrollment invitations. `POST {note, ttlDays, maxUses}` returns the plaintext token **once**. Invitations are single-use by default; `maxUses` (1–1000) raises the limit. The listing shows `uses`/`maxUses`/`exhausted`. |
| `POST /api/enrollment-tokens/:id/revoke` | Revoke an invitation.      |
| `GET /api/devices`                      | Device inventory: id, platform, agent version, enrolled / last seen / revoked / re-enrolled. Never credential material. |
| `POST /api/devices/:id/revoke`          | Revoke a device credential — it stops authenticating immediately, and the invitation that enrolled the device is revoked with it. The device's row is kept so fleet history is not silently rewritten. |
| `POST /api/devices/:id/allow-reenrollment` | Permit one re-enrollment of a revoked device. |
| `GET /api/heartbeats`                   | Last liveness ping per device: `{deviceId, agentVersion, firstSeenAt, lastSeenAt}`. |
| `GET / POST /api/decisions`             | List or create governance decisions over exception requests. `GET` lists with the *effective* status (an expired approval reports `reviewing`; `storedStatus` keeps `approved`). `POST {subject:{kind,key}, status, owner, reviewDue, reason, policyRef, decidedBy}` — `reviewDue` is required on `approved` and must be a real calendar date. |
| `GET / POST /api/decisions/:id`         | Read or update one decision. Updates may change the subject; every revision is appended to the history. |
| `GET /api/decisions/:id/history`        | Every revision of a decision, oldest first — the audit trail behind the current record. |

### Reporting and analytics

| Method & path      | Purpose                                            |
| ------------------ | -------------------------------------------------- |
| `GET /api/stats?days=30` | Aggregated activity over the window (1–365 days): totals, fixed `last24h`/`last7d` windows, `byDay`, `bySite`, `byClass`, and ingest rejection counters. Windows measure `received_at` (collector arrival — the same clock retention uses, so a skewed reporter clock cannot hide events the store keeps); `byDay` buckets by each event's own `ts`. |
| `GET /api/events?limit=50&action=blocked` | Newest-first event search; `limit` capped at 500; filters `action`, `type`, `flagged=1` (blocked or exception-request) combine. Returns a bare JSON array. A full page sets `x-results-capped: true` — there may be more rows than the page held (follow with `walk=1` to page through everything). |
| `GET /api/events.csv`  | CSV export of the last 10,000 events (newest first; `classes` JSON in one cell; `submission_id` groups a submission's events). When the cap is reached the response carries `x-results-capped: true`; use `walk=1` + the cursor to export everything. |
| `GET /api/ocsf?days=30` | OCSF 1.6.0-style findings export, capped at 1,000, newest first; `x-results-capped: true` when the cap is reached. The `days` window measures `received_at` (collector arrival), like `/api/stats`. |
| `GET /`, `/index.html`, `/app.js`, `/style.css` | The dashboard. Anything else under `/` is 404. |

### Incremental retrieval

Export endpoints support incremental pulls in two forms:

- **`?cursor=<opaque>` (recommended)** — a keyset cursor over
  `(received_at, event_id)`, the pair every page is ordered and filtered by.
  A full batch can share one arrival instant, so a timestamp-only cursor
  could skip same-batch rows; the event id breaks the tie. Start a walk with
  `?limit=n&walk=1` (any cursor implies it); a full page **of a walk** answers
  with an `x-next-cursor` header, and the walk is done when it doesn't.
  Cursor pages are ordered by arrival (oldest first).
- **`?received_after=<ISO instant>`** — deprecated timestamp filter,
  approximate under paging; fine for simple one-shot pulls.

---

## The event contract

The ingestion contract is deliberately separated from the reference
implementation. The contract defines:

- Event envelope structure and schema versioning.
- Accepted event types (`paste`, `drop`, `upload`, `visit`,
  `exception-request`) and actions (`allowed`, `audited`, `warned`,
  `blocked`).
- Validation rules — unknown fields are discarded, invalid or missing `ts`
  is coerced to server time.
- Deduplication semantics, delivery acknowledgements, retry and failure
  behaviour, CORS requirements.

The normative contract is maintained under [`spec/`](spec/README.md)
(`spec/openapi.yaml`, `spec/event-envelope.schema.json`).

### Why a shared contract?

The Node.js collector is a reference implementation, not the only possible
implementation. Other collectors can be built in Rust, Go, Python or another
language as long as they implement the same contract. This allows monitoring
agents to remain independent of the storage engine, programming language and
deployment architecture of the receiving system.

**Spec-first development:** changes to the shared event contract should be
proposed in `spec/` before updating individual implementations.

### Conformance testing

The repository includes a black-box conformance suite that verifies
observable HTTP behaviour without relying on implementation internals, so it
certifies any implementation — the Node reference, the Rust stack collector,
future ports — against the same goldens.

```sh
# authenticated mode
SAM_TOKEN=secret node server.js
BASE_URL=http://localhost:8787 CONFORMANCE_TOKEN=secret node spec/conformance/run.mjs

# open mode (server started with SAM_ALLOW_UNAUTHENTICATED_INGEST=true)
SAM_ALLOW_UNAUTHENTICATED_INGEST=true SAM_DB=/tmp/c.db SAM_PORT=8791 node server.js &
BASE_URL=http://localhost:8791 node spec/conformance/run.mjs
```

Both modes should be tested. See [`spec/README.md`](spec/README.md) for what
is normative versus reference-only, and the versioning rules.

---

## OCSF mapping

`GET /api/ocsf` maps each event to an OCSF **Data Security Finding** against
the pinned 1.6.0 schema. This is a practical integration export, not a claim
of certified OCSF producer conformance or a drop-in replacement for a native
OCSF producer. Important mapping choices:

- Each stored event becomes one new, immutable finding (`activity_id: 1`,
  "Create") — the agent reports enforcement decisions, it does not update or
  close findings.
- Event actions determine severity: allowed → Informational, audited → Low,
  warned → Medium, blocked → High. Volume is not factored in; it lives in
  `attrs` for the SIEM to threshold on.
- The event ID is used for deduplication (`finding_info.uid`).
- Site information is mapped into the resource representation
  (`resources[0].name`).
- Device and user information are mapped where available (`device`,
  `actor.user`).
- Event type, identifier classes and byte counts are carried in a
  **non-standard `attrs` extension object**.

Every emitted finding is validated in CI against the pinned OCSF schema
committed under `spec/ocsf/` (provenance and re-pinning in
`spec/ocsf/README.md`).

**Compatibility note:** `attrs` is a pragmatic extension rather than a
standard OCSF attribute. Organisations requiring strict schema-only output
should transform it into `unmapped` or a properly defined extension on their
integration side.

---

## Configuration

The collector is configured using environment variables.

| Variable                            | Default    | Description |
| ----------------------------------- | ---------- | ----------- |
| `SAM_TOKEN`                         | _(unset)_  | Ingest bearer token. Required unless explicit development opt-in is enabled — without it the server refuses to start. |
| `SAM_ALLOW_UNAUTHENTICATED_INGEST`  | `false`    | Development-only escape hatch: permits starting without `SAM_TOKEN`, with a loud startup warning. Any client that can reach the port can then submit events — never on an exposed deployment. |
| `SAM_TOKEN_PREVIOUS`                | _(unset)_  | Previous ingest token during rotation. |
| `SAM_ADMIN_TOKEN`                   | _(unset)_  | Separate read and administration token. Unset ⇒ reads fail closed with 403 — never open. |
| `SAM_HOST`                          | `127.0.0.1`| Listening address. The Docker image sets `0.0.0.0`; on a bare host prefer the loopback default and front it with a proxy. |
| `SAM_PORT`                          | `8787`     | Listening port. |
| `SAM_DB`                            | `./collector.db` | SQLite database path (`:memory:` for ephemeral). |
| `SAM_SLACK_WEBHOOK`                 | _(unset)_  | Slack notifications for blocked events. |
| `SAM_TEAMS_WEBHOOK`                 | _(unset)_  | Microsoft Teams notifications for blocked events. |
| `SAM_MAX_DAYS`                      | `180`      | Event retention period in days; older events are pruned on startup and every 6 hours. `0` disables pruning. |
| `SAM_RATE_EVENTS`                   | `20000`    | Maximum events per authentication key per minute. The ingest token is shared by every browser, so the default covers a whole fleet's post-outage backlog drain; lower it on constrained deployments. |

### Authentication defaults

The collector fails closed:

- Without `SAM_TOKEN`, startup is refused.
- Without `SAM_ADMIN_TOKEN`, read APIs return 403.
- Unauthenticated ingest requires the explicit development-only setting.

Do not use unauthenticated ingestion on an exposed deployment.

### Token rotation

The collector supports overlapping ingest tokens:

1. Set the new value in `SAM_TOKEN`.
2. Set the previous value in `SAM_TOKEN_PREVIOUS`.
3. Redeploy the collector.
4. Update reporting agents.
5. Remove `SAM_TOKEN_PREVIOUS` after migration.

This allows agents to migrate without immediately interrupting event
delivery: an agent that receives a 401 pauses with its queue kept and resumes
when it picks up the new token — but without `SAM_TOKEN_PREVIOUS`, rotation
pauses every not-yet-updated device until it is updated.

Once every device has enrolled, consider a stricter posture: rotate
`SAM_TOKEN` to a fresh random value that you never hand out to browsers and
leave `SAM_TOKEN_PREVIOUS` empty. Ingest then effectively requires device
credentials (the shared token is accepted but, being unknown to browsers,
can no longer be used to impersonate an enrolled device id — the collector
already refuses shared-token events and heartbeats for enrolled devices).

---

## Security

The collector is intended for deployment within infrastructure controlled by
the organisation.

Important security properties:

- Separate ingest and administrative credentials.
- Ingest authentication fails closed.
- Read APIs require administrative authentication.
- Unknown event fields are discarded.
- Event IDs are deduplicated.
- Enrollment tokens and device credentials are stored as hashes (sha-256);
  the plaintext is shown once, and only the admin token can mint or revoke
  invitations and devices.
- Device credentials can be revoked individually and immediately; revoking
  a device also revokes the invitation that enrolled it.
- Rejection reasons are stored as fixed field-name codes only — never
  reporter-controlled text — and rejected events consume the same
  rate-limit budget as accepted ones.
- Retention limits reduce historical data exposure (events and heartbeats
  age out together).
- Database access remains under the host operator's control.

### Metadata-only collection

The collector is designed to store metadata rather than submitted content.
It accepts fields such as AI application and site, submission type,
enforcement action, identifier class counts, device identifier,
administrator-assigned subject information, and submission size and scan
metadata.

Unknown fields are discarded during validation. Prompt text, document
contents, OCR text and detected identifier values are **not part of the
accepted event schema** and are never persisted.

### Deployment recommendations

- Use HTTPS for network deployments.
- Keep the collector inside a VPN or trusted network where possible.
- Never expose the admin token to browser agents; use distinct ingest and
  admin tokens.
- Enable device enrollment for larger fleets.
- Restrict database filesystem permissions.
- Configure backups and retention.
- Protect the host and reverse proxy; bind deliberately (the default is
  `127.0.0.1`).

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.

---

## Honest limitations

This project deliberately targets lightweight, self-hosted deployments. It is
not intended to replace a full SIEM, enterprise event warehouse or
distributed ingestion platform. Current limitations include:

- **Single-process architecture.** The reference collector runs as a single
  process with one SQLite database — suitable for small deployments and
  modest event volumes (tens of browsers batching every few minutes), not a
  large distributed fleet. If you outgrow it, the answer is a real queue and
  a warehouse, not sharding this.
- **SQLite storage.** Simple to operate, but not a substitute for a
  horizontally scalable event store.
- **No built-in multi-user identity system.** Administration uses a shared
  admin token. The `decidedBy` field in governance decisions is a
  caller-supplied display name, not a verified authenticated identity.
- **Awareness telemetry, not evidence-grade audit.** Device enrollment
  improves credential isolation, but without it events are forgeable by
  anyone holding the shared token, and there is no authenticated individual
  administrator identity or complete tamper-evident audit trail. Treat the
  data accordingly until a portal with real accounts sits in front.
- **No native TLS termination.** Use Caddy or another reverse proxy for
  HTTPS.
- **Webhook delivery is best-effort.** Slack notifications use a plain
  `text` body; Teams notifications send an Adaptive Card (the Office 365
  connectors that accepted plain `text` were retired by Microsoft in
  favour of Workflows). Delivery is fire-and-forget with a 10s timeout and
  no independent retry queues — failures are logged, and the next blocked
  batch re-notifies anyway, since retry storms are worse than a missed
  duplicate. Test your Teams Workflows webhook once at setup: Workflows
  can reject bodies for workflow-specific reasons the collector cannot
  see.
- **OCSF export is pragmatic.** It uses a non-standard `attrs` extension and
  should not be treated as certified OCSF producer conformance.
- **Backup discipline matters.** The database runs in WAL mode, so a simple
  filesystem copy is not guaranteed to capture all committed data. Use the
  supplied backup script or SQLite's backup facilities (below).
- **The per-class strong count is approximate for old events.** Events
  without the optional per-class split keep their event-level strong total
  out of class rows unless the event has exactly one class; a multi-class
  legacy event's strong total stays at the event level rather than being
  counted into every class row.

These limitations are intentional trade-offs for a small, auditable reference
implementation.

---

## Deployment

### Docker

```sh
docker build -t shadow-ai-collector .

docker run -p 8787:8787 \
  -v collector-data:/data \
  -e SAM_TOKEN=change-me \
  -e SAM_ADMIN_TOKEN=admin-change-me \
  shadow-ai-collector
```

Set **both** tokens: without `SAM_TOKEN` the container exits immediately with
`refusing to start: no ingest token configured` (the fail-closed default, not
a bug), and without `SAM_ADMIN_TOKEN` the dashboard and every read API answer
403 — ingest works but nothing can be viewed.

### Docker Compose

For a small-team deployment, use the complete stack in `deploy/`.
[QUICKSTART.md](QUICKSTART.md) covers automatic HTTPS, Caddy configuration,
persistent storage, WAL-safe backups, token rotation, retention management,
upgrades and troubleshooting.

### Backups

SQLite WAL mode requires a consistent snapshot. Do not rely on:

```sh
cp collector.db backup.db
```

Use:

```sh
sqlite3 collector.db ".backup 'backup.db'"
```

or the supplied deployment backup script:

```sh
cd deploy
./backup.sh
```

Schedule backups and maintain an off-host copy.

---

## Development

```sh
node --test               # built-in test runner, in-memory store
npm run test:conformance  # black-box contract suite, against a running instance
npm run test:spec         # validate the specification files
```

The project uses Node.js built-in functionality wherever possible to keep the
runtime small and auditable.

---

## Contributing

Contributions are welcome. Useful areas include:

- Additional collector implementations.
- Event schema and conformance improvements.
- SIEM and security-platform integrations.
- Dashboard improvements (device inventory and governance decisions are
  currently API-only).
- Operational tooling, deployment and backup improvements.
- Security reviews and testing.

Changes to the shared event contract should be proposed in `spec/` first.
See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines.

---

## Project structure

```text
shadow-ai-collector/
├── server.js        HTTP routes: ingest, enrollment, admin API, dashboard serving
├── store.js         SQLite storage (node:sqlite): WAL, retention, aggregation
├── validate.js      event-envelope validation and field whitelist
├── ocsf.js          OCSF 1.6.0 Data Security Finding mapping
├── alerts.js        Slack / Teams webhook notifications
├── ratelimit.js     fixed-window ingest rate limiter
├── public/          the dashboard (no framework, no CDN)
├── deploy/          Docker Compose stack: Caddyfile, backup.sh, .env.example
├── spec/            normative contract: openapi.yaml, event-envelope.schema.json,
│                    conformance/ suite, pinned OCSF schemas in ocsf/
├── test/            node --test unit tests
├── Dockerfile
├── QUICKSTART.md    small-team deployment walkthrough
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

---

## License

Apache License 2.0. See [`LICENSE`](LICENSE).

---

## Maintained by SafeRouter

Shadow AI Collector is an independent open-source project maintained by
[SafeRouter](https://saferouter.in). It can be deployed and integrated
independently of SafeRouter's commercial products. The project aims to
provide reusable infrastructure for open-source AI monitoring, security and
governance tools.
