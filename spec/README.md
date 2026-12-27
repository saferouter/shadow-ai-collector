# The v1 ingest contract

This directory is the **shared contract** every SafeRouter browser-agent
event collector speaks. It exists so that multiple implementations — the
Node reference collector in this repo, the Rust production collector in
the SafeRouter stack, any future port — can be substituted for one
another without surprises.

**Spec-first rule:** a contract change is a PR to this directory first;
implementations update afterwards and their CI proves conformance. No
implementation "owns" the semantics.

## What is normative

- `POST /events` — the ingest surface: envelope shape, per-event
  validation and coercion rules, the 200-response semantics
  (`accepted`/`duplicates`/`invalid`/`errors`), dedupe by `eventId`,
  the unknown-fields-are-dropped rule, and the error status policy
  (garbage is never a 5xx). See `openapi.yaml` and
  `event-envelope.schema.json`.
- `GET /health` — liveness, `200 {"ok": true}`.
- **Delivery acknowledgement:** a `200` response MUST carry
  `content-type: application/json` and a JSON object with the v1
  acknowledgement fields (`accepted`, `duplicates`, `invalid`,
  `storageFailed`, `errors`). A `200` whose body is HTML, empty, or any
  other non-acknowledgement JSON is **not** delivery: agents hold the
  batch and retry. Collectors and proxies MUST NOT answer ingest with a
  redirect or an HTML login/captive-portal page; agents reject redirects.
- The delivery assumptions an agent relies on: at-least-once delivery,
  so **dedupe on `eventId` is mandatory**; a batch a collector rejects
  with 4xx (except 408/429, and the configuration-judging 401/403/404,
  which the reference agent treats as a pause, not a loss) is
  dead-lettered by the agent, so permanent
  rejection must mean *permanently invalid input*, never a transient
  server mood. A **5xx** is the opposite: a transient server failure
  (a full disk, a locked database surfacing as 500) is not a rejection
  — agents keep the batch (the reference agent pauses with the queue
  intact at its retry budget), so it must never destroy compliance
  telemetry.
- **CORS preflight** — agents run in browsers without host permissions
  for the collector's URL, so their `POST` (which carries
  `authorization` and `content-type` headers) is preflighted: collectors
  MUST answer `OPTIONS /events` without requiring auth, allowing the
  `authorization` and `content-type` headers.

## Optional extension: device enrollment

`POST /enroll` is an **optional** addition to the contract (2026-12). It
exchanges an enrollment token for a per-device credential that `POST
/events` accepts in the same `Authorization` header. A collector that does
not implement it is still conformant; the reference agent keeps working with
the shared token. When implemented, the rules are:

- the enrollment token is never accepted as an ingest bearer;
- invitations are use-limited (single-use by default): a spent invitation
  enrolls nothing, so a copy of it cannot mint extra credentials;
- only hashes of enrollment tokens and device credentials are stored; the
  plaintext credential is returned once;
- a re-enrollment replaces the device's credential in place (the old one
  stops working) and keeps the device row — and requires the device's
  CURRENT credential, so an invitation plus a known deviceId cannot take
  a device over;
- a revoked device is refused at `/enroll` until an administrator allows
  re-enrollment, and revoking a device also revokes the invitation that
  enrolled it;
- the shared ingest token keeps working alongside (the migration path),
  but only for device ids that are not enrolled: events or heartbeats
  claiming an enrolled deviceId require that device's own credential.

The conformance suite does not cover it, because a deployment that omits it
is valid. The reference implementation's admin endpoints and the agent's
full lifecycle rules are in the collector README and the agent's
`docs/ENROLLMENT.md`.

## Optional extension: liveness heartbeat

A batch envelope may carry a `heartbeat` object (`deviceId`, `agentVersion`,
`ts`) next to `events`. It is liveness metadata, not an event: a collector
that does not know it ignores the field (unknown envelope fields are
tolerated), and a zero-event batch is already a valid no-op, so an agent can
send it to any v1 collector. A collector that implements it records
last-seen per device; it must never reject a batch for a malformed heartbeat.

## What is reference-only

Read APIs (`/api/stats`, `/api/events`, `/api/events.csv`, `/api/ocsf`),
the Slack/Teams alerting, the retention sweep and the dashboard are
features of *this* Node collector. They are useful, documented in the
repo README, and explicitly **not** part of the contract a second
implementation must provide.

## Conformance suite

`conformance/run.mjs` is a black-box, stdlib-only runner: it points at a
running collector over HTTP and asserts the observable contract. No
implementation internals are consulted, which is what makes it usable
against the Rust backend or any port.

```sh
# open mode (collector started without a token)
BASE_URL=http://localhost:8787 node spec/conformance/run.mjs

# auth mode (collector started with SAM_TOKEN=secret)
BASE_URL=http://localhost:8787 CONFORMANCE_TOKEN=secret node spec/conformance/run.mjs
```

Auth-mode cases run only when `CONFORMANCE_TOKEN` is set; run **both**
modes in CI. A collector is conformant when both modes exit 0.

## Versioning

`schemaVersion: 1` is current. A future version 2 must be additive from
the collector's point of view (an old collector answers 400
`unsupported schemaVersion` — the agent dead-letters that batch and
keeps reporting newer traffic; it does not stop reporting altogether),
never silently reinterpreted. Field-level changes that old
collectors must tolerate ride under the unknown-fields-are-dropped
rule.
