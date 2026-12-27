/*
 * Shadow AI Monitor collector — dashboard logic.
 *
 * Plain browser JS against two endpoints (/api/stats, /api/events); no
 * framework, no CDN, so the page works air-gapped. All server-supplied
 * strings are HTML-escaped before rendering: the dashboard displays data
 * reported by browsers on the network, and "it's just hostnames" is not a
 * security boundary.
 */
'use strict';

const $ = (sel) => document.querySelector(sel);

const REFRESH_MS = 30000;

function esc(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function fmtTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

// Reads are guarded by SAM_ADMIN_TOKEN; the browser holds the token in
// sessionStorage for the session only and is asked for it on demand — but
// only on a user-triggered load (initial load, Refresh click). The 30s
// background refresh never prompts: a mistyped token used to raise the
// prompt dialog every refresh cycle until the window was closed.
let prompting = false;

function authHeaders() {
  const t = sessionStorage.getItem('samAdminToken');
  return t ? { authorization: `Bearer ${t}` } : {};
}

async function fetchJson(url, interactive = false) {
  const res = await fetch(url, { headers: authHeaders() });
  if ((res.status === 401 || res.status === 403) && interactive && !prompting) {
    prompting = true;
    try {
      const token = window.prompt(
        'Admin token for reads — the operator\'s SAM_ADMIN_TOKEN, separate from the ' +
        'browser ingest token (explained at the top of this page):'
      );
      if (token !== null) {
        sessionStorage.setItem('samAdminToken', token);
        // One retry with the new token; if it still fails, the error banner
        // below says so and the next Refresh click prompts again.
        return await fetchJson(url, false);
      }
    } finally {
      prompting = false;
    }
  }
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.json();
}

function renderCards(stats) {
  const cards = [
    ['Events · 24h', stats.last24h.events],
    ['Blocked · 24h', stats.last24h.blocked],
    ['Events · 7d', stats.last7d.events],
    ['Blocked · 7d', stats.last7d.blocked],
    ['Devices · 7d', stats.last7d.devices],
  ];
  $('#cards').innerHTML = cards
    .map(([label, value]) =>
      `<div class="card"><div class="num">${esc(value)}</div><div class="label">${esc(label)}</div></div>`)
    .join('');
}

function renderBySite(rows) {
  $('#by-site').innerHTML = rows.length
    ? rows.map((r) =>
        `<tr><td>${esc(r.site)}</td><td>${esc(r.events)}</td>` +
        `<td class="${r.blocked ? 'blocked' : ''}">${esc(r.blocked)}</td>` +
        `<td>${esc(r.topClass ?? '—')}</td></tr>`)
        .join('')
    : emptyRow(4, 'No events in this window yet.');
}

function renderByClass(rows) {
  $('#by-class').innerHTML = rows.length
    ? rows.map((r) =>
        `<tr><td>${esc(r.klass)}</td><td>${esc(r.events)}</td><td>${esc(r.strong)}</td></tr>`)
        .join('')
    : emptyRow(3, 'No identifier classes seen yet.');
}

function renderFlagged(events) {
  $('#flagged').innerHTML = events.length
    ? events.map((e) => {
        // Who raised it (managed-policy subject) and which event a request
        // contests — without these two, exception requests cannot be triaged.
        const subject = e.subject ? (e.subject.email || e.subject.user) : null;
        return `<tr><td>${esc(fmtTime(e.ts))}</td><td>${esc(e.site)}</td><td>${esc(e.type)}</td>` +
        `<td><span class="pill ${esc(e.action)}">${esc(e.action)}</span></td>` +
        `<td>${esc(classSummary(e))}</td><td>${esc(e.app || '—')}</td>` +
        `<td>${esc(subject || '—')}</td>` +
        `<td class="mono">${esc(e.relatedEventId || '—')}</td></tr>`;
      })
        .join('')
    : emptyRow(8, 'Nothing blocked and no exception requests. Quiet is good.');
}

// "3 (aadhaar×2, pan×1)" — counts only, matching what the event carries.
function classSummary(e) {
  const detail = Object.keys(e.classes || {})
    .sort()
    .map((k) => `${k}×${e.classes[k]}`)
    .join(', ');
  const total = e.totalIdentifiers ?? 0;
  return detail ? `${total} (${detail})` : String(total);
}

function emptyRow(cols, text) {
  return `<tr><td colspan="${cols}" class="muted">${esc(text)}</td></tr>`;
}

function showError(message) {
  const el = $('#error');
  el.textContent = `Failed to load data: ${message}`;
  el.classList.remove('hidden');
}

async function load(interactive = false) {
  try {
    const [stats, flagged] = await Promise.all([
      fetchJson('/api/stats?days=30', interactive),
      fetchJson('/api/events?limit=50&flagged=1', interactive),
    ]);
    renderCards(stats);
    renderBySite(stats.bySite);
    renderByClass(stats.byClass);
    renderFlagged(flagged);
    $('#footer').textContent =
      `Metadata only — this service never receives content. ` +
      `Rejected so far: ${stats.ingest.invalidEvents} invalid event(s)` +
      `${stats.ingest.storageFailures ? `, ${stats.ingest.storageFailures} storage failure(s)` : ''}, ` +
      `${stats.ingest.rejectedBatches} rejected batch(es).` +
      (stats.ingest.topRejectionReasons && stats.ingest.topRejectionReasons.length
        ? ` Top reasons: ${stats.ingest.topRejectionReasons
            .map((r) => `${r.reason} (${r.count})`)
            .join(', ')}.`
        : '') +
      ` Updated ${fmtTime(new Date().toISOString())}.`;
    $('#error').classList.add('hidden');
  } catch (err) {
    showError(err?.message || err);
  }
}

$('#refresh').addEventListener('click', () => load(true));
load(true);
setInterval(load, REFRESH_MS);
