import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { ProofLog } from '@vouchwell/core';
import { RemoteSink, hubApprover, retryAfterMs } from '@vouchwell/proxy/remote';
import { Hub } from '../src/app.js';

/**
 * Getting receipts to a hub that is down, slow, strict about size, or not the
 * hub it was. The local log is the record throughout; what is under test is
 * that the hub ends up with all of it, or that a person hears why not.
 */

const open = { capacity: 1e6, refillPerSec: 1e6 };
/** @type {(() => Promise<unknown>)[]} */
const cleanup = [];
after(async () => { for (const fn of cleanup) await fn(); });

async function hubAt(port = 0, config = {}) {
  const hub = new Hub({ database: ':memory:', host: '127.0.0.1', checkpointEvery: 0, apiRate: open, ingestRate: open, ...config });
  const { id } = hub.store.createOrg({ slug: 'acme', name: 'Acme' });
  const { url } = await hub.listen(port);
  cleanup.push(() => hub.close());
  return { hub, url, org: id, key: (/** @type {string[]} */ scopes) => hub.auth.createKey({ orgId: id, name: 'k', scopes }).token };
}

/** A server that answers with whatever `handler` says. */
async function fake(/** @type {(req: http.IncomingMessage, body: any) => { status: number, json?: any, headers?: any } | null} */ handler) {
  const server = http.createServer(async (req, res) => {
    let text = '';
    for await (const c of req) text += c;
    const a = handler(req, text ? JSON.parse(text) : null);
    if (!a) return req.socket.destroy();
    res.writeHead(a.status, { 'content-type': 'application/json', ...a.headers }).end(JSON.stringify(a.json ?? {}));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  cleanup.push(() => new Promise((r) => { server.closeAllConnections(); server.close(r); }));
  return `http://127.0.0.1:${/** @type {import('node:net').AddressInfo} */ (server.address()).port}`;
}

function logOf(/** @type {number} */ n, size = 10) {
  const log = ProofLog.create(fs.mkdtempSync(path.join(os.tmpdir(), 'vw-ship-')));
  for (let i = 0; i < n; i++) {
    log.append({
      actor: { agent: 'a', runtime: 'r', session: 's', principal: 'p' },
      action: { kind: 'tool_call', target: 't', params: { text: 'x'.repeat(size) } },
      decision: { outcome: 'allow', policy: 'none', rules: [] },
    });
  }
  return log;
}
const AGENT = ['receipts:write', 'logs:write', 'logs:read', 'policies:read'];
const until = async (/** @type {() => boolean} */ done, ms = 8000) => {
  for (const end = Date.now() + ms; !done() && Date.now() < end;) await new Promise((r) => setTimeout(r, 10));
  assert.ok(done(), 'timed out');
};

test('a hub that was down when the agent started gets the backlog when it is back', async () => {
  const first = await hubAt();
  const port = Number(new URL(first.url).port);
  await first.hub.close();

  const log = logOf(3);
  /** @type {string[]} */
  const said = [];
  const sink = new RemoteSink({ url: first.url, token: 'pwk_x.y', log: 'late', localLog: log, flushMs: 20, onLog: (_l, m) => said.push(m) });
  assert.equal(await sink.connect(), false);
  sink.start();
  const back = await hubAt(port);
  sink.token = back.key(AGENT);
  await until(() => sink.status().behind === 0);
  assert.equal(sink.shipped, 3);
  assert.match(said[0], /recording locally and retrying/);
  assert.equal(await sink.stop(), 0);
});

test('receipts too large to send together are sent apart', async () => {
  const { url, key, hub, org } = await hubAt(0, { maxBodyBytes: 40_000 });
  const log = logOf(12, 9_000);
  const sink = new RemoteSink({ url, token: key(AGENT), log: 'bulky', localLog: log });
  assert.equal(await sink.connect(), true);
  assert.equal(await sink.flush(), 12);
  assert.equal(hub.store.logBySlug(org, 'bulky').size, 12);

  const huge = logOf(1, 60_000);
  /** @type {string[]} */
  const said = [];
  const stuck = new RemoteSink({ url, token: key(AGENT), log: 'huge', localLog: huge, onLog: (_l, m) => said.push(m) });
  await stuck.connect();
  await stuck.flush();
  assert.equal(stuck.fatal, true, 'one that can never fit is said, not retried for ever');
  assert.match(said.join('\n'), /receipt 0 is larger than the hub accepts/);
});

test('a batch is bounded by size before the hub has to refuse it', () => {
  const sink = new RemoteSink({ url: 'http://x', token: 't', log: 'l', localLog: logOf(20, 600_000) });
  const batch = sink._nextBatch();
  assert.ok(batch.length > 0 && batch.length < 10, `${batch.length} receipts`);
});

test('a log shorter than the hub\'s copy of it is an alarm, not "in sync"', async () => {
  const { url, key } = await hubAt();
  const log = logOf(5);
  const token = key(AGENT);
  const sink = new RemoteSink({ url, token, log: 'cut', localLog: log });
  await sink.connect();
  await sink.flush();

  const file = path.join(log.dir, 'entries.jsonl');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').split('\n').slice(0, 3).join('\n') + '\n');
  /** @type {string[]} */
  const said = [];
  const again = new RemoteSink({ url, token, log: 'cut', localLog: ProofLog.open(log.dir), onLog: (_l, m) => said.push(m) });
  assert.equal(await again.connect(), false);
  assert.equal(again.fatal, true);
  assert.match(said.join('\n'), /holds 5 receipts for "cut" and this log has only 3/);
});

test('a refusal that will not change is said once, and not retried as an outage', async () => {
  const { url, key } = await hubAt();
  /** @type {string[]} */
  const said = [];
  const refused = (/** @type {string} */ token, /** @type {ProofLog} */ localLog, log = 'l') =>
    new RemoteSink({ url, token, log, localLog, onLog: (_l, m) => said.push(m) });
  const bad = refused('pwk_nope.nope', logOf(1));
  assert.equal(await bad.connect(), false);
  assert.equal(bad.fatal, true);

  // One log, already here under another name.
  const log = logOf(1);
  assert.equal(await refused(key(AGENT), log, 'its-name').connect(), true);
  const renamed = refused(key(AGENT), log, 'another-name');
  assert.equal(await renamed.connect(), false);
  assert.match(String(renamed.lastError?.message), /--name its-name/);

  // A key that may only push still can, to a log that is registered.
  const pushOnly = refused(key(['receipts:write', 'logs:read']), log, 'its-name');
  assert.equal(await pushOnly.connect(), true);
  assert.equal(await pushOnly.flush(), 1);
});

test('an answer that is not progress is not asked for again at once', async () => {
  let posts = 0;
  const url = await fake((req) => {
    if (req.method === 'POST' && req.url?.endsWith('/receipts')) { posts++; return { status: 200, json: { size: 0, accepted: 0 } }; }
    return { status: 200, json: { size: 0 } };
  });
  const sink = new RemoteSink({ url, token: 't', log: 'l', localLog: logOf(1) });
  await sink.connect();
  assert.equal(await sink.flush(), 0);
  assert.equal(posts, 1);
  assert.equal(sink.failures, 1);
});

test('Retry-After is read as seconds or a date, and kept within reason', async () => {
  assert.equal(retryAfterMs('5'), 5000);
  assert.equal(retryAfterMs('86400'), 60_000);
  assert.equal(retryAfterMs('0'), 1000);
  assert.equal(retryAfterMs(null), 2000);
  assert.equal(retryAfterMs('soon'), 2000);
  const at = retryAfterMs(new Date(Date.now() + 20_000).toUTCString());
  assert.ok(at > 15_000 && at <= 20_000, String(at));

  // And stopping does not wait out a busy hub.
  const url = await fake((req) => (req.url?.endsWith('/receipts')
    ? { status: 429, headers: { 'retry-after': '30' } } : { status: 200, json: { size: 0 } }));
  const sink = new RemoteSink({ url, token: 't', log: 'l', localLog: logOf(1) });
  await sink.connect();
  const started = Date.now();
  assert.equal(await sink.stop(1000), 1);
  assert.ok(Date.now() - started < 3000);
});

// ── approvals ────────────────────────────────────────────────────────────

const ask = { target: 't', params: {}, reason: '', rules: [], actor: { principal: 'p', agent: 'a', session: 's' } };

test('a dropped connection while waiting for an answer is not an answer', async () => {
  let polls = 0;
  const url = await fake((req) => {
    if (req.method === 'POST') return { status: 200, json: { id: 'apr_1' } };
    polls++;
    if (polls === 1) return null;
    if (polls === 2) return { status: 502 };
    return { status: 200, json: { status: 'approved', decidedBy: 'dana@acme.test' } };
  });
  const verdict = await hubApprover({ url, token: 't', log: 'l', timeoutMs: 20_000 })(ask);
  assert.deepEqual([verdict.approved, verdict.by, polls], [true, 'dana@acme.test', 3]);
});

test('a hub that will never answer is a denial that says so', async () => {
  const url = await fake((req) => (req.method === 'POST' ? { status: 200, json: { id: 'apr_1' } } : { status: 403 }));
  const verdict = await hubApprover({ url, token: 't', log: 'l', timeoutMs: 20_000 })(ask);
  assert.deepEqual([verdict.approved, verdict.by], [false, 'policy:approver-error']);
  assert.match(String(verdict.note), /HTTP 403/);

  const silent = await fake((req) => (req.method === 'POST' ? { status: 200, json: { id: 'apr_1' } } : null));
  const late = await hubApprover({ url: silent, token: 't', log: 'l', timeoutMs: 1200 })(ask);
  assert.deepEqual([late.approved, late.by], [false, 'policy:timeout']);
});

test('a request leaves the inbox when the agent stops waiting for it', async () => {
  const { hub, url, key } = await hubAt(0, { approvalTtlSeconds: 900 });
  const token = key(AGENT);
  await new RemoteSink({ url, token, log: 'l', localLog: logOf(1) }).connect();
  const verdict = await hubApprover({ url, token, log: 'l', timeoutMs: 1000 })(ask);
  assert.equal(verdict.approved, false);
  const row = hub.db.prepare('SELECT id, requested_at, expires_at FROM approvals').get();
  assert.equal(Date.parse(String(row.expires_at)) - Date.parse(String(row.requested_at)) <= 1100, true);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(hub._decideApproval(String(hub.store.orgBySlug('acme').id), String(row.id), { approved: true, by: 'x', byKind: 'user', note: '', via: 'api' }).outcome, 'expired');
});
