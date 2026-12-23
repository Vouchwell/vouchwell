import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ProofLog } from '@vouchwell/core';
import { Hub } from '../src/app.js';
import { Store } from '../src/store.js';
import { openDatabase } from '../src/db.js';
import { prune } from '../src/backup.js';
import { formatBatch } from '../src/streams.js';
import { commandSigner, signerFor } from '../src/signer.js';
import { numberFrom, every } from '../src/env.js';

/**
 * Running a hub for months: bad settings, damaged rows, big logs, quiet logs,
 * a key store that misbehaves, a restart while agents are waiting.
 */

const BIN = fileURLToPath(new URL('../src/bin.js', import.meta.url));
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vw-ops-'));
const open = { capacity: 1e6, refillPerSec: 1e6 };

/** A hub with one organisation, and a function that pushes `n` receipts to a log. */
function setup(config = {}) {
  const hub = new Hub({ database: ':memory:', host: '127.0.0.1', checkpointEvery: 0, ingestRate: open, apiRate: open, ...config });
  const { id: orgId } = hub.store.createOrg({ slug: 'acme', name: 'Acme' });
  /** @type {Record<string, { log: ProofLog, row: any }>} */
  const logs = {};
  const push = (/** @type {string} */ slug, /** @type {number} */ n) => {
    if (!logs[slug]) {
      const log = ProofLog.create(temp());
      const { kid, publicKey } = log.identity;
      logs[slug] = { log, row: hub.store.createLog({ orgId, slug, canonical: log.logId, kid, publicKey }) };
    }
    const { log, row } = logs[slug];
    const from = log.size;
    for (let i = 0; i < n; i++) {
      log.append({
        actor: { agent: 'a', runtime: 'r', session: 's', principal: 'p@acme.test' },
        action: { kind: 'tool_call', target: 'crm.read', params: { i } },
        decision: { outcome: 'allow', policy: 'none', rules: [] },
      });
    }
    hub.store.ingest({ orgId, logId: row.id, receipts: log.entries.slice(from) });
    return row.id;
  };
  return { hub, orgId, push };
}

// ── settings ─────────────────────────────────────────────────────────────

test('bootstrap shows the admin password only when it made one', () => {
  const bootstrap = (/** @type {Record<string, string>} */ env) => {
    const res = spawnSync(process.execPath, ['--no-warnings', BIN, 'bootstrap'], {
      env: { ...process.env, VOUCHWELL_ADMIN_PASSWORD: '', ...env, VOUCHWELL_DB: path.join(temp(), 'hub.db') }, encoding: 'utf8',
    });
    assert.equal(res.status, 0, res.stderr);
    return res.stdout + res.stderr;
  };
  // Chosen by the operator: this output is often a container's log.
  const chosen = bootstrap({ VOUCHWELL_ADMIN_PASSWORD: 'correct-horse-battery' });
  assert.doesNotMatch(chosen, /correct-horse/);
  assert.match(chosen, /password .*VOUCHWELL_ADMIN_PASSWORD/);
  // Set but empty is not a password: one is made, and shown this once.
  assert.match(bootstrap({}), /password\s+(\x1b\[\d+m)?[\w-]{12}/);
});

test('a numeric setting that is not a number is an error, naming it', () => {
  assert.equal(numberFrom('X', { fallback: 6, env: {} }), 6);
  assert.equal(numberFrom('X', { fallback: 6, env: { X: ' ' } }), 6);
  assert.equal(numberFrom('X', { env: { X: '0.5' } }), 0.5);
  for (const X of ['six', '-1', '1h', 'Infinity']) assert.throws(() => numberFrom('X', { env: { X } }), /X must be a number/);

  const res = spawnSync(process.execPath, ['--no-warnings', BIN, 'serve'], {
    encoding: 'utf8', timeout: 20_000,
    env: { ...process.env, VOUCHWELL_DB: path.join(temp(), 'v.db'), VOUCHWELL_RETENTION_SWEEP_MINUTES: 'hourly' },
  });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /VOUCHWELL_RETENTION_SWEEP_MINUTES must be a number/);
});

test('pruning backups never deletes them all', () => {
  const dir = temp();
  for (const f of ['a.db', 'b.db']) fs.writeFileSync(path.join(dir, f), '');
  for (const keep of [NaN, 0, -1, 1.5]) assert.throws(() => prune(dir, keep), /whole number/);
  assert.equal(fs.readdirSync(dir).length, 2);
  assert.equal(prune(dir, 1).length, 1);
});

test('a very long interval does not become a very short one', async () => {
  let ran = 0;
  const timer = every(60 * 86_400_000, 'test', () => { ran++; }); // 60 days overflows a timer
  await new Promise((r) => setTimeout(r, 50));
  clearInterval(timer);
  assert.equal(ran, 0);
});

// ── the hub checking itself ──────────────────────────────────────────────

test('a stored receipt that is not JSON is a finding, not a crash', async () => {
  const { hub, orgId, push } = setup();
  const id = push('damaged', 5);
  hub.db.prepare("UPDATE receipts SET body = 'not json' WHERE log_id = ? AND seq = 2").run(id);
  const res = hub.store.audit(orgId, id);
  assert.equal(res.ok, false);
  assert.ok(res.issues.some((i) => i.seq === 2 && /not readable/.test(i.message)), JSON.stringify(res.issues));
  await hub.close();
});

test('an audit lets other work through, and agrees with the one that does not', async () => {
  const { hub, orgId, push } = setup();
  const id = push('big', 700);
  let turns = 0;
  let going = true;
  const tick = () => { turns++; if (going) setImmediate(tick); };
  setImmediate(tick);
  const res = await hub.store.auditAsync(orgId, id);
  going = false;
  assert.ok(turns >= 2, `other work ran ${turns} time(s) while 700 receipts were checked`);
  assert.deepEqual(res, hub.store.audit(orgId, id));
  assert.equal(res.ok, true);

  hub.db.prepare('DELETE FROM receipts WHERE log_id = ? AND seq = 600').run(id);
  assert.deepEqual(await hub.store.auditAsync(orgId, id), hub.store.audit(orgId, id));
  assert.equal(hub.store.audit(orgId, id).ok, false);
  await hub.close();
});

test('receipts arriving during an audit are not mistaken for tampering', async () => {
  const { hub, orgId, push } = setup();
  const id = push('busy', 600);
  const auditing = hub.store.auditAsync(orgId, id);
  push('busy', 10);
  assert.deepEqual((await auditing).issues, []);
  await hub.close();
});

// ── checkpoints ──────────────────────────────────────────────────────────

test('a quiet log is checkpointed on its own count, not another log\'s', async () => {
  const { hub, orgId, push } = setup({ checkpointEvery: 10 });
  const { url } = await hub.listen(0);
  const token = hub.auth.createKey({ orgId, name: 'a', scopes: ['receipts:write'] }).token;
  const quiet = push('quiet', 1);
  const busy = push('busy', 1);
  // Through the API, which is where checkpoints are triggered.
  const send = async (/** @type {string} */ slug, /** @type {any} */ log, /** @type {number} */ n) => {
    const from = log.size;
    for (let i = 0; i < n; i++) {
      log.append({
        actor: { agent: 'a', runtime: 'r', session: 's', principal: 'p' },
        action: { kind: 'tool_call', target: 't', params: {} }, decision: { outcome: 'allow', policy: 'none', rules: [] },
      });
    }
    const res = await fetch(`${url}/v1/logs/${slug}/receipts`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ receipts: log.entries.slice(from) }),
    });
    assert.equal(res.status, 200);
  };
  const make = (/** @type {string} */ slug) => {
    const log = ProofLog.create(temp());
    hub.store.createLog({ orgId, slug, canonical: log.logId, kid: log.identity.kid, publicKey: log.identity.publicKey });
    return log;
  };
  const [a, b] = [make('a'), make('b')];
  await send('a', a, 9);
  await send('b', b, 1);
  await Promise.allSettled([...hub._background]);
  const covered = (/** @type {string} */ slug) => hub.store.checkpointedSize(hub.store.logBySlug(orgId, slug).id);
  assert.deepEqual([covered('a'), covered('b')], [0, 0], 'ten receipts between them, neither has ten');
  await send('a', a, 1);
  await Promise.allSettled([...hub._background]);
  assert.deepEqual([covered('a'), covered('b')], [10, 0]);

  // And the scheduled sweep covers whatever has not reached its count.
  await hub.checkpointStale();
  assert.equal(covered('b'), 1);
  assert.equal(hub.store.checkpointedSize(quiet), 1);
  assert.equal(hub.store.checkpointedSize(busy), 1);
  await hub.close();
});

// ── retention ────────────────────────────────────────────────────────────

test('retention goes by when a receipt arrived too, and covers approval requests', async () => {
  const { hub, orgId, push } = setup();
  const id = push('old', 3);
  // Dated far ahead by the agent, received long ago by the hub.
  hub.db.prepare("UPDATE receipts SET ts = '2999-01-01T00:00:00.000Z', received_at = '2020-01-01T00:00:00.000Z' WHERE log_id = ? AND seq = 1").run(id);
  const ask = (/** @type {string} */ approval, /** @type {string} */ at) => hub.db
    .prepare(`INSERT INTO approvals(id, org_id, log_id, target, params, reason, principal, agent, session, requested_at, expires_at)
              VALUES(?, ?, ?, 'mail.send', '{"to":"Jo Bloggs"}', '', 'p', 'a', 's', ?, ?)`)
    .run(approval, orgId, id, at, at);
  ask('apr_old', '2020-01-01T00:00:00.000Z');
  ask('apr_new', new Date().toISOString());

  hub.store.setRetention(orgId, { days: 30 });
  assert.equal(hub.store.pruneExpired()[0].pruned, 1);
  assert.equal(hub.store.receipt(orgId, id, 1).body, '');
  assert.deepEqual(hub.db.prepare('SELECT id FROM approvals').all().map((r) => r.id), ['apr_new']);
  assert.equal(hub.store.audit(orgId, id).ok, true);
  const event = hub.store.events(orgId, 1)[0];
  assert.deepEqual(JSON.parse(String(event.meta)).approvals, 1);
  await hub.close();
});

// ── event streams ────────────────────────────────────────────────────────

test('a receipt with no usable timestamp cannot hold up an event stream', async () => {
  const { hub, orgId, push } = setup();
  const id = push('odd', 2);
  hub.db.prepare("UPDATE receipts SET ts = 'whenever' WHERE log_id = ? AND seq = 0").run(id);
  /** @type {any[]} */
  const sent = [];
  hub.streams._send = async (d, events) => { sent.push(JSON.parse(formatBatch(d, events).body)); };
  hub.streams.save(orgId, [{ name: 'otel', type: 'otlp', url: 'https://otel.example.com', receipts: 'all', audit: false }], new Set(['otel']));
  const [status] = await hub.streams.flush(orgId);
  assert.equal(status.pending, 0, status.lastError ?? '');
  assert.equal(sent[0].resourceLogs[0].scopeLogs[0].logRecords.length, 2);
  await hub.close();
});

// ── key stores ───────────────────────────────────────────────────────────

test('a signer command that exits without reading its input is an error, not a crash', async () => {
  const { publicKey } = ProofLog.create(temp()).identity;
  const signer = commandSigner({ command: process.execPath, args: ['-e', 'process.exit(3)'], publicKey });
  // Larger than a pipe holds, so the write is still going when it exits.
  await assert.rejects(signer.sign(Buffer.alloc(4 * 1024 * 1024)), /exited 3/);
});

test('a signature that does not verify is never stored as a checkpoint', async () => {
  const dir = temp();
  const script = path.join(dir, 'bad-signer.mjs');
  fs.writeFileSync(script, "process.stdin.resume(); process.stdin.on('end', () => process.stdout.write('ab'.repeat(64)));");
  const { publicKey } = ProofLog.create(temp()).identity;
  const { hub, orgId, push } = setup({
    env: { VOUCHWELL_HUB_SIGNER: 'command', VOUCHWELL_HUB_SIGNER_COMMAND: process.execPath, VOUCHWELL_HUB_SIGNER_ARGS: script, VOUCHWELL_HUB_PUBLIC_KEY: publicKey },
  });
  const id = push('signed-badly', 1);
  await assert.rejects(hub.store.checkpoint(orgId, id, hub.hubSigner), /does not verify/);
  assert.equal(hub.store.checkpointedSize(id), 0);
  await hub.close();
});

test('going back from a KMS to local keys uses the key the hub had before', () => {
  const store = new Store(openDatabase(':memory:'));
  const local = signerFor(store, 'hub', {});
  const { publicKey } = ProofLog.create(temp()).identity;
  const kms = { VOUCHWELL_SIGNER: 'command', VOUCHWELL_SIGNER_COMMAND: 'kms-sign', VOUCHWELL_PUBLIC_KEY: publicKey };
  const external = signerFor(store, 'hub', kms);
  assert.equal(store.activeServerKey('hub').kid, external.kid);

  assert.equal(signerFor(store, 'hub', {}).kid, local.kid);
  assert.equal(store.activeServerKey('hub').kid, local.kid);
  signerFor(store, 'hub', kms);
  assert.equal(store.activeServerKey('hub').kid, external.kid, 'and back again');
  assert.equal(store.serverKeys().filter((k) => k.retired_at === null).length, 1);
});

// ── stopping ─────────────────────────────────────────────────────────────

test('stopping answers agents waiting on an approval instead of waiting them out', async () => {
  const { hub, orgId, push } = setup();
  const { url } = await hub.listen(0);
  push('waits', 1);
  const token = hub.auth.createKey({ orgId, name: 'a', scopes: ['receipts:write'] }).token;
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const { id } = await (await fetch(`${url}/v1/approvals`, { method: 'POST', headers, body: JSON.stringify({ log: 'waits', target: 't' }) })).json();
  const waiting = fetch(`${url}/v1/approvals/${id}?wait=55`, { headers }).then((r) => r.json());
  while (hub.approvalBus.listenerCount(id) === 0) await new Promise((r) => setTimeout(r, 5));

  const started = Date.now();
  await Promise.all([hub.close(), waiting.then((a) => assert.equal(a.status, 'pending'))]);
  assert.ok(Date.now() - started < 4000, `took ${Date.now() - started} ms`);
});
