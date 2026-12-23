import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ProofLog } from '@vouchwell/core';
import { Hub } from '../../server/src/app.js';
import { FLAGS, parseArgs, checkFlags } from '../src/flags.js';

/**
 * Commands asked for wrongly, and commands run when something they need is
 * missing or broken. In each, doing less than was asked without saying so is
 * the failure: a requirement dropped, a policy not applied, too much erased.
 */

const SRC = fileURLToPath(new URL('../src/', import.meta.url));
const BIN = path.join(SRC, 'bin.js');
const ROOT = path.resolve(SRC, '../../..');
const SERVER = path.join(ROOT, 'examples', 'fake-mcp-server.js');
const SAMPLE = path.join(ROOT, 'site', 'sample.bundle.json');

const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vw-cli-'));
const envFor = (/** @type {string} */ home, extra = {}) => ({ ...process.env, HOME: home, USERPROFILE: home, NO_COLOR: '1', VOUCHWELL_HOOK: '', ...extra });
/** @param {string} cwd @param {string[]} args @param {{ input?: string, env?: object }} [o] */
function vw(cwd, args, o = {}) {
  const res = spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', timeout: 20_000, input: o.input ?? '', env: envFor(cwd, o.env) });
  return { code: res.status, stdout: res.stdout, stderr: res.stderr, out: res.stdout + res.stderr };
}
/** The same, without blocking a hub running in this process. @param {string} cwd @param {string[]} args @param {{ input?: string }} [o] */
function vwAsync(cwd, args, o = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BIN, ...args], { cwd, env: envFor(cwd) });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => resolve({ code, stdout, stderr, out: stdout + stderr }));
    child.stdin.end(o.input ?? '');
  });
}
const CALL = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}\n';
const proxy = (/** @type {string[]} */ ...flags) => ['proxy', ...flags, '--', process.execPath, SERVER];

/** @param {string} dir @param {{ ts?: string, principal?: string, target?: string }[]} calls */
function logWith(dir, calls) {
  const log = ProofLog.create(dir);
  for (const c of calls) {
    log.append(/** @type {any} */ ({
      ts: c.ts, actor: { agent: 'a', runtime: 'r', session: 's', principal: c.principal ?? 'p' },
      action: { kind: 'tool_call', target: c.target ?? 't', params: { of: c.principal } }, decision: { outcome: 'allow', policy: 'none', rules: [] },
    }));
  }
  return log;
}

// ── flags ────────────────────────────────────────────────────────────────

test('a flag a command does not take is an error, not a requirement dropped', () => {
  // This answered "Verified" with no witness required.
  const typo = vw(ROOT, ['check', SAMPLE, '--witneses', '2']);
  assert.equal(typo.code, 2);
  assert.match(typo.stderr, /vw check has no --witneses; did you mean --witnesses\?/);
  assert.doesNotMatch(typo.stdout, /Verified/);

  // Known to another command is not known to this one.
  assert.equal(vw(ROOT, ['verify', '--witnesses', '2']).code, 2);
  assert.match(vw(ROOT, ['check', SAMPLE, '--witnesses']).stderr, /--witnesses needs a value/);
  assert.match(vw(ROOT, ['hook', '--moniter'], { input: '{}' }).stderr, /did you mean --monitor/);
});

test('flags are read as they are meant, wherever they are put', () => {
  assert.equal(JSON.parse(vw(ROOT, ['check', '--json', SAMPLE]).stdout).ok, true, 'a switch does not swallow the file after it');
  assert.deepEqual(parseArgs(['log', '-n', '5', '--json']), { _: ['log'], rest: [], n: '5', json: true });
  assert.equal(parseArgs(['remote', 'add', '--token', '-starts-with-a-dash']).token, '-starts-with-a-dash');
  assert.equal(parseArgs(['proxy', '--monitor=false']).monitor, false);
  assert.equal(parseArgs(['check', 'f', '--log-key', 'a=1', '--log-key=b=2'])['log-key'], 'a=1,b=2', 'two pinned keys are two, not the last');
  assert.deepEqual(parseArgs(['proxy', '--', 'npx', '--yes', 'x']).rest, ['npx', '--yes', 'x']);
  assert.throws(() => parseArgs(['log', '--json=yes']), /on or off/);
  assert.throws(() => checkFlags(parseArgs(['log', '--__proto__', 'x'])), /no --__proto__/);
});

test('every flag the code reads is one some command takes', () => {
  // A flag added to a command and not to FLAGS would be refused as unknown.
  const listed = new Set(Object.values(FLAGS).flat());
  const read = new Set();
  for (const f of fs.readdirSync(SRC)) {
    const text = fs.readFileSync(path.join(SRC, f), 'utf8');
    for (const m of text.matchAll(/\bargs\.([a-zA-Z]+)|\bargs\['([a-z-]+)'\]|(?:dateFlag|wholeFlag)\(args, '([a-z-]+)'/g)) read.add(m[1] ?? m[2] ?? m[3]);
  }
  for (const name of ['help', 'h', 'version', 'v', 'rest', 'map', 'length', 'join', 'slice']) read.delete(name);
  assert.ok(read.size > 40, `found only ${read.size}`);
  assert.deepEqual([...read].filter((f) => !listed.has(f)), []);
});

test('the help names only flags that exist', () => {
  const help = vw(ROOT, ['help']).stdout;
  const known = new Set([...Object.values(FLAGS).flat(), 'help', 'version']);
  assert.deepEqual([...help.matchAll(/--([a-z][a-z-]+)/g)].map((m) => m[1]).filter((f) => !known.has(f)), []);
});

// ── erasing ──────────────────────────────────────────────────────────────

test('shredding by date and person erases that person\'s, not everyone\'s', () => {
  const cwd = temp();
  const log = logWith(path.join(cwd, '.vouchwell'), [
    { ts: '2025-01-01T00:00:00.000Z', principal: 'jo' }, { ts: '2025-01-02T00:00:00.000Z', principal: 'al' },
    { ts: '2026-01-01T00:00:00.000Z', principal: 'jo' },
  ]);
  const res = vw(cwd, ['shred', '--before', '2025-06-01', '--principal', 'jo', '--yes']);
  assert.equal(res.code, 0, res.out);
  assert.match(res.out, /shredded 1 payload commitment/);
  assert.deepEqual([0, 1, 2].map((seq) => Object.keys(log.saltsFor(seq)).length > 0), [false, true, true]);
});

test('shredding refuses what it cannot read rather than guessing', () => {
  const cwd = temp();
  const log = logWith(path.join(cwd, '.vouchwell'), [{}, {}]);
  for (const args of [['--seq', '--yes'], ['--seq', 'one', '--yes'], ['--before', 'last tuesday', '--yes'], ['--yes']]) {
    assert.equal(vw(cwd, ['shred', ...args]).code, 2, args.join(' '));
  }
  assert.deepEqual([0, 1].map((seq) => Object.keys(log.saltsFor(seq)).length > 0), [true, true]);
});

test('making a witness key never replaces one', () => {
  const cwd = temp();
  assert.equal(vw(cwd, ['witness', 'keygen', '--out', 'w']).code, 0);
  const key = fs.readFileSync(path.join(cwd, 'w', 'key.pem'), 'utf8');
  const again = vw(cwd, ['witness', 'keygen', '--out', 'w']);
  assert.equal(again.code, 1);
  assert.match(again.out, /already a witness key/);
  assert.equal(fs.readFileSync(path.join(cwd, 'w', 'key.pem'), 'utf8'), key);
});

// ── the proxy's channel, and its policy ──────────────────────────────────

test("nothing but protocol is written to the proxy's stdout", () => {
  const cwd = temp();
  ProofLog.create(path.join(cwd, '.vouchwell'));
  const res = vw(cwd, proxy(), { input: CALL }); // no policy file
  assert.equal(res.code, 0, res.stderr);
  for (const line of res.stdout.split('\n').filter(Boolean)) assert.equal(JSON.parse(line).jsonrpc, '2.0');
  assert.match(res.stderr, /no policy file/);
  assert.equal(vw(cwd, ['proxy']).stdout, '');
  assert.equal(vw(cwd, ['proxy', '--config', 'missing.json', '--', 'x']).stdout, '');
});

const cleanup = /** @type {(() => Promise<unknown>)[]} */ ([]);
after(async () => { for (const fn of cleanup) await fn(); });

/** A hub, a project connected to it, and the organisation's policy: no queries. */
async function connected() {
  const hub = new Hub({ database: ':memory:', host: '127.0.0.1', checkpointEvery: 0 });
  cleanup.push(() => hub.close());
  const { url } = await hub.listen(0);
  const { id: orgId } = hub.store.createOrg({ slug: 'acme', name: 'Acme' });
  const key = (/** @type {string[]} */ scopes) => hub.auth.createKey({ orgId, name: 'k', scopes }).token;
  const cwd = temp();
  ProofLog.create(path.join(cwd, '.vouchwell'));
  fs.mkdirSync(path.join(cwd, 'home'));
  fs.mkdirSync(path.join(cwd, '.vouchwell'), { recursive: true });
  const remotes = (/** @type {object} */ r) => fs.writeFileSync(path.join(cwd, '.vouchwell', 'credentials.json'), JSON.stringify(r));
  remotes({ default: { url, token: key(['receipts:write', 'logs:write', 'logs:read', 'policies:read']) } });
  const res = await fetch(`${url}/v1/policies/default`, {
    method: 'POST', headers: { authorization: `Bearer ${key(['policies:write'])}`, 'content-type': 'application/json' },
    body: JSON.stringify({ policy: { version: 1, name: 'org', rules: [{ id: 'org.no-queries', when: { target: 'query' }, then: 'deny' }] } }),
  });
  assert.equal(res.status, 200);
  const rules = () => ProofLog.open(path.join(cwd, '.vouchwell'), { readOnly: true }).entries.at(-1)?.decision.rules;
  return { hub, url, cwd, remotes, rules, orgId };
}

test("a hub outage does not change an agent's policy", async () => {
  const t = await connected();
  assert.match((await vwAsync(t.cwd, proxy(), { input: CALL })).stderr, /policy default v1/);
  assert.deepEqual(t.rules(), ['org.no-queries']);

  await t.hub.close();
  // The starter policy `vw init` writes would have allowed this.
  fs.writeFileSync(path.join(t.cwd, 'vouchwell.policy.json'), '{ "version": 1 }');
  const down = await vwAsync(t.cwd, proxy(), { input: CALL });
  assert.match(down.stderr, /using the copy fetched/);
  assert.deepEqual(t.rules(), ['org.no-queries']);
});

test('with no copy of the policy and no local one, the proxy does not start unenforced', async () => {
  const t = await connected();
  await t.hub.close();
  const res = await vwAsync(t.cwd, proxy(), { input: CALL });
  assert.equal(res.code, 1);
  assert.equal(res.stdout, '');
  assert.match(res.stderr, /refusing to start/);
  assert.equal(t.rules(), undefined, 'nothing ran');

  fs.writeFileSync(path.join(t.cwd, 'vouchwell.policy.json'), '{ "version": 1 }');
  const local = await vwAsync(t.cwd, proxy(), { input: CALL });
  assert.equal(local.code, 0, local.stderr);
  assert.match(local.stderr, /using the local file/);
});

test('a hub asked for by a name that is not there, or credentials that cannot be read, stop the proxy', async () => {
  const t = await connected();
  const typo = await vwAsync(t.cwd, proxy('--remote', 'defualt'), { input: CALL });
  assert.equal(typo.code, 1);
  assert.match(typo.stderr, /no remote "defualt" \(have: default\)/);

  fs.writeFileSync(path.join(t.cwd, '.vouchwell', 'credentials.json'), '{ "default": {');
  const broken = await vwAsync(t.cwd, proxy(), { input: CALL });
  assert.equal(broken.code, 1);
  assert.match(broken.stderr, /cannot be read as JSON/);
  assert.equal(t.rules(), undefined);
});

test('vw push ships the log the config names', async () => {
  const t = await connected();
  logWith(path.join(t.cwd, 'audit'), [{}, {}, {}]);
  fs.writeFileSync(path.join(t.cwd, 'vouchwell.config.json'), JSON.stringify({ log: 'audit', remoteLog: 'payments' }));
  const res = await vwAsync(t.cwd, ['push']);
  assert.equal(res.code, 0, res.out);
  assert.equal(t.hub.store.logBySlug(t.orgId, 'payments').size, 3);
  const verified = await vwAsync(t.cwd, ['remote-verify', 'payments']);
  assert.equal(verified.code, 1, 'an agent key may not read receipts back');
});

// ── reading ──────────────────────────────────────────────────────────────

test('vw keys --json is what --log-keys reads', () => {
  const cwd = temp();
  logWith(path.join(cwd, '.vouchwell'), [{}]);
  fs.writeFileSync(path.join(cwd, 'keys.json'), vw(cwd, ['keys', '--json']).stdout);
  assert.equal(vw(cwd, ['export', 'e.json']).code, 0);
  assert.equal(vw(cwd, ['check', 'e.json', '--log-keys', 'keys.json']).code, 0);
  assert.equal(vw(cwd, ['check', SAMPLE, '--log-keys', 'keys.json']).code, 1);
});

test('vw log says the day when more than one is shown, and refuses a count that is not one', () => {
  const cwd = temp();
  logWith(path.join(cwd, '.vouchwell'), [{ ts: '2025-03-04T05:06:07.000Z' }, {}]);
  assert.match(vw(cwd, ['log']).stdout, /2025-03-04 05:06:07/);
  assert.match(vw(cwd, ['log', '-n', '1']).stdout, /showing 1 of 2/);
  for (const n of ['0', 'ten', '-5']) assert.equal(vw(cwd, ['log', '--tail', n]).code, 2, n);
});

test('what an agent named a tool cannot repaint the terminal', () => {
  const cwd = temp();
  const target = 'evil\u001b[2K\u001b[1A';
  logWith(path.join(cwd, '.vouchwell'), [{ target }]);
  fs.writeFileSync(path.join(cwd, 'p.json'), '{ "version": 1, "defaults": { "outcome": "deny" } }');
  for (const args of [['log'], ['stats'], ['verify'], ['policy', 'test', 'p.json'], ['prove', '0']]) {
    assert.doesNotMatch(vw(cwd, args).out, /\u001b/, args.join(' '));
  }
});

// ── hooks ────────────────────────────────────────────────────────────────

const event = (/** @type {string} */ name, /** @type {object} */ input, id = 't1') =>
  JSON.stringify({ hook_event_name: name, session_id: 's', tool_name: 'mcp__stripe__refund', tool_use_id: id, tool_input: input });

test('a budget covers what a coding agent spends through MCP servers', () => {
  const cwd = temp();
  fs.writeFileSync(path.join(cwd, 'vouchwell.config.json'), JSON.stringify({ metrics: { '*stripe*': { usd: 'params.amount' } } }));
  fs.writeFileSync(path.join(cwd, 'vouchwell.policy.json'), JSON.stringify({ version: 1, budgets: [{ id: 'cap', field: 'metrics.usd', limit: 100, then: 'deny' }] }));
  const refund = (/** @type {unknown} */ amount, /** @type {string} */ id) => {
    const pre = vw(cwd, ['hook'], { input: event('PreToolUse', { amount }, id) });
    if (!pre.stdout) vw(cwd, ['hook'], { input: event('PostToolUse', { amount }, id) });
    return pre.stdout ? 'refused' : 'ran';
  };
  assert.deepEqual([refund(60, 'a'), refund(60, 'b'), refund(40, 'c'), refund('9,000', 'd')], ['ran', 'refused', 'ran', 'refused']);
  assert.match(vw(cwd, ['stats']).stdout, /usd\s+100\.00/, 'counted once, not again on the outcome');
});

test('installing again changes the hook rather than adding another, and uninstalling finds it', () => {
  const cwd = temp();
  const hooks = () => {
    const { hooks: h } = JSON.parse(fs.readFileSync(path.join(cwd, '.claude', 'settings.json'), 'utf8'));
    return (h?.PreToolUse ?? []).flatMap((/** @type {any} */ g) => g.hooks.map((/** @type {any} */ x) => x.command));
  };
  vw(cwd, ['hook', 'install', '--monitor']);
  assert.deepEqual(hooks(), ['vw hook --monitor']);
  vw(cwd, ['hook', 'install']);
  assert.deepEqual(hooks(), ['vw hook']);
  vw(cwd, ['hook', 'install', '--monitor']);
  vw(cwd, ['hook', 'uninstall']);
  assert.deepEqual(hooks(), []);
});

test('a log a hook made earlier gets its key kept out of git', () => {
  const cwd = temp();
  const dir = path.join(cwd, '.vouchwell');
  ProofLog.create(dir);
  fs.rmSync(path.join(dir, '.gitignore'));
  vw(cwd, ['hook'], { input: event('PreToolUse', {}) });
  assert.match(fs.readFileSync(path.join(dir, '.gitignore'), 'utf8'), /^key\.pem$/m);
});
