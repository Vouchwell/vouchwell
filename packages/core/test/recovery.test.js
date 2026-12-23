import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ProofLog, LogAppender, generateIdentity, cosign, signCheckpoint, verifyBundle, witnessCheckpoint } from '../src/index.js';
import { appendLine, mendTail, replaceFile, readRows } from '../src/files.js';

/**
 * A log after things go wrong around it: a process killed mid-write, a full
 * disk, a missing file, a witness that answers with nonsense. An honest log
 * must come through able to be written to, and must never read as tampered.
 */

const fresh = () => ProofLog.create(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vw-recovery-')), 'log'));
const action = (/** @type {string} */ target = 't') => ({
  actor: { agent: 'a', runtime: 'r', session: 's', principal: 'p' },
  action: { kind: 'tool_call', target, params: { target } },
  decision: { outcome: /** @type {const} */ ('allow'), policy: 'none', rules: [] },
});
const FRAGMENT = '{"v":1,"log":"lg_x","seq":2,"act';

/** @type {[string, (dir: string) => { append: (a: any) => any, checkpoint: () => any }][]} */
const WRITERS = [['ProofLog', (dir) => ProofLog.open(dir)], ['LogAppender', (dir) => LogAppender.open(dir)]];

for (const [name, open] of WRITERS) {
  test(`${name}: a line cut short by a crash is set aside, and the log goes on`, () => {
    const { dir } = fresh();
    const first = open(dir);
    first.append(action('a'));
    first.append(action('b'));
    const file = path.join(dir, 'entries.jsonl');
    fs.appendFileSync(file, FRAGMENT);

    open(dir).append(action('c'));
    const log = ProofLog.open(dir, { readOnly: true });
    assert.equal(log.size, 3);
    assert.deepEqual(log.audit().issues, []);
    assert.equal(fs.readFileSync(`${file}.torn`, 'utf8'), FRAGMENT + '\n', 'kept, not deleted');
  });

  test(`${name}: a writer already open copes with another one dying`, () => {
    const { dir } = fresh();
    const log = open(dir);
    log.append(action('a'));
    fs.appendFileSync(path.join(dir, 'entries.jsonl'), FRAGMENT);
    log.append(action('b'));
    log.checkpoint();
    assert.deepEqual(ProofLog.open(dir, { readOnly: true }).audit().issues, []);
  });

  test(`${name}: a last line missing only its newline is a receipt, and is kept`, () => {
    const { dir } = fresh();
    open(dir).append(action('a'));
    const file = path.join(dir, 'entries.jsonl');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').trimEnd());
    open(dir).append(action('b'));
    const log = ProofLog.open(dir, { readOnly: true });
    assert.equal(log.size, 2);
    assert.deepEqual(log.audit().issues, []);
    assert.ok(!fs.existsSync(`${file}.torn`));
  });

  test(`${name}: half-written checkpoints and salts do not stop the log`, () => {
    const { dir } = fresh();
    const log = open(dir);
    log.append(action('a'));
    log.checkpoint();
    fs.appendFileSync(path.join(dir, 'checkpoints.jsonl'), '{"body":{"lo');
    fs.appendFileSync(path.join(dir, 'salts.jsonl'), '{"seq":1,"par');
    assert.equal(ProofLog.open(dir, { readOnly: true }).checkpoints().length, 1, 'a reader leaves it out');

    log.append(action('b'));
    log.checkpoint();
    const after = ProofLog.open(dir);
    assert.equal(after.checkpoints().length, 2);
    assert.deepEqual(after.audit().issues, []);
    assert.equal(after.reveal(1, 'params', { target: 'b' }), true);
    assert.ok(!fs.existsSync(path.join(dir, 'salts.jsonl.torn')), 'a piece of a salt is not left where shredding would miss it');
    assert.equal(after.shred(() => true), 2);
    assert.equal(after.reveal(1, 'params', { target: 'b' }), false);
  });
}

test('failing to write the salts does not give two receipts one number', () => {
  const log = fresh();
  log.append(action('a'));
  // As a disk that fills between the two writes: the receipt lands, the salt does not.
  const salts = path.join(log.dir, 'salts.jsonl');
  fs.rmSync(salts);
  fs.mkdirSync(salts);
  assert.throws(() => log.append(action('b')));
  fs.rmdirSync(salts);
  log.append(action('c'));
  assert.deepEqual(log.entries.map((r) => r.seq), [0, 1, 2]);
  assert.deepEqual(ProofLog.open(log.dir, { readOnly: true }).audit().issues, []);
});

test('a write that fails partway takes back what it wrote', { skip: process.platform === 'win32' || !fs.existsSync('/dev/full') }, () => {
  assert.throws(() => appendLine('/dev/full', 'x'), /ENOSPC/);
  // A file-size limit makes the second half of a line fail, as a full disk does.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-recovery-'));
  const file = path.join(dir, 'f');
  fs.writeFileSync(file, 'first\n');
  const script = `
    process.on('SIGXFSZ', () => {});
    const { appendLine } = await import(${JSON.stringify(new URL('../src/files.js', import.meta.url).href)});
    try { appendLine(${JSON.stringify(file)}, 'y'.repeat(100000)); process.exit(1); } catch (e) { process.exit(e.code === 'EFBIG' ? 0 : 2); }`;
  const res = spawnSync('bash', ['-c', `ulimit -f 20; exec "${process.execPath}" --input-type=module -e "$0"`, script], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(fs.readFileSync(file, 'utf8'), 'first\n');
});

test('replacing a file keeps its mode, follows a link, and leaves nothing behind', { skip: process.platform === 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-recovery-'));
  const real = path.join(dir, 'real');
  fs.writeFileSync(real, 'old', { mode: 0o600 });
  fs.symlinkSync(real, path.join(dir, 'link'));
  replaceFile(path.join(dir, 'link'), 'new');
  assert.equal(fs.readFileSync(real, 'utf8'), 'new');
  assert.equal(fs.statSync(real).mode & 0o777, 0o600);
  assert.ok(fs.lstatSync(path.join(dir, 'link')).isSymbolicLink());
  assert.deepEqual(fs.readdirSync(dir).sort(), ['link', 'real']);
});

test('mending finds the last newline however far back it is', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vw-recovery-')), 'f');
  fs.writeFileSync(file, `{"a":1}\n${'x'.repeat(200_000)}`);
  assert.equal(mendTail(file)?.bytes, 200_000);
  assert.deepEqual(readRows(file), [{ a: 1 }]);
  assert.equal(mendTail(file), null);
  assert.equal(mendTail(`${file}-missing`), null);
});

test('a log that lost its config is never written over', () => {
  const { dir } = fresh();
  ProofLog.open(dir).append(action('a'));
  const files = () => ['entries.jsonl', 'key.pem', 'salts.jsonl', 'keyring.json'].map((f) => fs.readFileSync(path.join(dir, f), 'utf8'));
  const before = files();
  fs.rmSync(path.join(dir, 'config.json'));
  assert.throws(() => ProofLog.create(dir), /holds a log with receipts in it but no config.json/);
  assert.deepEqual(files(), before);
});

test('a log keeps its own key and salts out of git, wherever it is made', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-recovery-'));
  const git = (/** @type {string[]} */ ...args) => spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  if (git('init', '-q').status !== 0) return;
  ProofLog.create(path.join(root, 'anywhere', 'at-all')).append(action());
  git('add', '-A');
  const staged = git('diff', '--cached', '--name-only').stdout.split('\n').filter(Boolean).map((f) => path.basename(f)).sort();
  assert.deepEqual(staged, ['.gitignore', 'checkpoints.jsonl', 'config.json', 'entries.jsonl', 'keyring.json']);
});

// ── what a witness may leave in a log ────────────────────────────────────

test("a key id is only ever trusted with its own key", () => {
  const log = fresh();
  log.append(action());
  const other = generateIdentity().identity;
  assert.throws(() => log.trustKey(log.config.kid, other.publicKey), /is not the id of that public key/);
  assert.throws(() => log.trustKey(other.kid, 'nonsense'), /not a public key/);
  log.trustKey(other.kid, other.publicKey);
  assert.deepEqual(log.audit().issues, []);
});

test("a signature cannot take the place of the log's own", () => {
  const log = fresh();
  log.append(action());
  const cp = log.checkpoint();
  const witness = generateIdentity().identity;
  log.trustKey(witness.kid, witness.publicKey);
  const good = cosign(cp, witness).sigs.find((s) => s.role === 'witness');
  assert.ok(good);
  assert.throws(() => log.addSignature(1, { ...good, kid: log.config.kid }), /only a witness/);
  assert.throws(() => log.addSignature(1, { ...good, role: 'log' }), /only a witness/);
  assert.throws(() => log.addSignature(1, { ...good, sig: cp.sigs[0].sig }), /does not verify/);
  log.addSignature(1, good);
  assert.deepEqual(log.audit().issues, []);
});

test("a witness's answer is checked before anything keeps it", async () => {
  const log = fresh();
  log.append(action());
  const checkpoint = log.checkpoint();
  const w = generateIdentity().identity;
  const good = cosign(checkpoint, w).sigs.find((s) => s.role === 'witness');
  assert.ok(good);
  const ask = (/** @type {any} */ json) => witnessCheckpoint({
    url: 'https://w.example', token: 't', checkpoint, tree: log.tree, logPublicKey: log.identity.publicKey,
    request: async (method) => (method === 'GET' ? { status: 404, json: { error: { code: 'no_position' } } } : { status: 200, json }),
  });
  const witness = { kid: w.kid, publicKey: w.publicKey };
  assert.deepEqual((await ask({ signature: { ...good, role: 'log' }, witness })).signature, good, 'and labelled as what it is');
  for (const bad of [
    { signature: good, witness: { ...witness, kid: log.config.kid } },
    { signature: { ...good, kid: log.config.kid }, witness },
    { signature: { ...good, sig: checkpoint.sigs[0].sig }, witness },
    { signature: good, witness: { kid: w.kid, publicKey: 'nonsense' } },
  ]) await assert.rejects(ask(bad), { code: 'bad_signature' });
});

test('a checkpoint witnessed under another name does not vouch for this one', () => {
  // An operator with two histories could have them witnessed as two logs,
  // and hand each auditor a bundle labelled with the same name.
  const log = fresh();
  log.append(action());
  const cp = log.checkpoint();
  const witness = generateIdentity().identity;
  const elsewhere = cosign(signCheckpoint(log.identity, { ...cp.body, log: 'lg_second_name' }), witness);
  const bundle = { ...log.bundle(), checkpoints: [elsewhere] };
  const res = verifyBundle(bundle, { minWitnesses: 1, trustedWitnesses: { [witness.kid]: witness.publicKey } });
  assert.equal(res.ok, false);
  assert.match(res.issues.join('\n'), /is for log "lg_second_name"/);
});

test('a checkpoint with a size that is not a number is malformed', () => {
  const log = fresh();
  log.append(action());
  const cp = log.checkpoint();
  const bundle = { ...log.bundle(), checkpoints: [signCheckpoint(log.identity, { ...cp.body, size: /** @type {any} */ ('1') })] };
  assert.match(verifyBundle(bundle).issues.join('\n'), /size must be a whole number/);
});
