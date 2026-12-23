import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact } from '../src/redact.js';

test('hostile text is scanned in linear time', () => {
  // Redaction runs on every recorded call, so text an agent passes along
  // must not be able to stall it. The email pattern took 26 seconds on this.
  for (const s of ['1-'.repeat(100_000) + 'x', 'a.'.repeat(100_000) + '.', 'a@a.'.repeat(50_000)]) {
    const t = performance.now();
    redact({ s });
    assert.ok(performance.now() - t < 2000, `${s.slice(0, 8)}… took ${Math.round(performance.now() - t)} ms`);
  }
});

test('ordinary email addresses are still found', () => {
  const { value, findings } = redact({ to: 'write to dana.o+ops@mail.acme-corp.example today' });
  assert.deepEqual(findings.map((f) => f.type), ['email']);
  assert.doesNotMatch(value.to, /dana/);
});

/** Assembled here, so no key-shaped string is in the repository. */
const fill = (/** @type {string} */ prefix, /** @type {number} */ n, chars = 'aB3dE5fG7h') => prefix + chars.repeat(Math.ceil(n / chars.length)).slice(0, n);
const PEM = (/** @type {string} */ body, end = true) =>
  ['-----BEGIN', 'PRIVATE KEY-----\n'].join(' ') + body + (end ? ['\n-----END', 'PRIVATE KEY-----'].join(' ') : '');

test('a private key is masked whole, not just its first line', () => {
  // Previews are signed into receipts and cannot be taken out again.
  for (const text of [PEM('MC4CAQAwBQYDK2VwBCIEISECRET'), PEM('MC4CAQAwBQYDK2VwBCIEISECRET', false)]) {
    const { value, findings } = redact({ body: `before ${text}` });
    assert.equal(value.body, 'before [redacted:private_key_block]');
    assert.deepEqual(findings.map((f) => f.type), ['private_key_block']);
  }
  const two = redact(`${PEM('ONE')} and ${PEM('TWO')} after`).value;
  assert.equal(two, '[redacted:private_key_block] and [redacted:private_key_block] after');
});

test('the credentials agents handle most are recognised', () => {
  const samples = {
    github_token: fill('github_pat_', 82), gitlab_token: fill('glpat-', 20), npm_token: fill('npm_', 36),
    pypi_token: fill('pypi-AgE', 80), huggingface_token: fill('hf_', 34), slack_token: fill('xapp-1-', 30),
    webhook_secret: fill('whsec_', 32), google_oauth: fill('ya29.', 60), sendgrid_key: `${fill('SG.', 22)}.${fill('', 43)}`,
    digitalocean_token: fill('dop_v1_', 64, 'a1b2c3d4e5f6'), vault_token: fill('hvs.', 40),
    vouchwell_key: `${fill('pwk_', 24, 'a1b2c3')}.${fill('', 32)}`,
    slack_webhook: `https://hooks.slack.com/services/T00000000/B00000000/${fill('', 24)}`,
    aws_secret_key: `export AWS_SECRET_ACCESS_KEY=${fill('', 40)}`,
    basic_auth: `Authorization: Basic ${Buffer.from('deploy:hunter2').toString('base64')}`,
    url_credentials: 'psql postgres://app:hunter2@db.internal/prod',
  };
  for (const [type, text] of Object.entries(samples)) {
    const { value, findings } = redact({ command: text });
    assert.deepEqual(findings.map((f) => f.type), [type], text);
    assert.equal(findings[0].severity, 'secret');
    assert.match(value.command, new RegExp(`\\[redacted:${type}`));
  }
  // A webhook's host and path are often separate arguments; the path is the secret.
  for (const path of ['/services/T0ABC1234/B0ABC1234/', '/workflows/T0ABC1234/A0ABC1234/4012/', '/triggers/T0ABC1234/4012/']) {
    assert.deepEqual(redact({ host: 'hooks.slack.com', path: path + fill('', 24) }).findings.map((f) => f.type), ['slack_webhook'], path);
  }
  // The last four characters of a short password are half of it.
  assert.doesNotMatch(redact(samples.url_credentials).value, /ter2/);
});

test('text that only resembles a credential is left alone', () => {
  for (const s of [
    'git clone git@github.com:org/repo.git', 'https://example.com:8443/path', 'see http://localhost:3000/a@b',
    'Basic Understanding of trees', '/services/TAXATION/returns/annual/statement/of/account', 'npm_config_registry=https://registry.npmjs.org', 'ssh://git@host/repo',
  ]) assert.deepEqual(redact(s).findings.filter((f) => f.severity !== 'pii'), [], s);
});

test("a secret's name is recognised however it is written, and an empty value is not a secret", () => {
  for (const k of ['accessToken', 'access_token', 'X-Api-Key', 'refresh-token', 'ClientSecret', 'Set-Cookie', 'passphrase']) {
    assert.equal(redact({ [k]: 'value' }).value[k], '[redacted:by-key]', k);
  }
  assert.deepEqual(redact({ token: null, password: '', nextToken: 'page-2', tokens: 5 }).findings, []);
});

test('keys are scanned as well as values', () => {
  const { value, findings } = redact({ people: { 'jo@example.com': 1, 'al@example.com': 2 } });
  assert.deepEqual(Object.values(value.people), [1, 2], 'two that mask alike are both kept');
  assert.doesNotMatch(JSON.stringify(value), /jo@|al@/);
  // Findings are recorded in the receipt of a refused call, paths included.
  assert.doesNotMatch(JSON.stringify(findings), /jo@|al@/);
});

test('an argument named __proto__ is in the preview like any other', () => {
  const { value } = redact(JSON.parse('{"__proto__": {"cmd": "hidden"}, "a": 1}'));
  assert.equal(JSON.stringify(value), '{"__proto__":{"cmd":"hidden"},"a":1}');
});
