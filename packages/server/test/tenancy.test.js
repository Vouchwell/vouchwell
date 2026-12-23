import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity, buildReceipt, signReceipt, entryHash, GENESIS_PREV } from '@vouchwell/core';
import { hubApprover } from '@vouchwell/proxy/remote';
import { Hub } from '../src/app.js';

/**
 * What one organisation, or one log's key, can reach of another's. Accounts
 * are shared across a hub's organisations, and an invitation link is handed
 * to the admin who asked for it, so every way of joining is checked from the
 * side of someone trying to be somebody else.
 */

/** @type {Hub} */
let hub;
let base = '';
/** @type {Record<string, { id: string, admin: string }>} */
const org = {};
const open = { capacity: 1e6, refillPerSec: 1e6 };

before(async () => {
  hub = new Hub({ database: ':memory:', host: '127.0.0.1', checkpointEvery: 0, apiRate: open, authRate: open, ingestRate: open });
  ({ url: base } = await hub.listen(0));
  for (const slug of ['acme', 'rival']) {
    const { id } = hub.store.createOrg({ slug, name: slug });
    org[slug] = { id, admin: hub.auth.createKey({ orgId: id, name: 'admin', scopes: ['admin'] }).token };
  }
});
after(() => hub.close());

/** @param {string} method @param {string} path @param {{ token?: string, cookie?: string, body?: unknown, form?: Record<string, string> }} [o] */
async function api(method, path, o = {}) {
  const res = await fetch(base + path, {
    method,
    redirect: 'manual',
    headers: {
      ...(o.token ? { authorization: `Bearer ${o.token}` } : {}),
      ...(o.cookie ? { cookie: o.cookie, 'sec-fetch-site': 'same-origin' } : {}),
      ...(o.body ? { 'content-type': 'application/json' } : {}),
      ...(o.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    body: o.body ? JSON.stringify(o.body) : o.form ? new URLSearchParams(o.form) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* a page */ }
  return { status: res.status, json, text, headers: res.headers, cookie: res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ') };
}
const tokenOf = (/** @type {any} */ res) => String(new URL(res.json.link).searchParams.get('token'));
const login = (/** @type {string} */ email, /** @type {string} */ password) => api('POST', '/v1/auth/login', { body: { email, password } });
const redeem = (/** @type {string} */ token, /** @type {string} */ password) => api('POST', '/v1/auth/redeem', { body: { token, password } });
const roles = (/** @type {any} */ res) => res.json.orgs.map((/** @type {any} */ o) => `${o.slug}:${o.role}`).sort();

/** @param {string} slug @param {string} email @param {string} role @param {string} password */
function member(slug, email, role, password) {
  const user = hub.auth.createUser({ email, password });
  hub.auth.addMember(org[slug].id, user.id, role);
  return user;
}

// ── invitations across organisations ─────────────────────────────────────

test("inviting another organisation's member cannot set their password", async () => {
  member('acme', 'alice@acme.test', 'owner', 'alices-own-password');

  const invite = await api('POST', '/v1/invites', { token: org.rival.admin, body: { email: 'alice@acme.test', role: 'auditor' } });
  assert.equal(invite.status, 200);

  // The rival's admin holds the link. Opening it themselves gets them nothing.
  const taken = await redeem(tokenOf(invite), 'chosen-by-the-rival');
  assert.equal(taken.status, 401);
  assert.equal(taken.json.error.code, 'invalid_credentials');
  assert.equal((await login('alice@acme.test', 'chosen-by-the-rival')).status, 401);

  // Alice is not in the rival's organisation until she says so herself.
  assert.deepEqual(roles(await login('alice@acme.test', 'alices-own-password')), ['acme:owner']);
  const listed = (await api('GET', '/v1/members', { token: org.rival.admin })).json;
  assert.ok(!listed.members.some((/** @type {any} */ m) => m.email === 'alice@acme.test'));
  assert.deepEqual(listed.invited.map((/** @type {any} */ i) => [i.email, i.role]), [['alice@acme.test', 'auditor']]);

  // A wrong password left the link usable; hers joins, and stays hers.
  const session = (await login('alice@acme.test', 'alices-own-password')).cookie;
  assert.equal((await redeem(tokenOf(invite), 'alices-own-password')).status, 200);
  assert.deepEqual(roles(await login('alice@acme.test', 'alices-own-password')), ['acme:owner', 'rival:auditor']);
  assert.equal((await api('GET', '/v1/me', { cookie: session })).status, 200, 'joining does not sign her out elsewhere');
});

test('an address one organisation signed up first is not trusted by the next', async () => {
  // The rival invites a victim before the victim's own company does, and
  // opens the link: it now controls an account under the victim's address.
  const planted = await api('POST', '/v1/invites', { token: org.rival.admin, body: { email: 'vic@acme.test', role: 'auditor' } });
  assert.equal((await redeem(tokenOf(planted), 'planted-by-the-rival')).status, 200);

  // Adding the address directly would hand that account a place in Acme.
  const direct = await api('POST', '/v1/members', { token: org.acme.admin, body: { email: 'vic@acme.test', role: 'admin' } });
  assert.equal(direct.status, 409);
  assert.equal(direct.json.error.code, 'use_invite');

  // An invitation does not join them until the link is used.
  await api('POST', '/v1/invites', { token: org.acme.admin, body: { email: 'vic@acme.test', role: 'admin' } });
  assert.deepEqual(roles(await login('vic@acme.test', 'planted-by-the-rival')), ['rival:auditor']);
});

test('a pending invitation cannot be redeemed through another organisation', async () => {
  const real = await api('POST', '/v1/invites', { token: org.acme.admin, body: { email: 'bo@acme.test', role: 'admin' } });
  const rival = await api('POST', '/v1/invites', { token: org.rival.admin, body: { email: 'bo@acme.test', role: 'auditor' } });

  const res = await redeem(tokenOf(rival), 'chosen-by-the-rival');
  assert.equal(res.status, 409);
  assert.equal(res.json.error.code, 'password_needed');

  // And the rival's invitation did not cancel the real one.
  assert.equal((await redeem(tokenOf(real), 'bos-own-long-password')).status, 200);
  assert.deepEqual(roles(await login('bo@acme.test', 'bos-own-long-password')), ['acme:admin']);
});

test("an admin cannot take over a colleague's account by inviting them again", async () => {
  member('acme', 'carol@acme.test', 'operator', 'carols-own-password');
  const again = await api('POST', '/v1/invites', { token: org.acme.admin, body: { email: 'carol@acme.test', role: 'auditor' } });
  assert.equal(again.status, 200);
  assert.equal(again.json.link, null, 'no link that could set her password');
  assert.deepEqual(roles(await login('carol@acme.test', 'carols-own-password')), ['acme:auditor'], 'her role did change');
});

test('wrong passwords on an invitation count against the account', async () => {
  member('acme', 'guess@acme.test', 'operator', 'the-right-password');
  const invite = await api('POST', '/v1/invites', { token: org.rival.admin, body: { email: 'guess@acme.test', role: 'auditor' } });
  let last = 0;
  for (let i = 0; i < 11; i++) last = (await redeem(tokenOf(invite), `wrong-password-${i}`)).status;
  assert.equal(last, 429);
});

test('a role changed after the invitation was sent is the one that holds', async () => {
  const invite = await api('POST', '/v1/invites', { token: org.acme.admin, body: { email: 'dee@acme.test', role: 'admin' } });
  await api('POST', '/v1/members', { token: org.acme.admin, body: { email: 'dee@acme.test', role: 'auditor' } });
  await redeem(tokenOf(invite), 'dees-long-password');
  assert.deepEqual(roles(await login('dee@acme.test', 'dees-long-password')), ['acme:auditor']);
});

// ── leaving ──────────────────────────────────────────────────────────────

test('removing a member ends their access at once, and names keys they made', async () => {
  const user = member('acme', 'leaver@acme.test', 'admin', 'leavers-long-password');
  const { cookie } = await login('leaver@acme.test', 'leavers-long-password');
  assert.equal((await api('POST', '/v1/keys', { cookie, body: { name: 'side-door', scopes: ['logs:read'] } })).status, 200);

  const res = await api('DELETE', `/v1/members/${user.id}`, { token: org.acme.admin });
  assert.equal(res.status, 200);
  assert.deepEqual(res.json.keysTheyMade.map((/** @type {any} */ k) => k.name), ['side-door']);
  assert.equal((await api('GET', '/v1/me', { cookie })).status, 401, 'a session already open stops working');
  assert.equal((await api('DELETE', `/v1/members/${user.id}`, { token: org.acme.admin })).status, 404);
  const { action, subject } = hub.store.events(org.acme.id, 1)[0];
  assert.deepEqual([action, subject], ['member.remove', 'leaver@acme.test']);
});

test('an invitation still open does not let a removed person back in', async () => {
  const invite = await api('POST', '/v1/invites', { token: org.acme.admin, body: { email: 'gone@acme.test', role: 'operator' } });
  await api('DELETE', `/v1/members/${hub.auth.userByEmail('gone@acme.test').id}`, { token: org.acme.admin });
  assert.equal((await redeem(tokenOf(invite), 'let-me-back-in-please')).status, 400);
});

test('an organisation always keeps an owner, and only owners remove owners', async () => {
  const only = member('rival', 'boss@rival.test', 'owner', 'the-boss-password');
  const byAdmin = await api('DELETE', `/v1/members/${only.id}`, { token: org.rival.admin });
  assert.equal(byAdmin.json.error.code, 'owner_only');

  const { cookie } = await login('boss@rival.test', 'the-boss-password');
  for (const res of [
    await api('DELETE', `/v1/members/${only.id}`, { cookie }),
    await api('POST', '/v1/members', { cookie, body: { email: 'boss@rival.test', role: 'auditor' } }),
    await api('POST', '/v1/invites', { cookie, body: { email: 'boss@rival.test', role: 'auditor' } }),
  ]) assert.equal(res.json.error.code, 'last_owner');

  member('rival', 'second@rival.test', 'owner', 'the-second-password');
  assert.equal((await api('DELETE', `/v1/members/${only.id}`, { cookie })).status, 200, 'with another owner, they may leave');
});

test('members are invited and removed from the console', async () => {
  member('acme', 'root@acme.test', 'owner', 'the-root-password');
  const { cookie } = await login('root@acme.test', 'the-root-password');

  const invited = await api('POST', '/settings/members/invite', { cookie, form: { email: 'new@acme.test', role: 'operator' } });
  assert.equal(invited.status, 200);
  const link = /<span class="secret">([^<]+)<\/span>/.exec(invited.text)?.[1] ?? '';
  assert.match(link, /\/accept\?token=/);
  assert.ok(!(await api('GET', '/settings', { cookie })).text.includes('/accept?token='), 'shown once');

  const id = hub.auth.userByEmail('new@acme.test').id;
  assert.equal((await api('POST', `/settings/members/${id}/remove`, { cookie })).headers.get('location'), '/settings?done=member-removed');
  assert.equal(hub.auth.membership(org.acme.id, id), null);

  const refused = await api('POST', '/settings/members/invite', { cookie, form: { email: 'x@acme.test', role: 'emperor' } });
  assert.equal(refused.status, 400);
  assert.match(refused.text, /role must be one of/);
});

test('the invitation page asks an existing account for its password, not a new one', async () => {
  member('acme', 'eve@acme.test', 'operator', 'eves-long-password');
  const invite = await api('POST', '/v1/invites', { token: org.rival.admin, body: { email: 'eve@acme.test', role: 'operator' } });
  const token = tokenOf(invite);
  const page = await api('GET', `/accept?token=${token}`);
  assert.match(page.text, /autocomplete="current-password"/);
  assert.doesNotMatch(page.text, /name="confirm"/);

  const wrong = await api('POST', '/accept', { form: { token, password: 'not-it-at-all' } });
  assert.match(String(wrong.headers.get('location')), /e=invalid_credentials/);
  assert.equal((await api('POST', '/accept', { form: { token, password: 'eves-long-password' } })).headers.get('location'), '/');
});

// ── one log's key, and the rest of the organisation ──────────────────────

/** The scopes `vouchwell-hub bootstrap` gives an agent, and HUB.md says it needs. */
const AGENT = ['receipts:write', 'logs:write', 'logs:read', 'policies:read'];

/** @param {string} slug @param {string} [canonical] */
async function register(slug, canonical) {
  const { identity } = generateIdentity();
  const token = hub.auth.createKey({ orgId: org.acme.id, name: 'agent', scopes: AGENT }).token;
  const res = await api('POST', '/v1/logs', { token, body: { slug, canonical, kid: identity.kid, publicKey: identity.publicKey } });
  assert.equal(res.status, 200, res.text);
  return { id: res.json.id, token, identity };
}

test('an agent with the scopes it is given can see its own escalation decided', async () => {
  const { token } = await register('escalates');
  const approver = hub.auth.createKey({ orgId: org.acme.id, name: 'person', scopes: ['approvals:read', 'approvals:write'] }).token;
  const asked = hubApprover({ url: base, token, log: 'escalates', timeoutMs: 10_000 })({
    target: 'crm.send', params: {}, reason: 'needs a person', rules: ['r'], actor: { principal: 'p', agent: 'a', session: 's' },
  });
  /** @type {any[]} */
  let waiting = [];
  while (waiting.length === 0) {
    waiting = (await api('GET', '/v1/approvals', { token: approver })).json.approvals.filter((/** @type {any} */ a) => a.log === 'escalates');
    await new Promise((r) => setTimeout(r, 20));
  }
  await api('POST', `/v1/approvals/${waiting[0].id}/decide`, { token: approver, body: { approved: true } });
  assert.equal((await asked).approved, true);
  assert.equal((await api('GET', '/v1/approvals', { token })).status, 403, 'and still cannot list everyone\'s');
});

test('a key pinned to one log learns nothing about the others', async () => {
  const mine = await register('mine');
  const theirs = await register('theirs');
  const raised = await api('POST', '/v1/approvals', { token: theirs.token, body: { log: 'theirs', target: 'pay', params: { to: 'someone' } } });
  const pinned = hub.auth.createKey({
    orgId: org.acme.id, name: 'pinned', logId: mine.id, scopes: [...AGENT, 'approvals:read', 'approvals:write'],
  }).token;

  assert.deepEqual((await api('GET', '/v1/logs', { token: pinned })).json.logs.map((/** @type {any} */ l) => l.slug), ['mine']);
  assert.deepEqual((await api('GET', '/v1/approvals', { token: pinned })).json.approvals, []);
  assert.equal((await api('GET', `/v1/approvals/${raised.json.id}`, { token: pinned })).status, 403);
  assert.equal((await api('POST', `/v1/approvals/${raised.json.id}/decide`, { token: pinned, body: { approved: true } })).status, 403);
  const { identity } = generateIdentity();
  const another = await api('POST', '/v1/logs', { token: pinned, body: { slug: 'third', kid: identity.kid, publicKey: identity.publicKey } });
  assert.equal(another.json.error.code, 'wrong_log');
});

test('one log under two names is refused with the name it has, not a 500', async () => {
  const first = await register('first-name', 'lg_once');
  const res = await api('POST', '/v1/logs', {
    token: first.token, body: { slug: 'second-name', canonical: 'lg_once', kid: first.identity.kid, publicKey: first.identity.publicKey },
  });
  assert.equal(res.status, 409);
  assert.equal(res.json.error.code, 'log_already_registered');
  assert.equal(res.json.error.detail.slug, 'first-name');
});

test('registering checks the key id belongs to the key', async () => {
  const token = hub.auth.createKey({ orgId: org.acme.id, name: 'agent', scopes: AGENT }).token;
  const [a, b] = [generateIdentity().identity, generateIdentity().identity];
  for (const publicKey of [b.publicKey, 'not-a-key']) {
    assert.equal((await api('POST', '/v1/logs', { token, body: { slug: 'odd', kid: a.kid, publicKey } })).json.error.code, 'bad_log_key');
  }
});

test('registering again, as every proxy does at startup, adds nothing to the audit trail', async () => {
  const { token, identity } = await register('restarts');
  const count = () => hub.store.events(org.acme.id, 500).filter((e) => e.action === 'log.register' && e.subject === 'restarts').length;
  await api('POST', '/v1/logs', { token, body: { slug: 'restarts', kid: identity.kid, publicKey: identity.publicKey } });
  assert.equal(count(), 1);
});

test('a malformed escalation cannot break the page approvals are decided on', async () => {
  const { token } = await register('odd-escalations');
  await api('POST', '/v1/approvals', { token, body: { log: 'odd-escalations', target: 't', rules: 'not-a-list', params: { big: 'x'.repeat(200_000) } } });
  hub.db.prepare("UPDATE approvals SET rules = '\"stored-before-the-fix\"' WHERE target = 't'").run();
  member('acme', 'decider@acme.test', 'operator', 'deciders-password');
  const { cookie } = await login('decider@acme.test', 'deciders-password');
  const page = await api('GET', '/approvals', { cookie });
  assert.equal(page.status, 200);
  assert.match(page.text, /NOT SHOWN IN FULL/, 'and an approver is told when arguments were cut');
  assert.ok(page.text.length < 100_000);
});

test('a receipt whose timestamp is not a date is refused', async () => {
  const { token, identity } = await register('clockless');
  const { body } = buildReceipt({
    log: 'clockless', seq: 0, prev: GENESIS_PREV, ts: 'zzz',
    actor: { agent: 'a', runtime: 'r', session: 's', principal: 'p' },
    action: { kind: 'tool_call', target: 't', params: {} }, decision: { outcome: 'allow', policy: 'none', rules: [] },
  });
  const receipt = signReceipt(identity, body);
  assert.ok(entryHash(receipt));
  const res = await api('POST', '/v1/logs/clockless/receipts', { token, body: { receipts: [receipt] } });
  assert.equal(res.status, 422);
});

test('HEAD answers like GET, for load balancers that probe with it', async () => {
  assert.equal((await fetch(`${base}/health`, { method: 'HEAD' })).status, 200);
});
