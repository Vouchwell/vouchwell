import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Policy, History, parseWindow, globMatch } from '../src/policy.js';
import { redact, hasSecrets } from '../src/redact.js';

const ACTOR = {
  agent: 'claude-opus-5',
  runtime: 'vouchwell-proxy/0.1.0',
  session: 'sess_a',
  principal: 'ops@acme.test',
};

/** @param {object} doc */
function pol(doc) {
  return new Policy({ version: 1, name: 'test', ...doc });
}

/**
 * @param {string} target
 * @param {object} [params]
 * @param {object} [metrics]
 */
function ctx(target, params = {}, metrics = {}) {
  return { kind: 'tool_call', target, params, metrics, actor: ACTOR };
}

test('an empty policy allows by default, and says so', () => {
  const d = pol({ rules: [] }).decide(ctx('anything.at_all'));
  assert.equal(d.outcome, 'allow');
  assert.match(d.reason, /no rule matched/);
});

test('defaults.outcome: deny turns the policy into an allowlist', () => {
  const p = pol({
    defaults: { outcome: 'deny' },
    rules: [{ id: 'allow.reads', when: { target: 'db.read*' }, then: 'allow' }],
  });
  assert.equal(p.decide(ctx('db.read_rows')).outcome, 'allow');
  assert.equal(p.decide(ctx('db.drop_table')).outcome, 'deny');
});

test('a rule with no "then" annotates without deciding; the next one decides', () => {
  const p = pol({
    rules: [
      { id: 'a.note', when: { target: 'stripe.*' } },
      { id: 'b.block', when: { target: 'stripe.payout' }, then: 'deny', reason: 'no payouts' },
      { id: 'c.never', when: { target: '*' }, then: 'escalate' },
    ],
  });
  const d = p.decide(ctx('stripe.payout'));
  assert.equal(d.outcome, 'deny');
  assert.equal(d.reason, 'no payouts');
  assert.deepEqual(d.rules, ['a.note', 'b.block'], 'later rules must not be consulted');
});

test('an explicit allow is terminal, so a later deny cannot override it', () => {
  const p = pol({
    rules: [
      { id: 'a.permit-refunds', when: { target: 'stripe.refund' }, then: 'allow' },
      { id: 'b.block-stripe', when: { target: 'stripe.*' }, then: 'deny' },
    ],
  });
  assert.equal(p.decide(ctx('stripe.refund')).outcome, 'allow');
  assert.equal(p.decide(ctx('stripe.payout')).outcome, 'deny');
});

test('an explicit allow does not exempt an action from its budget', () => {
  // Permission to use a tool is not permission to exceed a spending cap.
  const p = pol({
    rules: [{ id: 'permit', when: { target: 'stripe.*' }, then: 'allow' }],
    budgets: [
      {
        id: 'spend.daily',
        match: { target: 'stripe.*' },
        field: 'metrics.amount_usd',
        limit: 100,
        window: '24h',
        then: 'escalate',
      },
    ],
  });
  assert.equal(p.decide(ctx('stripe.refund', {}, { amount_usd: 50 })).outcome, 'allow');
  assert.equal(p.decide(ctx('stripe.refund', {}, { amount_usd: 150 })).outcome, 'escalate');
});

test('numeric operators gate on argument values', () => {
  const p = pol({
    rules: [
      {
        id: 'escalate.big-refund',
        when: { target: 'stripe.refund', 'params.amount': { gt: 10000 } },
        then: 'escalate',
      },
    ],
  });
  assert.equal(p.decide(ctx('stripe.refund', { amount: 9999 })).outcome, 'allow');
  assert.equal(p.decide(ctx('stripe.refund', { amount: 10001 })).outcome, 'escalate');
});

test('regex operators catch destructive SQL', () => {
  const p = pol({
    rules: [
      {
        id: 'deny.destructive-sql',
        when: { target: 'postgres.query', 'params.sql': { matches: '(?i)\\b(drop|truncate|delete)\\b' } },
        then: 'deny',
        reason: 'destructive SQL is not permitted from an agent',
      },
    ],
  });
  assert.equal(p.decide(ctx('postgres.query', { sql: 'SELECT 1' })).outcome, 'allow');
  assert.equal(
    p.decide(ctx('postgres.query', { sql: 'delete from users where 1=1' })).outcome,
    'deny',
  );
  assert.equal(
    p.decide(ctx('postgres.query', { sql: 'DROP TABLE customers' })).outcome,
    'deny',
  );
});

test('rules can scope to the human the agent is acting for', () => {
  const p = pol({
    rules: [
      {
        id: 'deny.contractor-payouts',
        when: { target: 'stripe.*', 'actor.principal': { matches: '@contractor\\.' } },
        then: 'deny',
      },
    ],
  });
  assert.equal(p.decide(ctx('stripe.refund')).outcome, 'allow');
  assert.equal(
    p.decide({ ...ctx('stripe.refund'), actor: { ...ACTOR, principal: 'sam@contractor.test' } })
      .outcome,
    'deny',
  );
});

test('a typo in an operator is a load error, never a silently skipped rule', () => {
  assert.throws(
    () => pol({ rules: [{ id: 'oops', when: { 'params.amount': { greaterThan: 10 } }, then: 'deny' }] }),
    /unknown operator "greaterThan"/,
  );
});

test('an invalid outcome is a load error', () => {
  assert.throws(
    () => pol({ rules: [{ id: 'x', when: {}, then: 'block' }] }),
    /must be allow, deny, or escalate/,
  );
});

test('a rule without an id is refused', () => {
  assert.throws(() => pol({ rules: [{ when: {}, then: 'deny' }] }), /needs an id/);
});

test('rate limits count only allowed calls in the window', () => {
  const p = pol({
    rateLimits: [{ id: 'email.burst', match: { target: 'gmail.send' }, limit: 3, window: '1h' }],
  });
  const history = new History();
  const now = () => new Date().toISOString();

  for (let i = 0; i < 3; i++) {
    const d = p.decide(ctx('gmail.send'), history);
    assert.equal(d.outcome, 'allow', `call ${i} should be allowed`);
    history.push({
      ts: now(),
      actor: ACTOR,
      action: { kind: 'tool_call', target: 'gmail.send', params: { preview: {} }, metrics: {} },
      decision: { outcome: 'allow' },
    });
  }

  const blocked = p.decide(ctx('gmail.send'), history);
  assert.equal(blocked.outcome, 'deny');
  assert.match(blocked.reason, /rate limit email.burst exhausted: 3 of 3/);
});

test('a history can be judged as of a past moment, for replaying a recorded log', () => {
  const p = pol({
    rateLimits: [{ id: 'email.burst', match: { target: 'gmail.send' }, limit: 1, window: '1h' }],
  });
  const sent = (/** @type {string} */ ts) => ({
    ts,
    actor: ACTOR,
    action: { kind: 'tool_call', target: 'gmail.send', params: { preview: {} }, metrics: {} },
    decision: { outcome: 'allow' },
  });
  const history = new History([sent('2026-01-01T10:00:00Z')]);

  // Measured from today, a call in January is long outside the window.
  assert.equal(p.decide(ctx('gmail.send'), history).outcome, 'allow');

  // Measured from half an hour after it, the same call still counts.
  history.now = Date.parse('2026-01-01T10:30:00Z');
  assert.equal(p.decide(ctx('gmail.send'), history).outcome, 'deny');

  // And from two hours after, it has aged out.
  history.now = Date.parse('2026-01-01T12:00:00Z');
  assert.equal(p.decide(ctx('gmail.send'), history).outcome, 'allow');
});

test('denied calls do not consume quota', () => {
  const p = pol({
    rateLimits: [{ id: 'email.burst', match: { target: 'gmail.send' }, limit: 2, window: '1h' }],
  });
  const history = new History();
  for (let i = 0; i < 9; i++) {
    history.push({
      ts: new Date().toISOString(),
      actor: ACTOR,
      action: { kind: 'tool_call', target: 'gmail.send', params: { preview: {} }, metrics: {} },
      decision: { outcome: 'deny' },
    });
  }
  assert.equal(p.decide(ctx('gmail.send'), history).outcome, 'allow');
});

test('activity outside the window is forgotten', () => {
  const p = pol({
    rateLimits: [{ id: 'email.burst', match: { target: 'gmail.send' }, limit: 1, window: '1h' }],
  });
  const history = new History([
    {
      ts: new Date(Date.now() - 3 * 3600_000).toISOString(),
      actor: ACTOR,
      action: { kind: 'tool_call', target: 'gmail.send', params: { preview: {} }, metrics: {} },
      decision: { outcome: 'allow' },
    },
  ]);
  assert.equal(p.decide(ctx('gmail.send'), history).outcome, 'allow');
});

test('a budget stops the action that would breach the cap, not the one after', () => {
  const p = pol({
    budgets: [
      {
        id: 'spend.daily',
        match: { kind: 'tool_call', target: 'stripe.*' },
        field: 'metrics.amount_usd',
        limit: 1000,
        window: '24h',
        then: 'escalate',
      },
    ],
  });
  const history = new History([
    {
      ts: new Date().toISOString(),
      actor: ACTOR,
      action: {
        kind: 'tool_call',
        target: 'stripe.refund',
        params: { preview: {} },
        metrics: { amount_usd: 900 },
      },
      decision: { outcome: 'allow' },
    },
  ]);

  // 900 + 99 stays under; 900 + 101 does not, and is caught *before* it runs.
  assert.equal(p.decide(ctx('stripe.refund', {}, { amount_usd: 99 }), history).outcome, 'allow');
  const over = p.decide(ctx('stripe.refund', {}, { amount_usd: 101 }), history);
  assert.equal(over.outcome, 'escalate');
  assert.match(over.reason, /900 already committed plus 101 proposed, against a cap of 1000/);
  assert.equal(over.meta.spent, 900);
});

test('budgets can be scoped per principal', () => {
  const p = pol({
    budgets: [
      {
        id: 'spend.per-user',
        match: { target: 'stripe.*' },
        per: 'actor.principal',
        field: 'metrics.amount_usd',
        limit: 500,
        window: '24h',
        then: 'deny',
      },
    ],
  });
  const history = new History([
    {
      ts: new Date().toISOString(),
      actor: { ...ACTOR, principal: 'alex@acme.test' },
      action: {
        kind: 'tool_call',
        target: 'stripe.refund',
        params: { preview: {} },
        metrics: { amount_usd: 480 },
      },
      decision: { outcome: 'allow' },
    },
  ]);

  // Alex is nearly out of budget; Jordan's is untouched.
  assert.equal(
    p.decide({ ...ctx('stripe.refund', {}, { amount_usd: 50 }), actor: { ...ACTOR, principal: 'alex@acme.test' } }, history)
      .outcome,
    'deny',
  );
  assert.equal(
    p.decide({ ...ctx('stripe.refund', {}, { amount_usd: 50 }), actor: { ...ACTOR, principal: 'jordan@acme.test' } }, history)
      .outcome,
    'allow',
  );
});

test('the egress guard refuses to hand a secret to a tool', () => {
  const p = pol({ egress: { denySecrets: true } });
  const clean = p.decide(ctx('http.post', { body: 'hello world' }));
  assert.equal(clean.outcome, 'allow');

  const leaky = p.decide(
    ctx('http.post', { headers: { 'x-api-key': 'sk-ant-api03-abcdefghijklmnop12345' } }),
  );
  assert.equal(leaky.outcome, 'deny');
  assert.deepEqual(leaky.rules, ['egress.guard']);
  assert.match(leaky.reason, /anthropic_key/);
});

test('the egress guard runs before any allow rule can wave it through', () => {
  const p = pol({
    egress: { denySecrets: true },
    rules: [{ id: 'allow.everything', when: { target: '*' }, then: 'allow' }],
  });
  const d = p.decide(ctx('http.post', { card: '4111 1111 1111 1111' }));
  assert.equal(d.outcome, 'deny');
});

test('policy hash changes when any rule changes', () => {
  const a = pol({ rules: [{ id: 'r', when: { target: 'x' }, then: 'deny' }] });
  const b = pol({ rules: [{ id: 'r', when: { target: 'y' }, then: 'deny' }] });
  const aAgain = pol({ rules: [{ id: 'r', when: { target: 'x' }, then: 'deny' }] });
  assert.notEqual(a.hash, b.hash);
  assert.equal(a.hash, aAgain.hash, 'the same policy text must hash the same way');
  assert.match(a.hash, /^[0-9a-f]{64}$/);
});

test('windows parse the units a human would write', () => {
  assert.equal(parseWindow('30s'), 30_000);
  assert.equal(parseWindow('15m'), 900_000);
  assert.equal(parseWindow('24h'), 86_400_000);
  assert.equal(parseWindow('7d'), 604_800_000);
  assert.throws(() => parseWindow('soon'), /invalid window/);
});

test('glob matching handles the namespace.tool shape', () => {
  assert.ok(globMatch('stripe.*', 'stripe.refund'));
  assert.ok(globMatch('*', 'anything'));
  assert.ok(globMatch('*.delete', 'db.delete'));
  assert.equal(globMatch('stripe.*', 'adyen.refund'), false);
  // A dot is literal, not a wildcard.
  assert.equal(globMatch('stripe.refund', 'stripeXrefund'), false);
});

test('redaction finds the secrets that matter and leaves prose alone', () => {
  const { value, findings } = redact({
    note: 'Ship it to jordan@example.test by Friday',
    authorization: 'Bearer abcdefghijklmnopqrstuvwxyz012345',
    aws: 'AKIAIOSFODNN7EXAMPLE',
    card: '4111 1111 1111 1111',
    orderId: '1234567890123456',
    prose: 'The quarterly figures look strong.',
  });

  const types = new Set(findings.map((f) => f.type));
  assert.ok(types.has('email'));
  assert.ok(types.has('aws_access_key'));
  assert.ok(types.has('credit_card'));
  assert.ok(types.has('key:authorization'));
  assert.equal(value.prose, 'The quarterly figures look strong.');
  assert.ok(hasSecrets(findings));

  // 1234567890123456 fails the Luhn check, so it is not flagged as a card.
  assert.equal(value.orderId, '1234567890123456');
  assert.ok(!JSON.stringify(value).includes('AKIAIOSFODNN7EXAMPLE'));
});

test('redaction keeps the last four characters so incidents stay traceable', () => {
  const { value } = redact({ key: 'AKIAIOSFODNN7EXAMPLE' });
  assert.equal(value.key, '[redacted:aws_access_key:…MPLE]');
});

test('a policy document round-trips through JSON with comments', () => {
  const p = Policy.parse(`{
    // Block payouts outright.
    "version": 1,
    "name": "finance",
    "rules": [{ "id": "no.payouts", "when": { "target": "stripe.payout" }, "then": "deny" }]
  }`);
  assert.equal(p.name, 'finance');
  assert.equal(p.decide(ctx('stripe.payout')).outcome, 'deny');
});

test('denySecrets and denyPii each hold when both are set, as composing templates does', async () => {
  const { composePolicy } = await import('../src/index.js');
  const pii = { kind: 'tool_call', target: 'crm.send', params: { to: 'jane.doe@example.com' }, actor: ACTOR };
  const secret = { ...pii, params: { key: 'sk-ant-api03-' + 'A'.repeat(90) } };
  const clean = { ...pii, params: { to: 'the ops channel' } };
  for (const ids of [['no-personal-data'], ['secrets', 'no-personal-data'], ['no-personal-data', 'secrets']]) {
    const p = new Policy(composePolicy(ids));
    assert.equal(p.decide(pii).outcome, 'deny', `${ids.join('+')} lets an email address through`);
    assert.equal(p.decide(secret).outcome, 'deny', `${ids.join('+')} lets a key through`);
    assert.equal(p.decide(clean).outcome, 'allow');
  }
  const secretsOnly = new Policy(composePolicy(['secrets']));
  assert.equal(secretsOnly.decide(pii).outcome, 'allow', 'secrets alone still allows personal data');
  assert.equal(secretsOnly.decide(secret).outcome, 'deny');
});

test('a limit per argument value counts past calls with that value, and only those', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { ProofLog } = await import('../src/index.js');
  const log = ProofLog.create(fs.mkdtempSync(path.join(os.tmpdir(), 'vw-per-')));
  const policy = new Policy({
    version: 1,
    rateLimits: [{ id: 'one-refund-per-customer', match: { target: 'refund' }, per: 'params.customer', limit: 1, window: '24h', then: 'deny' }],
  });
  const history = new History([]);
  const call = (customer) => {
    const ctx = { kind: 'tool_call', target: 'refund', params: { customer, amount: 5 }, metrics: {}, actor: ACTOR };
    const d = policy.decide(ctx, history);
    if (d.outcome === 'allow') history.push(log.append({ actor: ACTOR, action: { kind: 'tool_call', target: 'refund', params: ctx.params }, decision: d }));
    return d.outcome;
  };
  assert.equal(call('cus_42'), 'allow');
  assert.equal(call('cus_42'), 'deny', 'a second refund for the same customer');
  assert.equal(call('cus_7'), 'allow', 'another customer has their own allowance');
  // Redacted values are compared redacted on both sides.
  assert.equal(call('jane@example.com'), 'allow');
  assert.equal(call('jane@example.com'), 'deny');
});

test('a pattern written with the g or y flag decides the same way every time', () => {
  for (const flags of ['iy', 'gi', 'giy']) {
    const p = new Policy({ version: 1, rules: [{ id: 'deny.drop', when: { 'params.sql': { matches: `/drop table/${flags}` } }, then: 'deny' }] });
    const decide = (sql) => p.decide({ kind: 'tool_call', target: 'db.query', params: { sql }, actor: ACTOR }).outcome;
    assert.deepEqual([1, 2, 3, 4].map(() => decide('DROP TABLE users')), ['deny', 'deny', 'deny', 'deny'], `/${flags}`);
    assert.equal(decide('select 1; DROP TABLE users'), 'deny', `/${flags} anywhere in the string`);
  }
});

// ── what a policy may not quietly get wrong ──────────────────────────────

const rule = (/** @type {object} */ r) => pol({ rules: [{ id: 'r', when: { target: 'x' }, then: 'deny', ...r }] });

test('a misspelled field is a load error, never a rule that lets calls through', () => {
  const cases = /** @type {[() => unknown, RegExp][]} */ ([
    [() => pol({ rules: [{ id: 'r', when: { target: 'x' }, thne: 'deny' }] }), /unknown field "thne"; did you mean "then"/],
    [() => pol({ rules: [{ id: 'r', wehn: { target: 'x' }, then: 'allow' }] }), /did you mean "when"/],
    [() => pol({ rules: [{ id: 'r', when: { target: 'x' }, action: 'deny' }] }), /an outcome goes in "then"/],
    [() => pol({ egress: { deny_secret: true } }), /did you mean "denySecrets"/],
    [() => pol({ default: { outcome: 'deny' } }), /did you mean "defaults"/],
    [() => pol({ defaults: { outcom: 'deny' } }), /did you mean "outcome"/],
    [() => pol({ rate_limit: [] }), /did you mean "rateLimits"/],
    [() => rule({ enabled: false }), /"enabled" is not something a policy can say/],
    [() => rule({ match: { target: 'y' } }), /only one would be used/],
  ]);
  for (const [load, message] of cases) assert.throws(load, message);
  // What is only a note stays allowed.
  rule({ owner: 'payments team', ticket: 'SEC-12' });
});

test('a condition that could never match is a load error', () => {
  const cases = /** @type {[object, RegExp][]} */ ([
    [{ tool: 'stripe.refund' }, /the tool's name is "target"/],
    [{ 'args.sql': 'x' }, /arguments are under "params"/],
    [{ target: { in: 'x' } }, /"in" on "target" needs a list/],
    [{ 'metrics.amount_usd': { gt: '$100' } }, /needs a number/],
    [{ 'params.to': { exists: 'false' } }, /needs true or false/],
    [{ target: {} }, /is empty, and would match anything/],
    [/** @type {any} */ (['x']), /must be an object/],
  ]);
  for (const [when, message] of cases) assert.throws(() => rule({ when }), message);
  assert.throws(() => pol({ budgets: [{ id: 'b', field: 'amount_usd', limit: 1 }] }), /"amount_usd" is not part of a call/);
  assert.throws(() => pol({ rateLimits: [{ id: 'l', limit: 1, per: 'principal' }] }), /"principal" is not part of a call/);
  assert.throws(() => rule({ when: { target: { toString: 'x' } } }), /unknown operator "toString"/);
});

test('a rule about a command means the same when the command is a list', () => {
  const p = pol({
    defaults: { outcome: 'deny' },
    rules: [
      { id: 'no-rm', when: { 'params.command': { matches: '\\brm\\b.*-rf' } }, then: 'deny' },
      { id: 'tmp', when: { 'params.paths': { matches: '^/tmp/' } }, then: 'allow' },
    ],
  });
  const fired = (/** @type {object} */ params) => p.decide(ctx('sh', params)).rules;
  assert.deepEqual(fired({ command: ['rm', '-rf', '/'] }), ['no-rm']);
  assert.deepEqual(fired({ command: ['bash', '-c', 'rm -rf /'] }), ['no-rm']);
  assert.deepEqual(fired({ paths: ['/tmp/a', '/tmp/b'] }), ['tmp']);
  assert.deepEqual(fired({ paths: ['/tmp/a', '/etc/passwd'] }), [], 'one good item does not carry the rest');
  assert.deepEqual(fired({ paths: [] }), []);
  assert.deepEqual(fired({ paths: ['/tmp/a', 7] }), []);
});

test('an argument written to be slow to check is refused, in bounded time', () => {
  // A coding agent stops waiting for its hook after 30 s and runs the call.
  const p = pol({
    defaults: { outcome: 'deny' },
    rules: [
      { id: 'force', when: { 'params.command': { matches: '\\bgit\\s+push\\b[^;&|]*(\\s--force\\b)' } }, then: 'deny' },
      { id: 'pushes', when: { 'params.other': { matches: '\\bgit\\s+push\\b[^;&|]*(\\s--dry-run\\b)' } }, then: 'allow' },
    ],
  });
  const slow = 'git push '.repeat(80_000);
  const started = performance.now();
  assert.deepEqual(p.decide(ctx('sh', { command: slow })).rules, ['force'], 'a rule that stops counts doubt as a match');
  assert.deepEqual(p.decide(ctx('sh', { other: slow })).rules, [], 'and one that allows does not');
  assert.ok(performance.now() - started < 10_000, `took ${Math.round(performance.now() - started)} ms`);
  assert.equal(p.decide(ctx('sh', { command: `echo ${'x'.repeat(100_000)}; git push --force` })).rules[0], 'force');
});

test('a limit that only takes note does not hide one that stops', () => {
  const p = pol({ rateLimits: [{ id: 'note', limit: 0, then: 'allow' }, { id: 'stop', limit: 0, then: 'deny' }] });
  assert.deepEqual([p.decide(ctx('x', {})).outcome, p.decide(ctx('x', {})).rules], ['deny', ['note', 'stop']]);
});

test('history counts the same calls however long the log and whatever its clock did', () => {
  const now = Date.parse('2026-06-01T12:00:00Z');
  const at = (/** @type {number} */ minutesAgo) => ({
    phase: 'intent', ts: new Date(now - minutesAgo * 60_000).toISOString(), decision: { outcome: 'allow' },
    action: { kind: 'tool_call', target: 'x', metrics: {} }, actor: {},
  });
  // Newest last, with a clock that stepped back by hours and forward again.
  const entries = /** @type {any[]} */ ([...Array.from({ length: 500 }, (_, i) => at(1000 - i)), at(30), at(300), at(290), at(20), at(5)]);
  const history = new History([...entries]);
  history.now = now;
  const count = (/** @type {number} */ minutes) => history.countSince({}, minutes * 60_000, {});
  for (const minutes of [10, 25, 60, 295, 700, 5000]) {
    assert.equal(count(minutes), entries.filter((e) => Date.parse(e.ts) >= now - minutes * 60_000).length, `${minutes} minutes`);
  }
  history.push(/** @type {any} */ (at(1)));
  assert.equal(count(10), 2);
});
