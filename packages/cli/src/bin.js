#!/usr/bin/env node
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { ProofLog, verifyBundle, Policy, verifyInclusion, unhex, generateIdentity, findUnfinished, adoptLegacyEnv } from '@vouchwell/core';
import { McpProxy, auditPolicyMetrics } from '@vouchwell/proxy';
import { cmdPolicyTest } from './policy-test.js';
import { cmdReport } from './report.js';
import { cmdPolicyTemplates, cmdPolicyTemplate, templatePolicyText } from './policy-templates.js';
import { RemoteSink, hubApprover } from '@vouchwell/proxy/remote';
import { approverFrom } from '@vouchwell/proxy/approve';
import { c, plain, out, err, ok, bad, warn, info, heading, kv, table, outcomeBadge } from './ui.js';
import { parseArgs, checkFlags, dateFlag, wholeFlag, UsageError } from './flags.js';
import { hubPolicy } from './hub-policy.js';
import { witnessKeysFrom, logKeysFrom } from './witness-keys.js';
import { LOG_DIR, CONFIG_FILE, POLICY_FILE } from './legacy-paths.js';
import { cmdWitnesses, cmdStreams } from './hub-integrations.js';
import { cmdHook, previewsFor } from './hook.js';
import { cmdMcp } from './mcp.js';
import {
  cmdRemote, cmdPush, cmdRemoteVerify, cmdPolicy, cmdCosign, cmdSlack, loadRemotes, resolveRemote,
  witnessWith, explainRefusal,
} from './remote-cmds.js';

// Read from the package, not written here: a version typed into source is one
// more place for a release to forget, and `vw --version` lying is worse than
// it saying nothing.
const { version: VERSION } = createRequire(import.meta.url)('../package.json');
// New projects get these names; one set up before the rename keeps its
// proofwire.* files (see legacy-paths.js).
const CONFIG = 'vouchwell.config.json';
/** What `vw init` wrote as actor.agent in every config before 0.8.1. */
const INIT_PLACEHOLDER_AGENT = 'claude-opus-5';
const POLICY = 'vouchwell.policy.json';

/**
 * @param {any} args
 * @returns {{ dir: string, config: any }}
 */
function loadConfig(args) {
  const configPath = path.resolve(args.config ?? CONFIG_FILE());
  let config = {};
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  } catch (e) {
    // No config file is fine when none was asked for. One named with
    // --config that isn't there is a mistake: carrying on with defaults
    // would write to a log nobody meant, in whatever folder this runs in.
    if (/** @type {NodeJS.ErrnoException} */ (e).code !== 'ENOENT' || args.config !== undefined) {
      throw e.code === 'ENOENT' ? new Error(`no config file at ${configPath}`) : e;
    }
  }
  const dir = path.resolve(args.log ?? config.log ?? LOG_DIR());
  return { dir, config };
}

/**
 * @param {any} config
 * @param {any} args
 * @returns {Policy}
 */
function loadPolicy(config, args) {
  const file = path.resolve(args.policy ?? config.policy ?? POLICY_FILE());
  if (!fs.existsSync(file)) {
    // No policy is a real choice — record everything, block nothing — but it
    // should be a visible one rather than a silent default.
    const note = `no policy file at ${path.relative(process.cwd(), file)}; recording without enforcement`;
    // Stdout belongs to someone else in both commands that load a policy: a
    // hook's is its answer to Claude Code, and the proxy's is the MCP channel.
    err(`vouchwell${args._?.[0] === 'hook' ? ' hook' : ''}: ${note}`);
    return new Policy({ version: 1, name: 'permissive', rules: [] });
  }
  return Policy.parse(fs.readFileSync(file, 'utf8'));
}

const STARTER_POLICY = `{
  "version": 1,
  "name": "starter",

  // Rules run top to bottom. The first rule with a "then" decides.
  // A rule with no "then" just tags the call and evaluation continues.
  "rules": [
    {
      "id": "deny.destructive-sql",
      "when": { "params.sql": { "matches": "(?i)\\\\b(drop|truncate|delete\\\\s+from)\\\\b" } },
      "then": "deny",
      "reason": "destructive SQL from an agent is not permitted"
    },
    {
      "id": "escalate.outbound-mail",
      "when": { "target": "*.send*" },
      "then": "escalate",
      "reason": "anything that leaves the building gets a human"
    }
  ],

  // Budgets aggregate the clear-text metrics your config extracts.
  "budgets": [
    {
      "id": "spend.daily",
      "match": { "target": "*" },
      "field": "metrics.amount_usd",
      "limit": 1000,
      "window": "24h",
      "then": "escalate"
    }
  ],

  // Rate limits count allowed calls only; denials cost nothing.
  "rateLimits": [
    { "id": "burst.any-tool", "match": { "target": "*" }, "limit": 500, "window": "1h", "then": "escalate" }
  ],

  // Refuse to hand credentials or card numbers to a tool, whatever the rules say.
  "egress": { "denySecrets": true }
}
`;

// No `agent`: left out, `vw proxy` names the agent by the MCP client's own
// name from its `initialize` request. Set one to name a model or a bot.
/** @param {string} log  Where the log is, as the config should name it. */
const starterConfig = (log) => ({
  log,
  policy: POLICY,
  actor: {
    principal: process.env.USER || process.env.USERNAME || 'unknown',
  },
  approval: { mode: 'deny' },
  metrics: {
    'stripe.*': { amount_usd: { from: 'params.amount', scale: 0.01 } },
  },
});

// ──────────────────────────────────────────────────────────── commands ──

/**
 * Create a file, or leave it alone if it exists. One call, so nothing can
 * appear between the check and the write and be overwritten.
 *
 * @param {string} file
 * @param {string} text
 * @param {number} [mode]
 */
function writeIfAbsent(file, text, mode) {
  try {
    fs.writeFileSync(file, text, { flag: 'wx', mode });
    return true;
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code !== 'EEXIST') throw err;
    return false;
  }
}

/** @param {string} file */
function readIfPresent(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') return '';
    throw err;
  }
}

/** @param {any} args */
function cmdInit(args) {
  // LOG_DIR finds a log made before the rename, so init doesn't make a second.
  const dir = path.resolve(args.log ?? LOG_DIR());
  if (fs.existsSync(path.join(dir, 'config.json'))) {
    bad(`a log already exists at ${path.relative(process.cwd(), dir) || '.'}`);
    return 1;
  }

  // Compose first: an unknown template name should fail before anything is created.
  const policyText = args.template ? templatePolicyText(args.template) : STARTER_POLICY;
  const log = ProofLog.create(dir);
  const wrotePolicy = writeIfAbsent(POLICY, policyText);

  // The config and the ignore rules name the log where it was actually made,
  // which `--log` can put anywhere. Inside this directory, relative and with
  // forward slashes, as both files are shared across machines.
  const rel = path.relative(process.cwd(), dir);
  const inside = !rel.startsWith('..') && !path.isAbsolute(rel);
  const where = inside ? rel.split(path.sep).join('/') : dir;
  writeIfAbsent(CONFIG, JSON.stringify(starterConfig(where || '.'), null, 2) + '\n');

  const gitignore = '.gitignore';
  const prefix = inside && where ? `${where}/` : '';
  const rules = inside ? [`${prefix}key.pem`, `${prefix}salts.jsonl`] : [];
  // Whole lines, so a commented-out rule does not count as one.
  const existing = readIfPresent(gitignore);
  const lines = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
  const missing = rules.filter((r) => !lines.has(r));
  if (missing.length) {
    fs.appendFileSync(
      gitignore,
      (existing && !existing.endsWith('\n') ? '\n' : '') +
        '\n# Vouchwell: the signing key and the commitment salts never get committed\n' +
        missing.join('\n') +
        '\n',
    );
  }

  heading('Vouchwell initialised');
  kv([
    ['log', log.logId],
    ['key', log.identity.kid],
    ['dir', path.relative(process.cwd(), dir) || '.'],
    ['policy', `${POLICY}${wrotePolicy ? '' : c.grey(' (already there; left unchanged)')}`],
    ['config', CONFIG],
  ]);
  out('');
  if (args.template && !wrotePolicy) {
    info(`--template was not applied: ${POLICY} already exists. ${c.cyan('vw policy template <ids> --out <file>')} writes one elsewhere.`);
    out('');
  }
  info('Commit entries.jsonl and checkpoints.jsonl. Never commit key.pem or salts.jsonl.');
  if (!inside) {
    warn(`The log is outside this directory, so ${gitignore} here cannot cover it. Keep ${path.join(dir, 'key.pem')} out of version control wherever it lives.`);
  }
  out('');
  out(`  Next: wrap an MCP server so every call it makes gets a receipt.`);
  out('');
  out(c.cyan('    vw proxy --namespace files -- npx -y @modelcontextprotocol/server-filesystem .'));
  out('');
  return 0;
}

/** @param {any} args */
async function cmdProxy(args) {
  if (args.rest.length === 0) {
    err(`${c.red('✗')} nothing to wrap. Put the MCP server command after \`--\`:`);
    err(c.cyan('  vw proxy --namespace files -- npx -y @modelcontextprotocol/server-filesystem .'));
    return 2;
  }
  const { dir, config } = loadConfig(args);
  const log = ProofLog.open(dir);

  // A hub, when one is configured, supplies the policy and the approvals
  // inbox and receives a copy of every receipt. The local log stays
  // authoritative throughout: if the hub is unreachable the agent keeps
  // running and keeps recording, and the backlog ships when it returns.
  // One asked for by name has to be there: carrying on without it would run
  // the agent outside the organisation's policy over a typo.
  const remote = args['no-remote'] ? null
    : args.remote || loadRemotes().default ? resolveRemote({ remote: args.remote }) : null;
  const logSlug = args.name ?? remote?.log ?? config.remoteLog ?? log.logId;

  let policy = null;
  if (remote && !args.policy) {
    const slug = args['policy-name'] ?? config.policyName ?? 'default';
    const found = await hubPolicy({ url: remote.url, token: remote.token, slug, dir });
    if (found.problem) {
      err(c.yellow(`vouchwell: could not use the hub's policy (${found.problem})`));
      const local = path.resolve(config.policy ?? POLICY_FILE());
      if (!found.policy && !fs.existsSync(local)) {
        // No policy at all would quietly turn enforcement off because a
        // network call failed.
        err(c.red(
          'vouchwell: refusing to start. There is no copy of it from an earlier session, and no local policy file. ' +
            'Name one with --policy, or run without the hub with --no-remote.',
        ));
        return 1;
      }
      err(c.yellow(found.policy
        ? `vouchwell: using the copy fetched ${found.fetchedAt}`
        : `vouchwell: using the local file, ${path.relative(process.cwd(), local)}`));
    }
    if (found.policy) {
      policy = found.policy;
      err(c.grey(`vouchwell: policy ${slug} v${found.version} (${policy.hash.slice(0, 8)}) from ${remote.url}`));
    }
  }
  if (!policy) policy = loadPolicy(config, args);

  // A budget nobody can compute is worse than no budget: it reads as
  // protection in the policy document while enforcing nothing.
  for (const w of auditPolicyMetrics(policy, config.metrics ?? {})) {
    err(c.yellow(`vouchwell: ${w}`));
  }

  // Monitor mode is chosen per machine, never by the hub: a policy pushed from
  // elsewhere must not be able to switch a gate off without the operator
  // seeing it. `--enforce` wins over a config file that says otherwise.
  const monitor = !args.enforce && (args.monitor === true || config.monitor === true);

  // Before 0.8.1, `vw init` wrote this into every config whatever the agent
  // was. It is still the operator's config, so it still wins; say so, since
  // most people never chose it.
  if (!args.agent && config.actor?.agent === INIT_PLACEHOLDER_AGENT) {
    err(c.grey(
      `vouchwell: actor.agent is "${INIT_PLACEHOLDER_AGENT}", the placeholder vw init used to write. ` +
        `Receipts also name the client that connects (actor.client). Remove actor.agent from ${CONFIG} ` +
        `to record the client's name as the agent, or set it to the agent you run.`,
    ));
  }

  let sink = null;
  if (remote) {
    sink = new RemoteSink({
      url: remote.url,
      token: remote.token,
      log: logSlug,
      localLog: log,
      onLog: (level, msg) => err(level === 'error' ? c.red(`vouchwell: ${msg}`) : c.grey(`vouchwell: ${msg}`)),
    });
    // Started either way: a hub that is down now is tried again until it is
    // not. Only a refusal ends it, and `connect` has said so.
    await sink.connect();
    if (!sink.fatal) sink.start();
  }

  const proxy = new McpProxy({
    log,
    policy,
    actor: {
      // Unset, the proxy uses the MCP client's own name, then 'unknown-agent'.
      agent: args.agent ?? config.actor?.agent,
      session: args.session ?? 'sess_' + Date.now().toString(36),
      principal: args.principal ?? config.actor?.principal ?? 'unknown',
    },
    approver:
      remote && (args.approve ?? config.approval?.mode) !== 'tty'
        ? hubApprover({ url: remote.url, token: remote.token, log: logSlug })
        : approverFrom(args.approve ? { mode: args.approve } : config.approval),
    command: args.rest[0],
    args: args.rest.slice(1),
    namespace: args.namespace ?? config.namespace,
    metrics: config.metrics,
    // all (the default), params or none, as for `vw hook`. Previews are
    // signed: what one holds stays after `vw shred`.
    previews: previewsFor(args.previews ?? config.previews ?? 'all'),
    monitor,
  });

  // Diagnostics go to stderr: stdout is the MCP channel and must carry
  // nothing but protocol.
  err(
    c.grey(
      `vouchwell ${VERSION} · log ${log.logId} · policy ${policy.name} ` +
        `(${policy.hash.slice(0, 8)}) · wrapping: ${args.rest.join(' ')}`,
    ),
  );
  if (monitor) {
    err(
      c.yellow(
        'vouchwell: MONITOR MODE — nothing will be blocked. Every call is forwarded; ' +
          'what the policy would have stopped is recorded, not enforced. Use --enforce to gate.',
      ),
    );
  }
  proxy.on('denied', ({ target, decision }) => {
    err(`${c.red('blocked')} ${plain(target)} — ${plain(decision.reason)}`);
  });
  proxy.on('monitored', ({ target, wouldBe, reason }) => {
    err(`${c.yellow(`would ${wouldBe}`)} ${plain(target)} — ${plain(reason)}`);
  });

  const finish = () => {
    try {
      proxy.finalize();
    } catch (e) {
      err(`vouchwell: could not finalize the log: ${e.message}`);
    }
  };

  /**
   * Ask each configured witness to sign the checkpoint the session ended on.
   * Best effort: the receipts are already durable, so a witness that is down
   * costs a warning, never the session. Everything goes to stderr, because
   * stdout is the MCP channel.
   */
  const witness = async () => {
    const names = Array.isArray(config.witnesses) ? config.witnesses.map(String) : [];
    if (names.length === 0 || log.size === 0) return;
    const remotes = loadRemotes();
    for (const name of names) {
      const remote = remotes[name];
      if (!remote) {
        err(c.yellow(`vouchwell: witness "${name}" is not a configured remote; vw remote add --name ${name} …`));
        continue;
      }
      try {
        const res = await witnessWith(log, { name, ...remote });
        err(c.grey(`vouchwell: witnessed by ${name} (${res.witness.kid}) at size ${res.checkpoint.body.size}`));
      } catch (e) {
        const refusal = /** @type {any} */ (e);
        err((refusal.alarming ? c.red : c.yellow)(`vouchwell: witness ${name} refused: ${refusal.message}`));
        explainRefusal(refusal, log, (msg) => err(c.yellow(`vouchwell: ${msg}`)));
      }
    }
  };

  /** Flush the tail to the hub, and have the end witnessed, before the process goes away. */
  let drained = false;
  const drain = async () => {
    if (drained) return;
    drained = true;
    finish();
    if (sink) await sink.stop();
    await witness();
  };
  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.on(signal, async () => {
      await drain();
      process.exit(code);
    });
  }

  const code = await proxy.start();
  await drain();
  const s = proxy.stats;
  err(
    c.grey(
      `vouchwell · ${log.size} receipts · ${s.forwarded} allowed · ${s.denied} blocked · ` +
        `${s.approved}/${s.escalated} approvals · ` +
        (monitor ? `${s.wouldDeny + s.wouldEscalate} would have been stopped (monitor mode) · ` : '') +
        `root ${log.root.slice(0, 16)}…` +
        (sink ? ` · hub ${sink.status().behind === 0 ? 'in sync' : `${sink.status().behind} behind`}` : ''),
    ),
  );
  return code;
}

/** @param {any} args */
function cmdVerify(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  const res = log.audit();

  heading(`Audit · ${log.logId}`);
  kv([
    ['entries', String(res.size)],
    ['root', res.root],
    ['head', log.head],
    ['checkpoints', String(log.checkpoints().length)],
    ['keys', Object.keys(log.keyring).join(', ')],
  ]);
  out('');

  if (res.ok) {
    ok(c.bold('Every receipt verifies. The chain is unbroken and extends every checkpoint.'));
    out('');
    reportClockWarnings(res.warnings.map((w) => `entry ${w.seq}: ${w.message}`));
    const open = reportUnfinished(log.entries);
    return open && args['fail-on-unfinished'] ? 3 : 0;
  }

  bad(c.bold(`${res.issues.length} problem(s) found:`));
  out('');
  for (const i of res.issues) {
    const where = i.seq !== undefined ? c.grey(`entry ${i.seq}`) : c.grey('log');
    out(`  ${c.red(i.kind.padEnd(10))} ${where}  ${plain(i.message)}`);
  }
  out('');
  if (log.torn && res.issues.length === 1) {
    // The one finding with an innocent cause, which the message gives.
    warn('Every receipt before that line verifies.');
    out('');
    return 1;
  }
  warn('This log has been altered since it was written. Treat it as evidence of tampering,');
  warn('not as a corrupted file to repair.');
  out('');
  return 1;
}

/**
 * Say which actions were authorised and sent but never came back.
 *
 * The log is intact either way, so this is a warning and not a verification
 * failure; `--fail-on-unfinished` turns it into exit code 3 for monitoring.
 *
 * @param {any[]} entries
 * @returns {number} How many were found.
 */
function reportUnfinished(entries) {
  const found = findUnfinished(entries);
  const all = [
    ...found.unfinished.map((u) => ({ ...u, why: 'no result recorded' })),
    ...found.abandoned.map((u) => ({ ...u, why: 'recorder stopped before the reply' })),
  ].sort((a, b) => a.seq - b.seq);

  if (found.inFlight.length) {
    info(`${found.inFlight.length} call(s) are still out, started in the last few minutes.`);
    out('');
  }
  if (found.orphans.length) {
    warn(`${found.orphans.length} result receipt(s) name an intent this log does not hold: ` +
      `entries ${found.orphans.slice(0, 10).map((o) => o.seq).join(', ')}.`);
    out('');
  }
  if (all.length === 0) return 0;

  warn(c.bold(`${all.length} action(s) were authorised and sent, but never finished:`));
  out('');
  table(
    ['#', 'when', 'tool', 'principal', 'session', 'why'],
    all.slice(0, 20).map((u) => [
      c.grey(String(u.seq)), plain(u.ts), plain(u.target), c.grey(plain(u.principal)), c.grey(plain(u.session)), c.yellow(u.why),
    ]),
  );
  if (all.length > 20) out(c.grey(`  …and ${all.length - 20} more: vw log --unfinished`));
  out('');
  warn('Whether these happened is not in the log: check each with the system it called.');
  out('');
  return all.length;
}

/** @param {any} args */
function cmdLog(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  const limit = wholeFlag(args, 'tail', 1) ?? wholeFlag(args, 'n', 1) ?? 20;
  let entries = log.entries;

  if (args.target) entries = entries.filter((r) => r.action.target.includes(args.target));
  if (args.principal) entries = entries.filter((r) => r.actor.principal === args.principal);
  if (args.denied) entries = entries.filter((r) => r.decision.outcome !== 'allow');
  if (args['would-block']) entries = entries.filter((r) => r.decision.wouldBe && r.phase !== 'outcome');
  if (args.session) entries = entries.filter((r) => r.actor.session === args.session);
  if (args.unfinished) {
    const found = findUnfinished(log.entries);
    const open = new Set([...found.unfinished, ...found.abandoned].map((u) => u.seq));
    entries = entries.filter((r) => open.has(r.seq));
  }

  const shown = entries.slice(-limit);

  if (args.json) {
    out(JSON.stringify(shown, null, 2));
    return 0;
  }

  heading(`${log.logId} · showing ${shown.length} of ${entries.length}`);
  if (shown.length === 0) {
    out('  ' + c.grey('nothing recorded yet'));
    out('');
    return 0;
  }

  // A time alone says when only while everything shown is from one day.
  const oneDay = new Set([...shown.map((r) => r.ts.slice(0, 10)), new Date().toISOString().slice(0, 10)]).size === 1;
  table(
    ['#', oneDay ? 'when' : 'when (UTC)', 'outcome', 'tool', 'principal', 'detail'],
    shown.map((r) => [
      c.grey(String(r.seq)),
      plain(oneDay ? r.ts.slice(11, 19) : r.ts.slice(0, 19).replace('T', ' ')),
      r.decision.wouldBe ? c.yellow(`would ${r.decision.wouldBe}`) : outcomeBadge(r.decision.outcome),
      plain(r.action.target),
      c.grey(plain(r.actor.principal)),
      r.decision.outcome === 'allow' && !(r.decision.wouldBe && !r.result)
        ? c.grey(
            r.result
              ? `${plain(r.result.status)}${r.result.latencyMs !== undefined ? ` ${r.result.latencyMs}ms` : ''}`
              // An intent receipt is the record that the call was authorised
              // and sent, written before the reply could exist.
              : 'committed, awaiting result',
          )
        : c.yellow(plain(String(r.decision.reason ?? '').slice(0, 60))),
    ]),
  );
  out('');
  return 0;
}

/** @param {any} args */
function cmdExport(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  const file = args._[1] ?? `vouchwell-${log.logId}-${Date.now()}.bundle.json`;

  /** @type {((r: any) => boolean)|undefined} */
  let filter;
  const since = dateFlag(args, 'since');
  if (since) filter = (r) => r.ts >= since;
  if (args.session) {
    const prev = filter;
    filter = (r) => r.actor.session === args.session && (!prev || prev(r));
  }

  const bundle = log.bundle(filter ? { filter } : {});
  fs.writeFileSync(file, JSON.stringify(bundle, null, 2) + '\n');

  heading('Evidence bundle written');
  kv([
    ['file', file],
    ['entries', `${bundle.entries.length}${bundle.partial ? ` (of ${bundle.treeSize})` : ''}`],
    ['root', bundle.root],
    ['size', `${(fs.statSync(file).size / 1024).toFixed(1)} KB`],
  ]);
  out('');
  info('This bundle contains no payloads and no salts — it is safe to send.');
  info(`The recipient verifies it with:  ${c.cyan(`vw check ${path.basename(file)}`)}`);
  out('');
  return 0;
}

/** @param {any} args */
function cmdCheck(args) {
  const file = args._[1];
  if (!file) {
    bad('which bundle? `vw check <file.bundle.json>`');
    return 2;
  }
  // Strict: `Number('abc')` is NaN, and a NaN minimum used to compare false
  // against every count, silently turning the witness requirement off.
  const minWitnesses = args.witnesses === undefined ? 0 : Number(args.witnesses);
  if (!Number.isInteger(minWitnesses) || minWitnesses < 0) {
    bad(`--witnesses must be a whole number, got ${JSON.stringify(args.witnesses)}`);
    return 2;
  }
  let bundle;
  try {
    bundle = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    if (args.json) {
      out(JSON.stringify({ file, ok: false, issues: [`cannot read ${file}: ${/** @type {Error} */ (err).message}`] }));
      return 1;
    }
    throw err;
  }
  const trustedWitnesses = witnessKeysFrom(args);
  const trustedLogKeys = logKeysFrom(args);
  const res = verifyBundle(bundle, {
    expectRoot: args.root,
    minWitnesses,
    trustedWitnesses,
    trustedLogKeys,
  });
  // Who signed it, by kid and public key, as the bundle states it. Shown so
  // the key can be compared with the one its owner published (`vw keys`),
  // and pinned from then on.
  const signers = [...new Set((bundle.entries ?? []).map((/** @type {any} */ e) => e?.receipt?.attest?.kid).filter((k) => typeof k === 'string'))]
    .map((kid) => ({ kid, publicKey: typeof bundle.keyring?.[kid] === 'string' ? bundle.keyring[kid] : null }));

  if (args.json) {
    out(JSON.stringify({
      file,
      ok: res.ok,
      log: typeof bundle.log === 'string' ? bundle.log : null,
      entries: res.checked,
      treeSize: Number.isInteger(bundle.treeSize) ? bundle.treeSize : null,
      partial: bundle.partial === true,
      root: typeof bundle.root === 'string' ? bundle.root : null,
      checkpoints: Array.isArray(bundle.checkpoints) ? bundle.checkpoints.length : 0,
      signers,
      logKeyPinned: Boolean(trustedLogKeys),
      witnessesRequired: minWitnesses,
      witnessedSize: res.witnessedSize ?? null,
      issues: res.issues,
      warnings: res.warnings ?? [],
    }));
    return res.ok ? 0 : 1;
  }

  // Everything here comes from the bundle, which is the untrusted input this
  // command exists for: escape sequences in it must not reach the terminal,
  // where they could paint a verdict over the real one.
  // The label on a bundle is not signed. The name in its receipts is, and on
  // a bundle from a hub the two differ honestly: shown, so a reader knows
  // which one to compare with what they were told.
  const signedAs = [...new Set((bundle.entries ?? []).map((/** @type {any} */ e) => e?.receipt?.log).filter((l) => typeof l === 'string'))];
  heading(`Bundle · ${plain(bundle.log)}`);
  kv([
    ...(signedAs.length && (signedAs.length > 1 || signedAs[0] !== bundle.log)
      ? [/** @type {[string, string]} */ (['signed as', signedAs.slice(0, 3).map(plain).join(', ')])] : []),
    ['exported', plain(bundle.exported ?? '—')],
    ['entries', `${res.checked}${bundle.partial ? ` (a subset of ${plain(bundle.treeSize)})` : ''}`],
    ['root', plain(bundle.root)],
    ['checkpoints', String(Array.isArray(bundle.checkpoints) ? bundle.checkpoints.length : 0)],
  ]);
  out('');

  if (res.ok) {
    ok(c.bold('Verified. Every receipt is signed and provably part of this log.'));
    out('');
    reportClockWarnings(res.warnings);
    const claimsWitnesses = (bundle.checkpoints ?? []).some((cp) =>
      (cp.sigs ?? []).some((s) => s.role === 'witness'),
    );
    if (res.witnessedSize !== undefined && res.witnessedSize < bundle.treeSize) {
      out('');
      const covered = res.witnessedSize === 0 ? 'none' : `entries 0–${res.witnessedSize - 1}`;
      warn(`Witnesses vouch for ${covered} of ${bundle.treeSize}. Entries from ${res.witnessedSize} on are`);
      warn('signed by the log alone; a newer witnessed checkpoint would cover them.');
    }
    if (!trustedLogKeys && signers.length) {
      out('');
      warn('Nothing outside this bundle says whose key signed it. Compare it with the key');
      warn(`the log's owner published (${c.cyan('vw keys')}), then pin it:`);
      for (const sgn of signers) warn(`  ${c.cyan(`vw check <file> --log-key ${plain(sgn.kid)}=${plain(sgn.publicKey ?? '?')}`)}`);
    }
    if (claimsWitnesses && !trustedWitnesses) {
      out('');
      warn('This bundle carries witness signatures, but none were checked against keys you chose.');
      warn('The bundle\'s own keyring cannot vouch for its witnesses. Pin the ones you trust:');
      warn(`  ${c.cyan('vw check <file> --witnesses N --witness-key <kid>=<publicKey>')}`);
    }
    if (bundle.partial) {
      out('');
      warn('This is a filtered export. Each entry shown is proven genuine, but the');
      warn('bundle cannot prove that nothing relevant was left out. Ask for a full');
      warn(`export, or compare the root against a witness: ${c.cyan('vw check --root <root>')}`);
    }
    out('');
    return 0;
  }

  bad(c.bold(`${res.issues.length} problem(s):`));
  out('');
  // Issue messages quote the bundle (key ids, roots, sizes): escaped too.
  for (const i of res.issues) out(`  ${c.red('✗')} ${plain(i)}`);
  out('');
  return 1;
}

/** @param {any} args */
function cmdProve(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  const seq = Number(args._[1]);
  if (!Number.isInteger(seq)) {
    bad('which entry? `vw prove <seq>`');
    return 2;
  }
  const proof = log.proofFor(seq);
  if (args.json) {
    out(JSON.stringify({ ...proof, receipt: log.entries[seq] }, null, 2));
    return 0;
  }

  const r = log.entries[seq];
  heading(`Inclusion proof · entry ${seq}`);
  kv([
    ['tool', plain(r.action.target)],
    ['outcome', outcomeBadge(r.decision.outcome)],
    ['when', r.ts],
    ['principal', plain(r.actor.principal)],
    ['leaf', proof.leaf],
    ['root', proof.root],
    ['tree size', String(proof.treeSize)],
    ['path', `${proof.proof.length} hashes`],
  ]);
  out('');
  const good = verifyInclusion({
    leafHash: unhex(proof.leaf),
    index: proof.seq,
    treeSize: proof.treeSize,
    proof: proof.proof.map(unhex),
    root: unhex(proof.root),
  });
  if (good) ok('Proof checks out against the current root.');
  else bad('Proof does not verify — the log is inconsistent.');
  out('');
  return good ? 0 : 1;
}

/**
 * What shredding cannot reach. Salts go, so commitments can no longer be
 * opened, but a redacted preview is part of the signed receipt and stays.
 * Redaction masks what it recognises (keys, cards, emails, phone numbers),
 * not a name or an address, so an erasure has to account for the previews.
 *
 * @param {any[]} receipts
 */
function previewWarning(receipts) {
  const kept = receipts.filter((r) => r.action?.params?.preview !== undefined || r.result?.payload?.preview !== undefined).length;
  if (kept === 0) return;
  out('');
  warn(`${kept} of these receipts keep a redacted preview of their arguments or result. A preview is`);
  warn('signed into the receipt, so shredding cannot remove it, and redaction masks keys, cards,');
  warn('emails and phone numbers, not names or addresses. Check them before calling this an');
  warn(`erasure (${c.cyan('vw log --json')}). For logs that will hold personal data, record with`);
  warn(`${c.cyan('"previews": "none"')} in ${CONFIG}: commitments only.`);
}

/**
 * Clock regressions: worth knowing about, but not tampering. Clocks step
 * backwards (NTP, a resumed VM) and a log written across one is still sound.
 *
 * @param {string[] | undefined} warnings
 */
function reportClockWarnings(warnings) {
  if (!warnings?.length) return;
  warn(`${warnings.length} timestamp(s) go backwards, as when a clock is corrected. Not a failure:`);
  for (const w of warnings.slice(0, 5)) out(`    ${c.grey(plain(w))}`);
  if (warnings.length > 5) out(c.grey(`    …and ${warnings.length - 5} more`));
  out('');
}

/** @param {any} args */
function cmdShred(args) {
  // Everything given has to hold. Only the first used to count, so
  // `--before 2026-01-01 --principal jo@…` destroyed everyone's.
  /** @type {((r: any) => boolean)[]} */
  const tests = [];
  /** @type {string[]} */
  const words = [];
  const cutoff = dateFlag(args, 'before');
  if (cutoff) {
    tests.push((r) => r.ts < cutoff);
    words.push(`recorded before ${cutoff}`);
  }
  if (args.principal !== undefined) {
    tests.push((r) => r.actor.principal === args.principal);
    words.push(`acting for ${args.principal}`);
  }
  if (args.session !== undefined) {
    tests.push((r) => r.actor.session === args.session);
    words.push(`from session ${args.session}`);
  }
  const seq = wholeFlag(args, 'seq', 0);
  if (seq !== undefined) {
    tests.push((r) => r.seq === seq);
    words.push(`numbered ${seq}`);
  }

  if (tests.length === 0) {
    bad('specify what to shred: --before <date>, --principal <id>, --session <id>, or --seq <n>; together, all must hold');
    return 2;
  }
  const predicate = (/** @type {any} */ r) => tests.every((test) => test(r));
  const described = words.join(', ');

  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir);

  const matching = log.entries.filter(predicate);
  if (matching.length === 0) {
    info(`nothing matches ${described}`);
    return 0;
  }

  if (!args.yes) {
    heading('Crypto-shred (dry run)');
    previewWarning(matching);
    out(`  This would destroy the commitment salts for ${c.bold(String(matching.length))} entries ${described}.`);
    out('');
    out('  After shredding, those payloads cannot be confirmed by anyone — including you,');
    out('  including under subpoena. Signatures, chain links and inclusion proofs all');
    out('  keep verifying, so the audit trail survives intact.');
    out('');
    out(`  Re-run with ${c.cyan('--yes')} to proceed. This cannot be undone.`);
    out('');
    return 0;
  }

  const n = log.shred(predicate);
  ok(`shredded ${n} payload commitment(s) ${described}`);
  previewWarning(matching);
  const audit = log.audit();
  if (audit.ok) ok('the audit trail still verifies end to end');
  else bad('the log no longer verifies — investigate before relying on it');
  out('');
  return audit.ok ? 0 : 1;
}

/** @param {any} args */
function cmdKeys(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  if (args.json) {
    // Only this log's own: the form `vw check --log-keys` and the verify action read.
    out(JSON.stringify({ [log.config.kid]: log.keyring[log.config.kid] }, null, 2));
    return 0;
  }
  heading(`Keys · ${log.logId}`);
  for (const [kid, pub] of Object.entries(log.keyring)) {
    const role = kid === log.config.kid ? c.green('this log') : c.grey('trusted');
    out(`  ${c.bold(kid)}  ${role}`);
    out(`  ${c.grey(pub)}`);
    out('');
  }
  info('Publish these public keys wherever your auditors will look for them.');
  info('A verifier that gets its keys from the same place it gets the log proves nothing.');
  out('');
  return 0;
}

/** @param {any} args */
function cmdWitness(args) {
  const dir = path.resolve(args.out ?? '.vouchwell-witness');
  if (args._[1] === 'keygen') {
    const { identity, privateKeyPem } = generateIdentity();
    fs.mkdirSync(dir, { recursive: true });
    if (!writeIfAbsent(path.join(dir, 'key.pem'), privateKeyPem, 0o600)) {
      // Everything it ever signed is checked against the key published for
      // it. Replacing the private half would end that identity.
      bad(`there is already a witness key at ${path.join(dir, 'key.pem')}; it was left as it is`);
      info(`make another somewhere else with ${c.cyan('vw witness keygen --out <dir>')}`);
      return 1;
    }
    fs.writeFileSync(
      path.join(dir, 'public.json'),
      JSON.stringify({ kid: identity.kid, publicKey: identity.publicKey }, null, 2) + '\n',
    );
    heading('Witness identity created');
    kv([['kid', identity.kid], ['dir', dir]]);
    out('');
    info('Give the kid and public key to every log that should be witnessed:');
    out(`  ${c.cyan(`vw trust ${identity.kid} ${identity.publicKey}`)}`);
    out('');
    return 0;
  }
  bad('usage: vw witness keygen [--out <dir>]');
  return 2;
}

/** @param {any} args */
function cmdTrust(args) {
  const { dir } = loadConfig(args);
  const [, kid, pub] = args._;
  if (!kid || !pub) {
    bad('usage: vw trust <kid> <publicKey>');
    return 2;
  }
  const log = ProofLog.open(dir);
  log.trustKey(kid, pub);
  ok(`now trusting ${kid}`);
  return 0;
}

/** @param {any} args */
function cmdStats(args) {
  const { dir } = loadConfig(args);
  const log = ProofLog.open(dir, { readOnly: true });
  const e = log.entries;

  const byOutcome = { allow: 0, deny: 0, escalate: 0 };
  /** @type {Record<string, number>} */
  const byTool = {};
  /** @type {Record<string, number>} */
  const spend = {};
  let errors = 0;
  let unenforced = 0;
  /** @type {Record<string, number>} */
  const wouldBlock = {};
  let latency = 0;
  let timed = 0;

  for (const r of e) {
    byOutcome[r.decision.outcome] = (byOutcome[r.decision.outcome] ?? 0) + 1;
    byTool[r.action.target] = (byTool[r.action.target] ?? 0) + 1;
    if (r.result?.status === 'error') errors++;
    // Counted per call, not per receipt: a monitored call that ran has an
    // intent and an outcome, and both carry the verdict.
    if (r.phase !== 'outcome') {
      if (r.decision.enforced === false) unenforced++;
      if (r.decision.wouldBe) {
        for (const rule of r.decision.rules.length ? r.decision.rules : ['(default)']) {
          wouldBlock[rule] = (wouldBlock[rule] ?? 0) + 1;
        }
      }
    }
    if (r.result?.latencyMs !== undefined) {
      latency += r.result.latencyMs;
      timed++;
    }
    for (const [k, v] of Object.entries(r.action.metrics ?? {})) {
      if (r.decision.outcome === 'allow') spend[k] = (spend[k] ?? 0) + Number(v);
    }
  }

  heading(`${log.logId}`);
  kv([
    ['receipts', String(e.length)],
    ['allowed', c.green(String(byOutcome.allow))],
    ['blocked', byOutcome.deny ? c.red(String(byOutcome.deny)) : '0'],
    ...(unenforced ? [['not enforced', c.yellow(`${unenforced} calls ran in monitor mode`)]] : []),
    ['tool errors', String(errors)],
    ['avg latency', timed ? `${Math.round(latency / timed)} ms` : '—'],
    ['root', log.root.slice(0, 32) + '…'],
  ]);

  if (Object.keys(spend).length) {
    heading('Committed spend');
    kv(Object.entries(spend).map(([k, v]) => [plain(k), v.toFixed(2)]));
  }

  if (Object.keys(wouldBlock).length) {
    heading('Would have been stopped (monitor mode)');
    kv(Object.entries(wouldBlock).sort((a, b) => b[1] - a[1]).map(([rule, n]) => [rule, c.yellow(String(n))]));
  }

  const top = Object.entries(byTool).sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (top.length) {
    heading('Busiest tools');
    kv(top.map(([t, n]) => [plain(t), String(n)]));
  }
  out('');
  return 0;
}

/** @param {any} args */
async function cmdDash(args) {
  const { dir } = loadConfig(args);
  const { serve } = await import('@vouchwell/dashboard');
  const port = wholeFlag(args, 'port', 0) ?? 7788;
  const url = await serve({ dir, port });
  heading('Vouchwell dashboard');
  kv([['url', c.cyan(url)], ['log', path.relative(process.cwd(), dir) || '.']]);
  out('');
  info('Ctrl-C to stop.');
  return new Promise(() => {});
}

function cmdHelp() {
  out('');
  out(`  ${c.bold('vouchwell')} ${c.grey(VERSION)} — tamper-evident receipts for AI agent actions`);
  out('');
  out(`  ${c.bold('Setup')}`);
  out(`    ${c.cyan('vw demo')}                        see it work: an agent session, then four attacks on its log`);
  out(`    ${c.cyan('vw init')}                        create a log, a starter policy, and a config  ${c.grey('[--template a,b]')}`);
  out('');
  out(`  ${c.bold('Run')}`);
  out(`    ${c.cyan('vw proxy -- <cmd...>')}           wrap an MCP server; enforce policy, write receipts`);
  out(`      ${c.grey('--namespace <ns>')}            prefix tool names in receipts`);
  out(`      ${c.grey('--principal <id>')}            who the agent is acting for`);
  out(`      ${c.grey('--approve tty|webhook|deny')}  how escalations get resolved`);
  out(`      ${c.grey('--no-remote')}                 record locally only, ignore the hub`);
  out(`      ${c.grey('--monitor')}                   block nothing; record what policy would block`);
  out(`      ${c.grey('--enforce')}                   gate even if the config says "monitor": true`);
  out(`      ${c.grey('--previews all|params|none')}  redacted previews receipts keep (signed: shred cannot remove them)`);
  out(`    ${c.cyan('vw hook install')}                record and gate a coding agent's own tools: shell, edits, reads  ${c.grey('[--client codex|cursor --user --local --monitor]')}`);
  out(`    ${c.cyan('vw hook evidence [dir]')}         checkpoint, and write the log as a bundle to publish  ${c.grey('[default evidence/]')}`);
  out(`    ${c.cyan('vw mcp')}                         this log as an MCP server: agents read, verify and export it  ${c.grey('[--log --config]')}`);
  out('');
  out(`  ${c.bold('Inspect')}`);
  out(`    ${c.cyan('vw log')}                         recent receipts  ${c.grey('[--tail N --denied --would-block --unfinished --target X --json]')}`);
  out(`    ${c.cyan('vw stats')}                       totals, spend, busiest tools`);
  out(`    ${c.cyan('vw policy templates')}            ready-made policies: secrets, destructive SQL, payments…`);
  out(`    ${c.cyan('vw policy template <id...>')}     print or write a policy from templates  ${c.grey('[--out file --explain]')}`);
  out(`    ${c.cyan('vw policy test [file]')}          replay the log against a policy  ${c.grey('[--since --fail-on-change --json]')}`);
  out(`    ${c.cyan('vw dash')}                        browsable dashboard  ${c.grey('[--port 7788]')}`);
  out('');
  out(`  ${c.bold('Prove')}`);
  out(`    ${c.cyan('vw verify')}                      audit the local log end to end  ${c.grey('[--fail-on-unfinished]')}`);
  out(`    ${c.cyan('vw prove <seq>')}                 inclusion proof for one receipt`);
  out(`    ${c.cyan('vw export [file]')}               evidence bundle for a third party  ${c.grey('[--since --session]')}`);
  out(`    ${c.cyan('vw check <file>')}                verify a bundle with nothing but itself  ${c.grey('[--log-key kid=pub --witnesses N --witness-keys f --json]')}`);
  out(`    ${c.cyan('vw report')}                      evidence pack for auditors: AI Act, SOC 2  ${c.grey('[--since --until --out --framework]')}`);
  out('');
  out(`  ${c.bold('Hub')}   ${c.grey('connect to a Vouchwell hub for your team')}`);
  out(`    ${c.cyan('vw remote add --url <hub> --token <key>')}   connect this machine ${c.grey('[--insecure for plain http]')}`);
  out(`    ${c.cyan('vw push')}                        ship local receipts the hub is missing`);
  out(`    ${c.cyan('vw remote-verify <log>')}         verify a hosted log from outside`);
  out(`    ${c.cyan('vw policy push|pull|list')}       manage the org's shared policy`);
  out(`    ${c.cyan('vw cosign')}                      have the hub's witness counter-sign`);
  out(`    ${c.cyan('vw slack connect|status|test')}   approve escalations from Slack (admin key)`);
  out(`    ${c.cyan('vw witnesses list|add|remove')}   outside witnesses for every hub checkpoint (admin key)`);
  out(`    ${c.cyan('vw streams list|add|test')}       receipts and audit events to Splunk, Datadog, OTel, a webhook (admin key)`);
  out('');
  out(`  ${c.bold('Govern')}`);
  out(`    ${c.cyan('vw keys')}                        public keys to publish for verifiers  ${c.grey('[--json]')}`);
  out(`    ${c.cyan('vw witness keygen')}              create an independent witness identity`);
  out(`    ${c.cyan('vw trust <kid> <pubkey>')}        trust a witness or another signer`);
  out(`    ${c.cyan('vw shred --before <date>')}       destroy payload commitments, keep the audit trail  ${c.grey('[--principal --session --seq --yes]')}`);
  out('');
  return 0;
}

// ─────────────────────────────────────────────────────────────── main ──

const COMMANDS = {
  // Loaded on demand, like the dashboard: `vw hook` runs on every tool call
  // and should not pay to parse a demo.
  demo: async () => (await import('./demo.js')).runDemo(),
  init: cmdInit,
  remote: cmdRemote,
  push: (/** @type {any} */ args) => cmdPush(args, loadConfig(args)),
  'remote-verify': (/** @type {any} */ args) => cmdRemoteVerify(args, loadConfig(args)),
  // `test` replays the local log and templates are built in, so neither
  // needs a hub; the rest talk to one.
  policy: (/** @type {any} */ args) =>
    args._[1] === 'test' ? cmdPolicyTest(args, loadConfig(args))
      : args._[1] === 'templates' ? cmdPolicyTemplates(args)
        : args._[1] === 'template' ? cmdPolicyTemplate(args)
          : cmdPolicy(args),
  cosign: (/** @type {any} */ args) => cmdCosign(args, loadConfig(args)),
  slack: cmdSlack,
  witnesses: cmdWitnesses,
  streams: cmdStreams,
  report: (/** @type {any} */ args) => cmdReport(args, loadConfig(args), VERSION),
  proxy: cmdProxy,
  hook: (/** @type {any} */ args) => cmdHook(args, { loadConfig, loadPolicy, version: VERSION }),
  mcp: (/** @type {any} */ args) => cmdMcp(args, { loadConfig, version: VERSION }),
  verify: cmdVerify,
  audit: cmdVerify,
  log: cmdLog,
  ls: cmdLog,
  export: cmdExport,
  check: cmdCheck,
  prove: cmdProve,
  shred: cmdShred,
  keys: cmdKeys,
  witness: cmdWitness,
  trust: cmdTrust,
  stats: cmdStats,
  dash: cmdDash,
  help: cmdHelp,
};

/** @param {unknown} e */
function usage(e) {
  err(`${c.red('✗')} ${/** @type {Error} */ (e).message}`);
  return 2;
}

async function main() {
  // PROOFWIRE_* settings from before the rename keep working.
  adoptLegacyEnv();
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    return usage(e);
  }
  const name = args._[0];

  if (args.version || args.v) {
    out(VERSION);
    return 0;
  }
  if (!name || args.help || args.h) return cmdHelp();

  const command = Object.hasOwn(COMMANDS, name) ? COMMANDS[name] : undefined;
  if (!command) {
    bad(`unknown command "${name}"`);
    out(`  try ${c.cyan('vw help')}`);
    return 2;
  }

  try {
    checkFlags(args);
    return await command(args);
  } catch (e) {
    if (e instanceof UsageError) return usage(e);
    // A proxy's and a hook's stdout carry a protocol, whatever went wrong.
    if (name === 'proxy' || name === 'hook' || name === 'mcp') err(`vouchwell: ${/** @type {Error} */ (e).message}`);
    else bad(/** @type {Error} */ (e).message);
    if (process.env.VOUCHWELL_DEBUG) err(String(/** @type {Error} */ (e).stack));
    return 1;
  }
}

process.exitCode = await main();
