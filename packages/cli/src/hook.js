import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ProofLog, LogAppender, History, parseWindow, entryHash, canonicalize, withLock, lockIsBusy, ignoreSecrets,
} from '@vouchwell/core';
import { extractMetricsChecked, validateMetrics } from '@vouchwell/proxy';

// The writer lock lives in the core now, shared with `vw proxy`; re-exported for
// this module's callers and tests.
export { withLock, lockIsBusy };
import { c, out, err, ok, bad, info, heading, kv } from './ui.js';

/**
 * `vw hook`: record, and gate, what a coding agent does with its own tools.
 *
 * `vw proxy` sees an agent's MCP servers. A coding agent does most of its work
 * with built-in tools instead: it runs shell commands, reads and edits files,
 * fetches pages. Claude Code runs a command before and after every one of
 * those (its hooks), and this is that command. Claude Code writes one JSON
 * event to stdin per call:
 *
 *   PreToolUse          the policy decides. Allowed: an `intent` receipt,
 *                       durable before the tool runs. Refused: one receipt,
 *                       and Claude Code is told to deny the call. Escalated:
 *                       Claude Code asks its user, who is the approver.
 *   PostToolUse         the `outcome` receipt, linked to its intent.
 *   PostToolUseFailure  the same, as an error.
 *   PermissionDenied    Claude Code's own permission check refused it.
 *   SessionEnd          anything still open is closed as not run, and the log
 *                       is checkpointed.
 *
 * Each event is a separate process, so what one event leaves for the next (the
 * intent a tool call's outcome links to) is kept beside the log, and every
 * process takes a lock first: Claude Code runs the hooks of parallel tool calls
 * at the same time, and two writers would fork the chain.
 *
 * Claude Code's own permission prompts still apply. An allowed call is
 * recorded, not approved: the hook says nothing and the prompt, if any, is
 * shown as usual.
 *
 * OpenAI's Codex CLI and Cursor run hooks too (`--client codex|cursor`). Their
 * events are translated into the ones above on the way in, and decisions into
 * each one's own answer on the way out; see CLIENTS.
 */

const EVENTS = ['PreToolUse', 'PostToolUse', 'PostToolUseFailure', 'PermissionDenied', 'SessionEnd'];
const TOOL_EVENTS = new Set(['PreToolUse', 'PostToolUse', 'PostToolUseFailure', 'PermissionDenied']);
const PENDING = 'hook-pending.json';

/**
 * The coding agents `vw hook` speaks to. Claude Code's event names and fields
 * are the vocabulary inside; another client's are mapped to them by
 * normalizeEvent, and decisions go back in that client's own form (respond).
 *
 *   codex   the same events and fields as Claude Code, and the same answer
 *           JSON, but a PreToolUse hook cannot answer "ask": Codex rejects it.
 *           An escalation is refused instead, saying why. Codex has no
 *           failure or permission-denied events; SessionEnd closes the rest.
 *   cursor  its own camelCase events (preToolUse, postToolUse,
 *           postToolUseFailure, sessionEnd), `conversation_id` for the
 *           session, MCP arguments sometimes as a JSON string, and a flat
 *           `{ permission, user_message, agent_message }` answer. Hooks may
 *           run outside the project, so the workspace root is where it works.
 *
 * @type {Record<string, { label: string, canAsk: boolean, session: string, events?: Record<string, string> }>}
 */
export const CLIENTS = {
  'claude-code': { label: 'Claude Code', canAsk: true, session: 'cc_' },
  codex: { label: 'Codex', canAsk: false, session: 'codex_' },
  cursor: {
    label: 'Cursor',
    canAsk: true,
    session: 'cursor_',
    events: { preToolUse: 'PreToolUse', postToolUse: 'PostToolUse', postToolUseFailure: 'PostToolUseFailure', sessionEnd: 'SessionEnd' },
  },
};

/** Which client this hook serves. @param {any} args */
function clientOf(args) {
  const id = args.client ?? 'claude-code';
  if (typeof id !== 'string' || !Object.hasOwn(CLIENTS, id)) {
    throw new Error(`--client must be one of ${Object.keys(CLIENTS).join(', ')}`);
  }
  return id;
}

/**
 * A client's event, in Claude Code's vocabulary. Exported for tests.
 *
 * @param {any} raw
 * @param {string} client
 */
export function normalizeEvent(raw, client) {
  const map = CLIENTS[client]?.events;
  if (!map || raw === null || typeof raw !== 'object') return raw;
  let input = raw.tool_input;
  if (typeof input === 'string') {
    try {
      input = JSON.parse(input);
    } catch {
      // Not JSON after all: recorded as the string it is.
    }
  }
  return {
    hook_event_name: Object.hasOwn(map, raw.hook_event_name) ? map[raw.hook_event_name] : undefined,
    session_id: raw.conversation_id ?? raw.session_id,
    tool_name: raw.tool_name,
    tool_use_id: raw.tool_use_id,
    tool_input: input,
    tool_response: raw.tool_response ?? raw.output,
    duration_ms: raw.duration_ms ?? raw.duration,
    error: raw.error ?? raw.error_message,
    cwd: workspaceOf(raw),
  };
}

/** The project a Cursor event is about. @param {any} raw */
function workspaceOf(raw) {
  let dir = typeof raw.cwd === 'string' && raw.cwd ? raw.cwd : Array.isArray(raw.workspace_roots) ? raw.workspace_roots[0] : undefined;
  if (typeof dir !== 'string' || !dir) return undefined;
  // On Windows Cursor writes roots as "/C:/Users/…".
  if (/^\/[A-Za-z]:[\\/]/.test(dir)) dir = dir.slice(1);
  return dir;
}

/**
 * @param {any} args
 * @param {{ loadConfig: (args: any) => { dir: string, config: any }, loadPolicy: (config: any, args: any) => any, version: string }} deps
 */
export async function cmdHook(args, deps) {
  const sub = args._[1];
  if (sub === 'install') return install(args);
  if (sub === 'uninstall') return uninstall(args);
  if (sub === 'evidence') return evidence(args, deps);
  if (sub !== undefined) {
    bad(`unknown hook command "${sub}"; try install, uninstall, evidence, or no argument to handle an event from stdin`);
    return 2;
  }
  return handleEvent(args, deps, fs.readFileSync(0, 'utf8'));
}

// ─────────────────────────────────────────────────────────────── events ──

/**
 * Handle one event. Exported for tests, which pass the event text directly.
 *
 * Returns the exit code. Anything Claude Code should act on is written to
 * stdout as its hook JSON; everything else goes to stderr.
 *
 * @param {any} args
 * @param {{ loadConfig: (args: any) => { dir: string, config: any }, loadPolicy: (config: any, args: any) => any, version: string }} deps
 * @param {string} text
 */
export function handleEvent(args, deps, text) {
  // For the person at the keyboard, never the agent: the agent's shell
  // cannot change the environment Claude Code starts hooks with.
  if (process.env.VOUCHWELL_HOOK === 'off') return 0;

  let client;
  try {
    client = clientOf(args);
  } catch (e) {
    err(`vouchwell hook: ${/** @type {Error} */ (e).message}`);
    return 2;
  }

  /** @type {any} */
  let event;
  try {
    // A byte-order mark is not JSON; some clients write one on Windows.
    event = normalizeEvent(JSON.parse(text.replace(/^\uFEFF/, '')), client);
  } catch {
    err(`vouchwell hook: expected one JSON event on stdin, from a ${CLIENTS[client].label} hook`);
    return 2;
  }
  const name = event?.hook_event_name;
  if (!EVENTS.includes(name)) return 0; // Not one this handles: say nothing.

  // Decided from the command line until the config is read, so that a config
  // that cannot be read still fails closed when enforcing.
  let monitor = !args.enforce && args.monitor === true;

  try {
    // Cursor may start hooks from outside the project; the event says which
    // workspace it is about, and the project's config and log are there.
    if (CLIENTS[client].events && args.config === undefined && args.log === undefined &&
        typeof event.cwd === 'string' && fs.statSync(event.cwd, { throwIfNoEntry: false })?.isDirectory()) {
      process.chdir(event.cwd);
    }
    const { dir, config } = deps.loadConfig(args);
    const settings = { ...(config.hook ?? {}) };
    monitor = !args.enforce && (args.monitor === true || (settings.monitor ?? config.monitor) === true);
    validateMetrics(config.metrics);
    return withLock(dir, () => {
      const log = openOrCreate(dir);
      const ctx = {
        log,
        dir,
        monitor,
        client,
        actor: {
          agent: args.agent ?? settings.agent ?? client,
          runtime: `vouchwell-hook/${deps.version}`,
          session: `${CLIENTS[client].session}${event.session_id ?? 'unknown'}`,
          principal: args.principal ?? settings.principal ?? config.actor?.principal ?? 'unknown',
        },
        namespace: args.namespace ?? settings.namespace ?? client,
        previews: previewsFor(args.previews ?? settings.previews ?? 'params'),
        metrics: config.metrics,
        // Where SessionEnd writes the log as a bundle, if anywhere.
        evidence: typeof (args.evidence ?? settings.evidence) === 'string' ? (args.evidence ?? settings.evidence) : null,
      };
      if (name === 'PreToolUse') return pre(ctx, event, deps.loadPolicy(config, args));
      if (name === 'SessionEnd') return sessionEnd(ctx);
      return after(ctx, name, event);
    });
  } catch (e) {
    const message = /** @type {Error} */ (e).message;
    // Refuse what cannot be recorded, when enforcing: a gate that opens
    // whenever the log is unwritable is not one. Everything else carries on.
    if (name === 'PreToolUse' && !monitor) {
      respond(client, 'deny', `Vouchwell could not record this call, so it is refused: ${message}. ` +
        `Fix the log, or start ${CLIENTS[client].label} with VOUCHWELL_HOOK=off to turn recording off.`);
      return 0;
    }
    err(`vouchwell hook: ${message}`);
    return 0;
  }
}

/**
 * @param {any} ctx
 * @param {any} event
 * @param {any} policy
 */
function pre(ctx, event, policy) {
  const target = `${ctx.namespace}.${event.tool_name}`;
  const params = event.tool_input ?? {};
  // A coding agent calls MCP servers too (`mcp__stripe__refund`), and a budget
  // over what they spend needs the amounts read out as `vw proxy` reads them.
  const { metrics, unreadable } = extractMetricsChecked(ctx.metrics ?? {}, target, params);
  let decision = policy.decide(
    { kind: 'tool_call', target, params, metrics, actor: ctx.actor, unreadableMetrics: unreadable },
    new History(ctx.log.recent(historyWindow(policy))),
  );
  const client = CLIENTS[ctx.client];
  if (decision.outcome === 'escalate' && !client.canAsk) {
    // Nobody can be asked, so the call does not run without one: refused,
    // and the reason says what a person has to do instead.
    decision = {
      ...decision,
      outcome: 'deny',
      reason: `${decision.reason} (needs a person, and ${client.label} hooks cannot ask one: run it yourself, or change the policy)`,
    };
  }
  if (ctx.monitor) decision = monitored(decision);

  const pending = readPending(ctx.dir);
  const key = callKey(event);

  if (decision.outcome === 'deny') {
    append(ctx, { target, params, metrics, decision, result: null, phase: 'atomic' });
    respond(ctx.client, 'deny', `Refused by Vouchwell policy: ${decision.reason}`);
    return 0;
  }
  if (decision.outcome === 'escalate') {
    // The client's user is the approver: they are asked, and the receipts
    // are written once it is known whether the call ran.
    pending[key] = { session: ctx.actor.session, target, decision, metrics, asked: true, at: new Date().toISOString() };
    writePending(ctx.dir, pending);
    respond(ctx.client, 'ask', `Vouchwell policy asks for a person: ${decision.reason}`);
    return 0;
  }
  const intent = append(ctx, { target, params, metrics, decision, result: null, phase: 'intent' });
  pending[key] = { session: ctx.actor.session, target, decision, intent: entryHash(intent), at: new Date().toISOString() };
  writePending(ctx.dir, pending);
  return 0;
}

/**
 * PostToolUse, PostToolUseFailure and PermissionDenied: the call is over.
 *
 * @param {any} ctx
 * @param {string} name
 * @param {any} event
 */
function after(ctx, name, event) {
  const pending = readPending(ctx.dir);
  const key = callKey(event);
  const call = pending[key];
  delete pending[key];
  const target = call?.target ?? `${ctx.namespace}.${event.tool_name}`;
  const params = event.tool_input ?? {};

  if (name === 'PermissionDenied') {
    if (call?.intent) {
      append(ctx, {
        target, params, decision: call.decision, phase: 'outcome', ref: call.intent,
        result: { status: 'error', code: 'permission_denied', payload: { reason: String(event.reason ?? '') } },
      });
    } else {
      const decision = call?.decision ?? { outcome: 'deny', policy: 'none', rules: [], reason: `refused by ${CLIENTS[ctx.client].label}` };
      append(ctx, {
        target, params, phase: 'atomic', result: null,
        decision: { ...decision, outcome: 'deny', declined: { by: ctx.client, at: new Date().toISOString(), note: String(event.reason ?? 'permission denied') } },
      });
    }
    writePending(ctx.dir, pending);
    return 0;
  }

  const result = name === 'PostToolUse'
    ? { status: 'ok', latencyMs: event.duration_ms, payload: event.tool_response ?? null }
    : { status: 'error', code: event.is_interrupt ? 'interrupted' : 'tool_error', latencyMs: event.duration_ms, payload: { error: String(event.error ?? '').slice(0, 2000) } };

  let ref = call?.intent;
  let decision = call?.decision;
  if (call?.asked) {
    // It ran, so the person the client asked said yes.
    const at = new Date().toISOString();
    decision = {
      ...call.decision,
      outcome: 'allow',
      reason: `${call.decision.reason} — approved in ${CLIENTS[ctx.client].label}`,
      approval: { by: `${ctx.client}:user`, at },
    };
    ref = entryHash(append(ctx, { target, params, metrics: call.metrics, decision, result: null, phase: 'intent' }));
  }
  if (ref) {
    append(ctx, { target, params, decision, result, phase: 'outcome', ref });
  } else {
    // No record of it starting: the hook was installed mid-call, or the
    // PreToolUse hook is not configured. Recorded as what it is.
    append(ctx, {
      target, params, result, phase: 'atomic',
      decision: { outcome: 'allow', policy: 'none', rules: [], reason: 'recorded after it ran: there was no PreToolUse record of it' },
    });
  }
  writePending(ctx.dir, pending);
  return 0;
}

/**
 * Close this session's calls that never reported back, then checkpoint.
 *
 * @param {any} ctx
 */
function sessionEnd(ctx) {
  const pending = readPending(ctx.dir);
  for (const [key, call] of Object.entries(pending)) {
    if (call.session !== ctx.actor.session) continue;
    if (call.intent) {
      append(ctx, {
        target: call.target, params: null, decision: call.decision, phase: 'outcome', ref: call.intent,
        result: { status: 'error', code: 'not_run', payload: { reason: 'no result was reported before the session ended: declined at a prompt, or interrupted' } },
      });
    } else if (call.asked) {
      append(ctx, {
        target: call.target, params: null, phase: 'atomic', result: null,
        decision: { ...call.decision, outcome: 'deny', declined: { by: `${ctx.client}:user`, at: new Date().toISOString(), note: 'not approved before the session ended' } },
      });
    }
    delete pending[key];
  }
  writePending(ctx.dir, pending);
  if (ctx.log.size === 0) return 0;
  ctx.log.checkpoint();
  if (ctx.evidence) writeEvidence(ctx.dir, path.resolve(ctx.evidence));
  return 0;
}

// ──────────────────────────────────────────────────────────── commands ──

/**
 * Where the client's hook settings for this install live.
 *
 * @param {any} args
 * @param {string} client
 */
function settingsPath(args, client) {
  if (client === 'claude-code') {
    if (args.user) return path.join(os.homedir(), '.claude', 'settings.json');
    return path.resolve('.claude', args.local ? 'settings.local.json' : 'settings.json');
  }
  if (args.local) throw new Error(`--local is a Claude Code setting; ${CLIENTS[client].label} has a project file (default) and a user one (--user)`);
  const folder = client === 'codex' ? '.codex' : '.cursor';
  return args.user ? path.join(os.homedir(), folder, 'hooks.json') : path.resolve(folder, 'hooks.json');
}

/** @param {any} args @param {string} client */
function hookCommand(args, client) {
  if (typeof args.command === 'string') return args.command;
  return `vw hook${client === 'claude-code' ? '' : ` --client ${client}`}${args.monitor === true ? ' --monitor' : ''}`;
}

/**
 * Every command an earlier install may have written: with `--monitor` and
 * without. Matching only the one asked for now, installing to enforce over a
 * monitoring hook left both, recording each call twice, and uninstalling
 * without repeating the flag removed nothing and said it had.
 *
 * @param {any} args
 * @param {string} client
 */
function ourCommands(args, client) {
  if (typeof args.command === 'string') return new Set([args.command]);
  return new Set([true, false].map((monitor) => hookCommand({ ...args, monitor }, client)));
}

/**
 * The events a client is hooked on, in its own names.
 *
 * @param {string} client
 */
function hookedEvents(client) {
  if (client === 'cursor') return Object.keys(/** @type {Record<string, string>} */ (CLIENTS.cursor.events));
  if (client === 'codex') return EVENTS.filter((e) => e !== 'PostToolUseFailure' && e !== 'PermissionDenied');
  return EVENTS;
}

/** @param {string} file */
function readSettings(file) {
  const text = readIfPresent(file);
  if (text === null) return {};
  try {
    return text.trim() ? JSON.parse(text) : {};
  } catch {
    throw new Error(`${file} is not valid JSON; fix it by hand first, so nothing in it is lost`);
  }
}

/**
 * Take this command's entries out of a settings object, leaving everything
 * else as it was. Claude Code and Codex group hooks under matchers; Cursor
 * lists them per event.
 *
 * @param {any} settings
 * @param {Set<string>} ours
 * @param {string} client
 */
function withoutOurs(settings, ours, client) {
  const hooks = { ...(settings.hooks ?? {}) };
  for (const event of hookedEvents(client)) {
    if (!Array.isArray(hooks[event])) continue;
    const kept = client === 'cursor'
      ? hooks[event].filter((/** @type {any} */ h) => !ours.has(h?.command))
      : hooks[event]
        .map((/** @type {any} */ group) => ({ ...group, hooks: (group.hooks ?? []).filter((/** @type {any} */ h) => !ours.has(h?.command)) }))
        .filter((/** @type {any} */ group) => group.hooks.length > 0);
    if (kept.length) hooks[event] = kept;
    else delete hooks[event];
  }
  return hooks;
}

/** @param {any} args */
function install(args) {
  const client = clientOf(args);
  const label = CLIENTS[client].label;
  const file = settingsPath(args, client);
  const command = hookCommand(args, client);
  const settings = readSettings(file);
  const hooks = withoutOurs(settings, ourCommands(args, client), client);
  for (const event of hookedEvents(client)) {
    if (client === 'cursor') {
      // Cursor lets a call through when a hook crashes, unless told otherwise.
      const entry = event === 'preToolUse' && args.monitor !== true ? { command, timeout: 30, failClosed: true } : { command, timeout: 30 };
      hooks[event] = [...(hooks[event] ?? []), entry];
      continue;
    }
    const entry = { type: 'command', command, timeout: 30 };
    hooks[event] = [...(hooks[event] ?? []), TOOL_EVENTS.has(event) ? { matcher: '*', hooks: [entry] } : { hooks: [entry] }];
  }
  const next = client === 'cursor' ? { version: 1, ...settings, hooks } : { ...settings, hooks };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(next, null, 2) + '\n');

  ok(`${label} will run ${c.cyan(command)} around every tool call`);
  info(`settings: ${file}`);
  info(`It takes effect in the next ${label} session.`);
  if (client === 'codex') info('Codex asks you to review and trust new hooks before it runs them.');
  if (client === 'cursor') info('Cursor hooks need a recent Cursor (one with preToolUse and postToolUse).');
  out('');
  out(`  ${c.bold('Next')}`);
  out(`    ${c.cyan('vw policy template coding-agent shell-safety secrets --out vouchwell.policy.json')}`);
  out(`      ${c.grey('a starting policy for a coding agent')}`);
  out(`    ${c.cyan('vw log')}   ${c.grey('what the agent did')}      ${c.cyan('vw hook evidence')}   ${c.grey('a bundle to share')}`);
  out('');
  return 0;
}

/** @param {any} args */
function uninstall(args) {
  const client = clientOf(args);
  const file = settingsPath(args, client);
  const command = hookCommand(args, client);
  // No settings file: nothing was installed, and nothing is created.
  if (readIfPresent(file) === null) {
    ok(`${file} does not exist; nothing to remove`);
    return 0;
  }
  const settings = readSettings(file);
  const hooks = withoutOurs(settings, ourCommands(args, client), client);
  const next = { ...settings, hooks };
  if (Object.keys(hooks).length === 0) delete next.hooks;
  fs.writeFileSync(file, JSON.stringify(next, null, 2) + '\n');
  ok(`removed ${c.cyan(command.replace(/ --monitor$/, ''))} from ${file}`);
  return 0;
}

/**
 * Checkpoint the log and write it as an evidence bundle, named for the log so
 * the same log always lands in the same file.
 *
 * @param {any} args
 * @param {{ loadConfig: (args: any) => { dir: string, config: any } }} deps
 */
function evidence(args, deps) {
  const { dir } = deps.loadConfig(args);
  const outDir = path.resolve(args._[2] ?? 'evidence');
  const { file, bundle } = withLock(dir, () => {
    const log = LogAppender.open(dir);
    if (log.size === 0) throw new Error('the log is empty: nothing to put in a bundle yet');
    log.checkpoint();
    return writeEvidence(dir, outDir);
  });
  heading('Evidence written');
  kv([
    ['file', path.relative(process.cwd(), file) || file],
    ['entries', String(bundle.entries.length)],
    ['root', bundle.root],
  ]);
  out('');
  info('No payloads and no salts: safe to publish. Anyone can check it with');
  info(`  ${c.cyan(`vw check ${path.relative(process.cwd(), file)}`)}`);
  out('');
  return 0;
}

// ─────────────────────────────────────────────────────────────── helpers ──

/**
 * Write the log, as of its last checkpoint, as `<outDir>/<log id>.json`.
 * The one step here that reads the whole log: it proves every receipt.
 *
 * @param {string} dir
 * @param {string} outDir
 */
function writeEvidence(dir, outDir) {
  const log = ProofLog.open(dir, { readOnly: true });
  const bundle = log.bundle();
  fs.mkdirSync(outDir, { recursive: true });
  const file = path.join(outDir, `${log.logId}.json`);
  fs.writeFileSync(file, JSON.stringify(bundle, null, 2) + '\n');
  return { file, bundle };
}

/**
 * How far back the policy looks: its longest budget or rate-limit window,
 * with the defaults it applies itself. Nothing older can change a decision,
 * so nothing older is read.
 *
 * @param {any} policy
 */
function historyWindow(policy) {
  const windows = [
    ...(policy.budgets ?? []).map((/** @type {any} */ b) => parseWindow(b.window ?? '24h')),
    ...(policy.rateLimits ?? []).map((/** @type {any} */ r) => parseWindow(r.window ?? '1h')),
  ];
  return windows.length ? Math.max(...windows) : 0;
}

/**
 * Tell the client to refuse the call, or to ask its user, in its own words.
 *
 * @param {string} client
 * @param {'deny'|'ask'} decision
 * @param {string} reason
 */
function respond(client, decision, reason) {
  if (client === 'cursor') {
    out(JSON.stringify({ permission: decision, user_message: reason, agent_message: reason }));
    return;
  }
  out(JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason },
  }));
}

/**
 * @param {any} ctx
 * @param {{ target: string, params: unknown, metrics?: Record<string, number>, decision: any, result: any,
 *   phase: 'atomic'|'intent'|'outcome', ref?: string }} a  `metrics` only on the receipt that commits the
 *   call: on its outcome too, every budget would count it twice.
 */
function append(ctx, a) {
  return ctx.log.append({
    actor: ctx.actor,
    action: {
      kind: 'tool_call', target: a.target, params: a.params,
      ...(a.metrics && Object.keys(a.metrics).length ? { metrics: a.metrics } : {}),
    },
    decision: a.decision,
    result: a.result,
    phase: a.phase,
    ref: a.ref,
    previews: ctx.previews,
  });
}

/**
 * What goes into a receipt besides the commitment. Tool output is off by
 * default: it is whole files and command output, too large to copy into
 * every receipt, and the commitment still proves what it was.
 *
 * @param {string} mode
 */
export function previewsFor(mode) {
  if (mode === 'all') return { params: true, result: true };
  if (mode === 'none') return { params: false, result: false };
  if (mode === 'params') return { params: true, result: false };
  throw new Error(`previews must be all, params or none; got ${JSON.stringify(mode)}`);
}

/** The proxy's monitor-mode rule: the call ran, so the receipt says allow. @param {any} decision */
function monitored(decision) {
  if (decision.outcome === 'allow') return { ...decision, enforced: false };
  return {
    ...decision,
    outcome: 'allow',
    enforced: false,
    wouldBe: decision.outcome,
    reason: `not enforced (monitor mode): would ${decision.outcome} — ${decision.reason}`,
  };
}

/**
 * Which call an event is about. Claude Code gives each one an id; without it,
 * the session, tool and arguments stand in.
 *
 * @param {any} event
 */
function callKey(event) {
  if (event.tool_use_id) return String(event.tool_use_id);
  const digest = createHash('sha256').update(canonicalize(event.tool_input ?? null)).digest('hex').slice(0, 16);
  return `${event.session_id}:${event.tool_name}:${digest}`;
}

/** @param {string} dir */
function openOrCreate(dir) {
  // Opened or created in one step each, never "check, then act": the hook
  // lock is held, but a log is a directory anyone can write to.
  if (readIfPresent(path.join(dir, 'config.json')) !== null) {
    // Logs earlier versions made here had nothing keeping their signing key out of
    // git, in a project whose agent commits.
    ignoreSecrets(dir);
    return LogAppender.open(dir);
  }
  const log = ProofLog.create(dir);
  err(`vouchwell hook: started a new log at ${dir} (${log.logId})`);
  return LogAppender.open(dir);
}

/** @param {string} dir @returns {Record<string, any>} */
function readPending(dir) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, PENDING), 'utf8'));
  } catch {
    return {};
  }
}

/** @param {string} dir @param {Record<string, any>} pending */
function writePending(dir, pending) {
  const file = path.join(dir, PENDING);
  const tmp = `${file}.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(pending) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** @param {string} file @returns {string | null} */
function readIfPresent(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (/** @type {NodeJS.ErrnoException} */ (e).code === 'ENOENT') return null;
    throw e;
  }
}

