import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import { LineFramer, encode, isRequest, isResponse, isToolCall, toolRefusal } from './jsonrpc.js';
import { History, redact, entryHash, globMatch } from '@vouchwell/core';

/**
 * A transparent MCP proxy that enforces policy and writes receipts.
 *
 * It sits between an agent and an MCP server, speaking the same protocol to
 * both, so adopting it is a change to one line of configuration:
 *
 *     "command": "npx", "args": ["-y", "@acme/mcp-crm"]
 *     "command": "vw",  "args": ["proxy", "--", "npx", "-y", "@acme/mcp-crm"]
 *
 * Everything that is not a `tools/call` is forwarded untouched. That matters
 * more than it sounds: MCP gains methods faster than any proxy can track, and
 * a proxy that only forwards what it recognises breaks on the next release.
 *
 * The one thing not forwarded is what this proxy cannot read. A line that is
 * not JSON here may still be JSON to the server (Python's parser takes `NaN`),
 * and could be a tool call nobody checked.
 */

// Stamped into every receipt's actor.runtime, so it must name the version that
// actually produced the receipt — read from the package, never typed here.
const RUNTIME = `vouchwell-proxy/${createRequire(import.meta.url)('../package.json').version}`;

/**
 * What an MCP client says it is, from `params.clientInfo` in its `initialize`
 * request, made fit for a signed receipt: a name and a version, strings only,
 * trimmed and bounded, nothing else carried over. It is the client's own
 * claim and is recorded as one. It names the program (`cursor-vscode`,
 * `claude-code`), not the model behind it.
 *
 * @param {unknown} info
 * @returns {{ name: string, version?: string } | undefined}
 */
export function clientIdentity(info) {
  if (!info || typeof info !== 'object') return undefined;
  /** @param {unknown} v @param {number} max */
  const text = (v, max) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : undefined);
  const name = text(/** @type {any} */ (info).name, 128);
  if (!name) return undefined;
  const version = text(/** @type {any} */ (info).version, 64);
  return version ? { name, version } : { name };
}

/**
 * Pull a dotted path out of an object.
 *
 * @param {unknown} obj
 * @param {string} dotted
 * @returns {unknown}
 */
function pluck(obj, dotted) {
  let cur = obj;
  for (const part of dotted.split('.')) {
    if (cur === null || cur === undefined) return undefined;
    cur = /** @type {Record<string, unknown>} */ (cur)[part];
  }
  return cur;
}

/**
 * Extract the clear-text numbers budgets aggregate over.
 *
 * Configured per tool pattern, because only the operator knows that their
 * payments tool reports cents and their invoicing tool reports dollars:
 *
 *     "metrics": {
 *       "stripe.*": { "amount_usd": { "from": "params.amount", "scale": 0.01 } }
 *     }
 *
 * @param {Record<string, any>} config
 * @param {string} target
 * @param {unknown} params
 * @returns {Record<string, number>}
 */
export function extractMetrics(config, target, params) {
  return extractMetricsChecked(config, target, params).metrics;
}

/**
 * `extractMetrics`, plus the names of metrics whose source value was there
 * but was not a number. Those used to be dropped, and a budget with no amount
 * to count let the call through: a refund sent as "9,000" or "9000abc" never
 * reached a $100 cap. The policy now refuses a budgeted call it cannot count.
 *
 * @param {Record<string, any>} config
 * @param {string} target
 * @param {unknown} params
 * @returns {{ metrics: Record<string, number>, unreadable: string[] }}
 */
export function extractMetricsChecked(config, target, params) {
  /** @type {Record<string, number>} */
  const metrics = {};
  /** @type {string[]} */
  const unreadable = [];
  for (const [pattern, spec] of Object.entries(config ?? {})) {
    if (!globMatch(pattern, target)) continue;
    for (const [name, rule] of Object.entries(/** @type {Record<string, any>} */ (spec))) {
      const from = typeof rule === 'string' ? rule : rule.from;
      const scale = typeof rule === 'string' ? 1 : (rule.scale ?? 1);
      const value = pluck({ params }, from);
      if (value === undefined || value === null) continue; // absent: spends nothing
      const raw = typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN;
      if (Number.isFinite(raw)) metrics[name] = raw * scale;
      else unreadable.push(name);
    }
  }
  return { metrics, unreadable };
}

/**
 * Refuse a metrics config that names no argument to read, before the first
 * call it would have failed on.
 *
 * @param {unknown} config
 */
export function validateMetrics(config) {
  if (config === undefined || config === null) return;
  if (typeof config !== 'object' || Array.isArray(config)) throw new Error('metrics must be an object of tool pattern to metrics');
  for (const [pattern, spec] of Object.entries(config)) {
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw new Error(`metrics for "${pattern}" must be an object of metric name to argument`);
    for (const [name, rule] of Object.entries(spec)) {
      const from = typeof rule === 'string' ? rule : rule?.from;
      if (typeof from !== 'string' || !from.startsWith('params.')) {
        throw new Error(`metric "${name}" for "${pattern}" must say which argument to read, like "params.amount"`);
      }
      if (typeof rule === 'object' && rule.scale !== undefined && !Number.isFinite(rule.scale)) {
        throw new Error(`metric "${name}" for "${pattern}": scale must be a number`);
      }
    }
  }
}

/**
 * Cross-check a policy's budgets against the metrics this runtime can actually
 * produce.
 *
 * A budget over `metrics.amount_usd` is inert unless something extracts that
 * number from the tool's arguments. Nothing errors, nothing logs, and the cap
 * simply never fires — the guardrail exists on paper and not in production.
 * This is the same failure the policy loader refuses to allow for a typo'd
 * operator, and it deserves the same treatment.
 *
 * @param {import('@vouchwell/core').Policy} policy
 * @param {Record<string, any>} metricsConfig
 * @returns {string[]} Human-readable warnings; empty when the policy is wired up.
 */
export function auditPolicyMetrics(policy, metricsConfig) {
  /** @type {Set<string>} */
  const produced = new Set();
  for (const spec of Object.values(metricsConfig ?? {})) {
    for (const name of Object.keys(/** @type {object} */ (spec) ?? {})) produced.add(name);
  }

  /** @type {string[]} */
  const warnings = [];
  for (const budget of policy.budgets ?? []) {
    const field = String(budget.field ?? '');
    if (!field.startsWith('metrics.')) continue;
    const name = field.slice('metrics.'.length);
    if (produced.has(name)) continue;
    warnings.push(
      `budget "${budget.id}" caps ${field}, but nothing here produces "${name}". ` +
        `This budget will never fire. Add a metrics extractor for the tools it covers.`,
    );
  }
  return warnings;
}

/** Every character cmd.exe gives meaning to, quotes included. */
const CMD_META = /([()\][%!^"`<>&|;, *?])/g;

/**
 * Quote one argument for a command line that cmd.exe parses first and the
 * program's C runtime parses second.
 *
 * Two parsers, two sets of rules, so two layers:
 *
 *   1. For the C runtime (how every Windows program splits its command line):
 *      wrap in quotes; escape a quote as `\"`; and double any backslashes
 *      that precede a quote or the closing quote, since `\"` would otherwise
 *      read as a literal quote. Without that, `C:\dir\` swallows its closing
 *      quote and merges with the next argument.
 *   2. For cmd.exe, which knows nothing of backslash escapes: prefix every
 *      metacharacter with `^`, quotes included. cmd.exe's own idea of "inside
 *      quotes" then never comes into play, so `a"&calc` cannot close a quote
 *      and start a second command.
 *
 * A `.cmd` or `.bat` shim (npx, npm, yarn) passes its arguments through cmd.exe
 * once more when it runs `%*`, so those get the second layer twice.
 *
 * @param {string} arg
 * @param {boolean} [shim]  The target is a batch file.
 * @returns {string}
 */
export function winQuote(arg, shim = false) {
  let s = '';
  let slashes = 0;
  for (const ch of String(arg)) {
    if (ch === '\\') {
      slashes++;
      continue;
    }
    // Backslashes are only special in front of a quote: double them there,
    // then escape the quote itself.
    s += ch === '"' ? '\\'.repeat(slashes * 2 + 1) + '"' : '\\'.repeat(slashes) + ch;
    slashes = 0;
  }
  // ...and in front of the closing quote.
  s += '\\'.repeat(slashes * 2);
  s = `"${s}"`.replace(CMD_META, '^$1');
  return shim ? s.replace(CMD_META, '^$1') : s;
}

/**
 * Find what a bare command name will actually run, the way cmd.exe would:
 * each directory on PATH in turn, each extension in PATHEXT in turn.
 *
 * @param {string} name
 * @param {Record<string, string | undefined>} env
 * @returns {string | null}
 */
export function whichWindows(name, env) {
  const pathVar = env.PATH ?? env.Path ?? '';
  const exts = (env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  const hasExt = /\.[^\\/.]+$/.test(name);
  for (const dir of pathVar.split(';').filter(Boolean)) {
    for (const ext of hasExt ? [''] : exts) {
      const candidate = path.join(dir, name + ext.toLowerCase());
      try {
        if (fs.statSync(candidate).isFile()) return candidate;
      } catch {
        // Not here; keep looking.
      }
    }
  }
  return null;
}

/**
 * Decide how to launch the upstream server.
 *
 * Windows makes this a genuine fork in the road. Since the fix for
 * CVE-2024-27980, Node refuses to spawn `.cmd` and `.bat` files without a
 * shell — and `npx`, `npm` and `yarn`, which is how nearly every MCP server is
 * launched, are exactly that. But a shell is a second parser with its own
 * metacharacters, and every argument must survive it.
 *
 * So the command is resolved first, as cmd.exe would resolve it:
 *
 *   - An executable (`.exe`, `.com`) is spawned directly, with a real argv,
 *     and no shell anywhere. Node's own quoting is then all that applies.
 *   - A batch file goes through cmd.exe as one command line with everything
 *     quoted by `winQuote`, and no separate argv. Handing Node args together
 *     with `shell: true` is what it warns about as DEP0190, because it would
 *     join them unescaped.
 *   - A name that cannot be found is left for cmd.exe to report.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {NodeJS.Platform} [platform]  For tests; defaults to this machine's.
 * @param {(name: string) => string | null} [which]  For tests; defaults to a PATH search.
 * @returns {{ command: string, args: string[], shell: boolean }}
 */
export function launchSpec(command, args, platform = process.platform, which = (n) => whichWindows(n, process.env)) {
  if (platform !== 'win32') return { command, args, shell: false };

  const namesAPath = /[\\/]/.test(command);
  const resolved = namesAPath ? command : which(command);
  const target = resolved ?? command;

  if (resolved && !/\.(bat|cmd)$/i.test(resolved)) return { command: resolved, args, shell: false };

  const shim = /\.(bat|cmd)$/i.test(target);
  const line = [target.replace(CMD_META, '^$1'), ...args.map((a) => winQuote(a, shim))].join(' ');
  return { command: line, args: [], shell: true };
}

/**
 * @typedef {object} ProxyOptions
 * @property {import('@vouchwell/core').ProofLog} log
 * @property {import('@vouchwell/core').Policy} policy
 * @property {{ agent?: string, session: string, principal: string }} actor
 *   `agent` as the operator configured it. Left out, receipts name the agent
 *   by the MCP client's own name from its `initialize` request, and failing
 *   that `unknown-agent`. Every receipt also carries that client's claim as
 *   `actor.client`, whatever `agent` says.
 * @property {(req: any) => Promise<{approved: boolean, by: string, note?: string}>} approver
 * @property {string} command
 * @property {string[]} args
 * @property {string} [namespace]  Prefix for tool names in receipts, e.g. `stripe`.
 * @property {Record<string, any>} [metrics]
 * @property {NodeJS.ReadableStream} [stdin]
 * @property {NodeJS.WritableStream} [stdout]
 * @property {NodeJS.WritableStream} [stderr]
 * @property {Record<string,string>} [env]
 * @property {boolean} [monitor]  Evaluate policy and record what it would have
 *   done, but forward every call. See `_monitor`.
 * @property {{ params?: boolean, result?: boolean }} [previews]  Which redacted
 *   previews receipts carry; both unless set. A preview is signed, so `vw shred`
 *   cannot remove it later: logs that will see personal data the redactor does
 *   not recognise (names, addresses) should record commitments only.
 */

export class McpProxy extends EventEmitter {
  /** @param {ProxyOptions} opts */
  constructor(opts) {
    super();
    validateMetrics(opts.metrics);
    this.opts = opts;
    this.log = opts.log;
    this.policy = opts.policy;
    this.namespace = opts.namespace ?? '';
    this.history = new History([...opts.log.entries]);
    this._historySeen = opts.log.entries.length;

    /** In-flight upstream calls, keyed by JSON-RPC id. */
    this._pending = new Map();
    /** @type {import('node:child_process').ChildProcessWithoutNullStreams|null} */
    this.child = null;
    this.monitor = opts.monitor === true;
    /** What the MCP client said it is when it initialized; see `clientIdentity`. */
    this.client = undefined;
    this.stats = { forwarded: 0, denied: 0, escalated: 0, approved: 0, errors: 0, wouldDeny: 0, wouldEscalate: 0 };
  }

  /**
   * Something went wrong here, rather than being refused. Told to whoever
   * listens for `error`, and to stderr when nobody does: an EventEmitter
   * throws an `error` nobody handles, which ended the proxy, and the agent's
   * session with it, over one receipt that could not be written.
   *
   * @param {Error} err
   * @private
   */
  _problem(err) {
    this.stats.errors++;
    if (this.listenerCount('error') > 0) this.emit('error', err);
    else (this.opts.stderr ?? process.stderr).write(`vouchwell: ${err.message}\n`);
  }

  /**
   * Record a tool call this proxy refuses for how it was sent, whatever the
   * policy says of the tool.
   *
   * @param {any} message
   * @param {string} rule
   * @param {string} reason
   * @returns {import('@vouchwell/core').Receipt}
   * @private
   */
  _refuse(message, rule, reason) {
    const target = this._qualify(String(message.params?.name ?? 'unknown'));
    const decision = { outcome: /** @type {const} */ ('deny'), rules: [rule], reason, policy: this.policy.hash };
    this.stats.denied++;
    const receipt = this._record({ target, params: message.params?.arguments ?? {}, actor: this._actor(), decision, result: null });
    this.emit('denied', { target, decision, receipt });
    return receipt;
  }

  /**
   * A JSON-RPC batch: an array of messages in one line, which MCP's
   * 2025-03-26 revision allowed.
   *
   * Only single messages are checked against policy. A batch used to be
   * forwarded as it was, so a tools/call inside one reached the server with
   * no decision and no receipt. Answering a batch takes one array back, so a
   * batch holding a tools/call is refused whole: each tool call is recorded
   * as refused and answered with the reason, every other request in it with
   * an error. Batches without a tool call pass through as before.
   *
   * @param {any[]} batch
   * @param {import('node:child_process').ChildProcessWithoutNullStreams} child
   * @param {NodeJS.WritableStream} stdout
   * @private
   */
  _handleBatch(batch, child, stdout) {
    if (!batch.flat(Infinity).some(isToolCall)) {
      child.stdin.write(encode(batch));
      return;
    }
    const reason = 'tools/call inside a JSON-RPC batch is refused: send each tool call on its own, so it can be checked against policy and recorded';
    const replies = [];
    for (const m of batch.flat(Infinity)) {
      if (!isToolCall(m)) {
        // Notifications get no answer.
        if (isRequest(m)) replies.push({ jsonrpc: '2.0', id: m.id, error: { code: -32600, message: `Vouchwell: ${reason}` } });
        continue;
      }
      const receipt = this._refuse(m, 'proxy.batch', reason);
      if (isRequest(m)) replies.push(toolRefusal(m.id, `Blocked by Vouchwell. ${reason}.\nThis refusal is recorded as receipt ${receipt.seq} in log ${receipt.log}.`));
    }
    if (replies.length) stdout.write(encode(replies));
  }

  /**
   * The actor a receipt names. `agent` is what the operator configured, or,
   * when nothing was, the client's own name, the best identifier there is.
   * `client` is the client's claim as it made it, so a receipt shows which
   * program sent a call even when the configured agent says something else.
   */
  _actor() {
    const { agent, ...rest } = this.opts.actor;
    return {
      ...rest,
      agent: agent || this.client?.name || 'unknown-agent',
      runtime: RUNTIME,
      ...(this.client ? { client: this.client } : {}),
    };
  }

  /**
   * @param {string} name
   * @returns {string}
   */
  _qualify(name) {
    return this.namespace ? `${this.namespace}.${name}` : name;
  }

  /**
   * Start the upstream server and wire the two directions together.
   *
   * @returns {Promise<number>} The child's exit code.
   */
  start() {
    const stdin = this.opts.stdin ?? process.stdin;
    const stdout = this.opts.stdout ?? process.stdout;
    const stderr = this.opts.stderr ?? process.stderr;

    const spec = launchSpec(this.opts.command, this.opts.args);
    const child = spawn(spec.command, spec.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...(this.opts.env ?? {}) },
      shell: spec.shell,
    });
    this.child = child;

    const fromClient = new LineFramer();
    const fromServer = new LineFramer();

    /** @param {ReturnType<LineFramer['push']>} lines */
    const receive = (lines) => {
      for (const { message, error } of lines) {
        if (error) {
          // Not passed on. "Not JSON" is this parser's opinion: another takes
          // `NaN`, or a byte-order mark, and what it then reads could be a
          // tool call with no decision and no receipt.
          this._problem(new Error(`a line from the client is not JSON, and was not passed on: ${error.message}`));
          stdout.write(encode({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Vouchwell: parse error: ${error.message}` } }));
          continue;
        }
        this._handleClientMessage(message, child, stdout).catch((err) => {
          this._problem(err);
          if (isRequest(message)) {
            stdout.write(
              encode(toolRefusal(/** @type {any} */ (message).id, `Vouchwell internal error: ${err.message}`)),
            );
          }
        });
      }
    };
    /** @param {ReturnType<LineFramer['push']>} lines */
    const answer = (lines) => {
      for (const { message, raw, error } of lines) {
        if (error) stdout.write(raw + '\n');
        else this._handleServerMessage(message, stdout);
      }
    };

    stdin.on('data', (chunk) => receive(fromClient.push(chunk)));
    child.stdout.on('data', (chunk) => answer(fromServer.push(chunk)));

    // Either side can go away mid-write. The server's exit and the client's
    // end of input are each handled below; the broken pipe that comes with
    // them is not news, and unhandled it would end this process before the
    // calls still out could be recorded as unfinished.
    child.stdin.on('error', () => {});
    stdout.on('error', () => child.stdin.end());

    // The upstream server's logs are its own; pass them through untouched so
    // debugging the wrapped server still works.
    child.stderr.on('data', (chunk) => stderr.write(chunk));

    stdin.on('end', () => {
      receive(fromClient.end());
      child.stdin.end();
    });

    return new Promise((resolve) => {
      let over = false;
      const finish = (/** @type {number} */ code) => {
        if (over) return;
        over = true;
        answer(fromServer.end());
        // Let go of both ends. Still reading its own input, this process
        // stayed up after the server had gone, and the client went on
        // waiting for a server that was not there.
        child.stdout.destroy();
        child.stderr.destroy();
        stdin.pause();
        this.emit('exit', code);
        resolve(code);
      };
      // `close`, not `exit`: a server can exit with its last answers still in
      // the pipe, and those would be lost and their calls called unfinished.
      // A grandchild can hold the pipe open after that, so not for ever.
      child.on('close', (code) => finish(code ?? 0));
      child.on('exit', (code) => setTimeout(finish, 2000, code ?? 0).unref?.());
      child.on('error', (err) => {
        stderr.write(`vouchwell: could not start "${this.opts.command}": ${err.message}\n`);
        if (this.listenerCount('error') > 0) this.emit('error', err);
        finish(127);
      });
    });
  }

  /**
   * @param {any} message
   * @param {import('node:child_process').ChildProcessWithoutNullStreams} child
   * @param {NodeJS.WritableStream} stdout
   */
  async _handleClientMessage(message, child, stdout) {
    // Read, never changed: the request goes upstream exactly as sent.
    if (isRequest(message) && message.method === 'initialize') {
      this.client = clientIdentity(message.params?.clientInfo);
    }
    if (Array.isArray(message)) return this._handleBatch(message, child, stdout);
    if (!isToolCall(message)) {
      child.stdin.write(encode(message));
      return;
    }
    if (!isRequest(message)) {
      // No id to answer to, so it cannot be told it was refused, and a server
      // that ran it could not say what happened.
      this._refuse(message, 'proxy.no-id', 'tools/call without a request id is refused: its result could not be reported or recorded');
      if ('id' in message) {
        stdout.write(encode({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Vouchwell: tools/call needs a request id' } }));
      }
      return;
    }
    if (this._pending.has(message.id)) {
      // Two calls under one id get one record between them, and whichever
      // answer comes first would be recorded as the other's.
      const receipt = this._refuse(message, 'proxy.duplicate-id', `a tools/call with id ${JSON.stringify(message.id)} is already waiting for its answer`);
      stdout.write(encode(toolRefusal(message.id, `Blocked by Vouchwell. ${receipt.decision.reason}.`)));
      return;
    }

    const target = this._qualify(message.params?.name ?? 'unknown');
    const params = message.params?.arguments ?? {};
    const actor = this._actor();
    const { metrics, unreadable } = extractMetricsChecked(this.opts.metrics ?? {}, target, params);
    // Other processes writing this log (another proxy, a coding agent's hooks)
    // count against the same budgets and rate limits.
    this.log.refresh?.();
    this._syncHistory();

    const ctx = { kind: 'tool_call', target, params, metrics, actor, unreadableMetrics: unreadable };
    let decision = this.policy.decide(ctx, this.history);

    /** @type {import('@vouchwell/core').Decision['approval']} */
    let approval;

    if (this.monitor) {
      decision = this._monitor(decision, target);
    } else if (decision.outcome === 'escalate') {
      this.stats.escalated++;
      // The approver sees a redacted preview, never the raw arguments. A
      // human clicking "approve" in Slack should not thereby paste a customer's
      // card number into Slack's message history.
      const { value: preview } = redact(params);
      const verdict = await this.opts.approver({
        target,
        params: preview,
        reason: decision.reason,
        rules: decision.rules,
        actor,
      });
      if (verdict.approved) {
        this.stats.approved++;
        approval = { by: verdict.by, at: new Date().toISOString(), note: verdict.note };
        // Approval can take minutes, and calls allowed meanwhile spent
        // against the same caps. Approving the escalation is not approving
        // a budget that has filled up since: that is checked again.
        this.log.refresh?.();
        this._syncHistory();
        const limit = this.policy.recheckLimits?.(ctx, this.history, { skip: decision.rules });
        decision = limit && limit.outcome !== 'allow'
          ? {
              ...decision,
              outcome: 'deny',
              rules: [...decision.rules, ...limit.rules],
              reason: `${decision.reason} — approved by ${verdict.by}, but by then ${limit.reason}`,
              declined: { by: 'policy:limit-after-approval', at: new Date().toISOString(), note: limit.reason },
            }
          : { ...decision, outcome: 'allow', reason: `${decision.reason} — approved by ${verdict.by}` };
      } else {
        decision = {
          ...decision,
          outcome: 'deny',
          reason: verdict.note ? `${decision.reason} — ${verdict.note}` : decision.reason,
          // Who said no is evidence of oversight as much as who said yes. A
          // fallback (no approver, a timeout) is recorded as the policy
          // fallback it was, e.g. `policy:timeout`, never as a person.
          declined: { by: verdict.by, at: new Date().toISOString(), ...(verdict.note ? { note: verdict.note } : {}) },
        };
      }
    }

    if (decision.outcome === 'allow' && !child.stdin.writable) {
      // The server went away, or the client did, while a person was deciding.
      // An intent would say this was sent.
      decision = {
        ...decision,
        outcome: 'deny',
        rules: [...decision.rules, 'proxy.closed'],
        reason: `${decision.reason} — not sent: the connection to the tool server had closed`,
      };
    }

    if (decision.outcome !== 'allow') {
      this.stats.denied++;
      const receipt = this._record({ target, params, metrics, actor, decision: { ...decision, approval }, result: null });
      this.emit('denied', { target, decision, receipt });
      stdout.write(
        encode(
          toolRefusal(
            message.id,
            `Blocked by Vouchwell policy. ${decision.reason}\n` +
              `Rules: ${decision.rules.join(', ') || 'none'}\n` +
              `This refusal is recorded as receipt ${receipt.seq} in log ${receipt.log}.`,
          ),
        ),
      );
      return;
    }

    // Allowed. The receipt is written *before* the call goes out, not after
    // the result comes back. Two reasons, both learned the hard way:
    //
    //   1. Budgets. Spend recorded on completion means three pipelined refunds
    //      all evaluate against an empty ledger and every one of them passes a
    //      cap they collectively blow through. Committing at decision time is
    //      the only accounting that holds under concurrency.
    //   2. Crashes. A process killed between the call and its reply would
    //      otherwise leave an action that really happened with no record that
    //      it ever did — precisely the gap this product exists to close.
    //
    // The result is recorded as a second, linked receipt when it arrives.
    const intent = this._record({
      target,
      params,
      metrics,
      actor,
      decision: { ...decision, approval },
      result: null,
      phase: 'intent',
    });

    this._pending.set(message.id, {
      target,
      params,
      metrics,
      actor,
      decision: { ...decision, approval },
      intentHash: entryHash(intent),
      startedAt: Date.now(),
    });
    this.stats.forwarded++;
    child.stdin.write(encode(message));
  }

  /**
   * Monitor mode: the policy is evaluated exactly as it would be under
   * enforcement, and then ignored. Every call goes through.
   *
   * The receipt still has to tell the truth, and the truth is that the action
   * ran. So the outcome is always `allow` — a receipt saying `deny` for a call
   * that reached the upstream server would be a false record, and budgets,
   * which count allowed calls, would under-count real spend. What the policy
   * *would* have done is kept alongside, inside the signed body: `enforced:
   * false` on every receipt written in this mode, so an auditor can see the
   * policy was not a gate, and `wouldBe` on the calls it would have stopped.
   *
   * Escalations are not sent to the approver. Asking a human to approve
   * something that is going to run whatever they answer is theatre.
   *
   * @param {import('@vouchwell/core').PolicyDecision} decision
   * @param {string} target
   * @returns {import('@vouchwell/core').PolicyDecision & { enforced: false, wouldBe?: 'deny' | 'escalate' }}
   */
  _monitor(decision, target) {
    if (decision.outcome === 'allow') return { ...decision, enforced: false };

    const wouldBe = decision.outcome;
    if (wouldBe === 'escalate') this.stats.wouldEscalate++;
    else this.stats.wouldDeny++;
    const monitored = {
      ...decision,
      outcome: 'allow',
      enforced: false,
      wouldBe,
      reason: `not enforced (monitor mode): would ${wouldBe} — ${decision.reason}`,
    };
    this.emit('monitored', { target, wouldBe, reason: decision.reason, decision: monitored });
    return monitored;
  }

  /**
   * @param {any} message
   * @param {NodeJS.WritableStream} stdout
   */
  _handleServerMessage(message, stdout) {
    if (isResponse(message) && this._pending.has(message.id)) {
      const call = this._pending.get(message.id);
      this._pending.delete(message.id);

      const failed = Boolean(message.error) || message.result?.isError === true;
      try {
        const receipt = this._record({
          ...call,
          // Metrics are deliberately omitted here: they were already committed
          // by the intent receipt, and counting them twice would halve every
          // budget.
          metrics: undefined,
          phase: 'outcome',
          ref: call.intentHash,
          result: {
            status: failed ? 'error' : 'ok',
            code: message.error?.code !== undefined ? String(message.error.code) : undefined,
            latencyMs: Date.now() - call.startedAt,
            payload: message.error ?? message.result,
          },
        });
        this.emit('recorded', { target: call.target, receipt });
      } catch (err) {
        // The call has happened, and its intent is on record. Keeping the
        // answer from the agent would only have it try again.
        this._problem(new Error(`${call.target} ran, but its result could not be recorded: ${/** @type {Error} */ (err).message}`));
      }
    }
    stdout.write(encode(message));
  }

  /**
   * @param {object} args
   * @returns {import('@vouchwell/core').Receipt}
   */
  _record(args) {
    const receipt = this.log.append({
      actor: args.actor,
      action: { kind: 'tool_call', target: args.target, params: args.params, metrics: args.metrics },
      decision: args.decision,
      result: args.result,
      phase: args.phase ?? 'atomic',
      ref: args.ref,
      previews: this.opts.previews,
    });
    // Budgets and rate limits read from history, so it has to include the call
    // we just made — otherwise a burst of concurrent calls all see a stale
    // total and every one of them passes a cap they collectively blow through.
    // Anything another writer appended before it comes in too.
    this._syncHistory();
    return receipt;
  }

  /** Add the log's entries that history has not seen yet. @private */
  _syncHistory() {
    const entries = this.log.entries;
    for (let i = this._historySeen; i < entries.length; i++) this.history.push(entries[i]);
    this._historySeen = entries.length;
  }

  /**
   * Flush anything still in flight when shutting down.
   *
   * A call we forwarded but never saw answered is not nothing: it is the most
   * interesting kind of gap, because it is exactly what an agent killed
   * mid-action looks like. It gets a receipt saying so.
   */
  finalize() {
    for (const [, call] of this._pending) {
      this._record({
        ...call,
        metrics: undefined,
        phase: 'outcome',
        ref: call.intentHash,
        result: { status: 'error', code: 'unfinished', latencyMs: Date.now() - call.startedAt, payload: null },
      });
    }
    this._pending.clear();
    if (this.log.size > 0) this.log.checkpoint();
  }
}
