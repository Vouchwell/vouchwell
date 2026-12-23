import vm from 'node:vm';
import { hashObject, hex, RECEIPT_PREFIX } from './hash.js';
import { hasSecrets, redact } from './redact.js';
import { regexProblem, wildcardMatch } from './safe-regex.js';

/**
 * Declarative policy, evaluated before an action runs.
 *
 * A log that only records is a log of things you failed to stop. The rules
 * here run first and can refuse, so the interesting receipts are the ones that
 * say `deny` — proof that the guardrail existed and fired, which is the
 * question an insurer or a regulator actually asks.
 *
 * Three deliberate defaults:
 *
 *   - Unknown rule syntax is a load error, not a silently skipped rule. A typo
 *     in a deny rule must never read as "allow": not in an operator, nor in
 *     `then`, nor in the name of the field it looks at.
 *   - `escalate` with no approver wired up resolves to `deny`. Failing open on
 *     the high-risk path is the one failure mode worth designing out.
 *   - Rules are evaluated in order and the first terminal decision wins, so a
 *     policy reads top-to-bottom like the document a compliance team wrote.
 */

/** @typedef {'allow'|'deny'|'escalate'} Outcome */

const OUTCOMES = new Set(['allow', 'deny', 'escalate']);

/**
 * How long one pattern may run against one argument. `regexProblem` refuses
 * patterns that can take exponential time; what is left can still be
 * quadratic, and the argument is the agent's to write. A shell command of
 * half a megabyte of "git push git push …" kept the built-in shell rule busy
 * for longer than a coding agent waits for its hook, and a hook that times
 * out does not stop the call.
 */
const MATCH_BUDGET_MS = 1000;
/** Shorter arguments than this are matched directly: no pattern that loads is slow on them. */
const SHORT = 256;
const matcher = new vm.Script('pattern.test(text)');
const sandbox = vm.createContext(Object.create(null));

/**
 * @param {RegExp} pattern
 * @param {string} text
 * @returns {boolean | null}  null when it could not be decided in time.
 */
function testInTime(pattern, text) {
  if (text.length <= SHORT) return pattern.test(text);
  sandbox.pattern = pattern;
  sandbox.text = text;
  try {
    return matcher.runInContext(sandbox, { timeout: MATCH_BUDGET_MS }) === true;
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return null;
    throw err;
  } finally {
    sandbox.text = '';
  }
}

/**
 * Whether `test` holds of an argument that may be text or a list of texts.
 *
 * Some tools take a command as `["rm", "-rf", "/"]` rather than one string,
 * and a rule about commands has to mean the same for both. A rule that stops
 * something applies if any item matches, or the items joined by spaces do. A
 * rule that allows something needs every item to: one path under /tmp must
 * not carry /etc/passwd through with it.
 *
 * @param {unknown} value
 * @param {(text: string) => boolean | null} test  null: could not tell.
 * @param {boolean} allowing
 * @returns {boolean}
 */
function textMatches(value, test, allowing) {
  // Undecided is a match for a rule that stops, and not one that allows.
  const decide = (/** @type {string} */ s) => test(s) ?? !allowing;
  if (typeof value === 'string') return decide(value);
  if (!Array.isArray(value) || value.length === 0) return false;
  if (allowing) return value.every((v) => typeof v === 'string' && decide(v));
  const texts = value.filter((v) => typeof v === 'string');
  return texts.some(decide) || (texts.length > 1 && decide(texts.join(' ')));
}

/** @type {Record<string, (a: any, b: any, allowing: boolean) => boolean>} */
const OPERATORS = {
  eq: (a, b) => a === b,
  ne: (a, b) => a !== b,
  gt: (a, b) => typeof a === 'number' && a > b,
  gte: (a, b) => typeof a === 'number' && a >= b,
  lt: (a, b) => typeof a === 'number' && a < b,
  lte: (a, b) => typeof a === 'number' && a <= b,
  in: (a, b) => Array.isArray(b) && b.includes(a),
  nin: (a, b) => Array.isArray(b) && !b.includes(a),
  contains: (a, b, allowing) => textMatches(a, (s) => s.includes(String(b)), allowing),
  matches: (a, b, allowing) => textMatches(a, (s) => testInTime(toRegExp(b), s), allowing),
  exists: (a, b) => (a !== undefined && a !== null) === Boolean(b),
};

/** Compiled patterns, keyed by their source text. */
const regexCache = new Map();

/**
 * Build a RegExp from the forms a policy author will actually write.
 *
 * JavaScript has no inline `(?i)` flag syntax, but every other regex dialect
 * does, so people write it and get a SyntaxError — or, worse in an earlier
 * draft of this file, a rule that silently never matched. Both `(?i)pattern`
 * and `/pattern/i` are accepted and translated.
 *
 * @param {string} source
 * @returns {RegExp}
 */
export function toRegExp(source) {
  const cached = regexCache.get(source);
  if (cached) return cached;

  let body = String(source);
  let flags = '';

  const inline = /^\(\?([imsux]+)\)/.exec(body);
  if (inline) {
    // `x` and `u` have no JS equivalent worth emulating; drop them quietly
    // rather than failing a rule that would otherwise work.
    flags = inline[1].replace(/[xu]/g, '');
    body = body.slice(inline[0].length);
  } else {
    const delimited = /^\/(.*)\/([gimsuy]*)$/s.exec(body);
    if (delimited) {
      body = delimited[1];
      // `g` and `y` make a RegExp remember where its last match ended, and
      // these are cached and reused: a sticky deny rule alternated deny,
      // allow, deny on identical calls, and only matched at the very start.
      flags = delimited[2].replace(/[gy]/g, '');
    }
  }

  // Refused before it can ever run: see safe-regex.js.
  const problem = regexProblem(body);
  if (problem) throw new Error(`pattern ${JSON.stringify(String(source))} ${problem}`);
  const rx = new RegExp(body, flags);
  regexCache.set(source, rx);
  return rx;
}

/**
 * Parse a duration like `30s`, `15m`, `24h`, `7d` into milliseconds.
 *
 * @param {string|number} w
 * @returns {number}
 */
export function parseWindow(w) {
  if (typeof w === 'number') return w;
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)$/.exec(String(w).trim());
  if (!m) throw new Error(`invalid window "${w}" (use 30s, 15m, 24h, 7d)`);
  const scale = { ms: 1, s: 1e3, m: 6e4, h: 36e5, d: 864e5 };
  return Number(m[1]) * scale[m[2]];
}

/**
 * Glob match supporting `*` (any run of characters) — enough for the
 * `namespace.tool` naming that MCP servers use, without pulling in a matcher.
 * Not a regex underneath: see `wildcardMatch`.
 *
 * @param {string} pattern
 * @param {string} value
 * @returns {boolean}
 */
export function globMatch(pattern, value) {
  if (pattern === '*' || pattern === value) return true;
  return wildcardMatch(pattern, value);
}

/**
 * Read a dotted path out of a context object.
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
 * Evaluate one `when` clause.
 *
 * A clause is an object of field → condition. Fields are dotted paths into the
 * evaluation context (`target`, `kind`, `actor.principal`, `params.amount`,
 * `metrics.amount_usd`). A condition is either a literal (exact match, or a
 * glob when both sides are strings) or an operator object like `{ gt: 100 }`.
 *
 * @param {Record<string, unknown>} clause
 * @param {object} ctx
 * @param {boolean} [allowing]  The rule would let the call through, so doubt
 *   counts against it. See `textMatches`.
 * @returns {boolean}
 */
function matchClause(clause, ctx, allowing = false) {
  for (const [field, cond] of Object.entries(clause)) {
    const actual = pluck(ctx, field);

    if (cond !== null && typeof cond === 'object' && !Array.isArray(cond)) {
      for (const [op, operand] of Object.entries(cond)) {
        const fn = OPERATORS[op];
        if (!fn) throw new Error(`unknown operator "${op}" on field "${field}"`);
        if (!fn(actual, operand, allowing)) return false;
      }
      continue;
    }

    if (typeof cond === 'string' && typeof actual === 'string') {
      if (!globMatch(cond, actual)) return false;
      continue;
    }
    if (Array.isArray(cond)) {
      if (!cond.includes(actual)) return false;
      continue;
    }
    if (actual !== cond) return false;
  }
  return true;
}

/** What each part of a policy may hold. */
const FIELDS = {
  policy: ['version', 'name', 'description', 'templates', 'defaults', 'rules', 'budgets', 'rateLimits', 'egress'],
  defaults: ['outcome'],
  egress: ['denySecrets', 'denyPii'],
  rules: ['id', 'when', 'match', 'then', 'reason', 'description'],
  budgets: ['id', 'when', 'match', 'field', 'limit', 'window', 'per', 'then', 'reason', 'description'],
  rateLimits: ['id', 'when', 'match', 'limit', 'window', 'per', 'then', 'reason', 'description'],
};

/** What a rule can look at: the parts of a call `decide` is given. */
const CONTEXT = ['kind', 'target', 'params', 'metrics', 'actor'];

/**
 * Words that would change what a rule does if they meant anything here.
 * Ignored, `"enabled": false` leaves a rule on and `"except"` excepts nothing.
 */
const NOT_SUPPORTED = new Set([
  'enabled', 'disabled', 'if', 'unless', 'except', 'exclude', 'not', 'and', 'or', 'any', 'all', 'priority', 'effect',
]);

/**
 * How many single-character edits apart two names are, ignoring case and
 * separators.
 *
 * @param {string} a
 * @param {string} b
 */
function editDistance(a, b) {
  const [x, y] = [a, b].map((s) => s.toLowerCase().replace(/[-_\s]/g, ''));
  let row = Array.from({ length: y.length + 1 }, (_, i) => i);
  /** @type {number[]} */
  let before = [];
  for (let i = 1; i <= x.length; i++) {
    const next = [i];
    for (let j = 1; j <= y.length; j++) {
      next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
      // Two letters swapped ("thne") are one slip, not two.
      if (i > 1 && j > 1 && x[i - 1] === y[j - 2] && x[i - 2] === y[j - 1]) next[j] = Math.min(next[j], before[j - 2] + 1);
    }
    before = row;
    row = next;
  }
  return row[y.length];
}

/**
 * Refuse a field that is probably a misspelling of one that matters, or that
 * reads as if it did something. `"thne": "deny"` used to load as a rule with
 * no outcome, which only tags a call and lets it through. Anything else
 * unknown (an owner, a ticket number) is left alone.
 *
 * @param {any} part
 * @param {keyof typeof FIELDS} kind
 * @param {string} where
 */
function checkFields(part, kind, where) {
  if (part === null || typeof part !== 'object' || Array.isArray(part)) throw new Error(`${where} must be an object`);
  for (const [name, value] of Object.entries(part)) {
    if (FIELDS[kind].includes(name)) continue;
    const near = FIELDS[kind].find((known) => editDistance(name, known) <= (known.length <= 4 ? 1 : 2));
    if (near) throw new Error(`${where}: unknown field "${name}"; did you mean "${near}"?`);
    if (OUTCOMES.has(/** @type {any} */ (value))) {
      throw new Error(`${where}: "${name}": "${value}" does nothing; an outcome goes in "then"`);
    }
    if (NOT_SUPPORTED.has(name)) throw new Error(`${where}: "${name}" is not something a policy can say, and would be ignored`);
  }
}

/**
 * Refuse a path to something no call has. A deny rule on `"tool"` never
 * matched anything, because the tool's name is `target`.
 *
 * @param {string} field
 * @param {string} where
 * @param {string[]} [roots]
 */
function checkPath(field, where, roots = CONTEXT) {
  const root = String(field).split('.')[0];
  if (roots.includes(root)) return;
  const hint = root === 'tool' || root === 'name' ? ' (the tool\'s name is "target")'
    : root === 'args' || root === 'arguments' || root === 'input' ? ' (arguments are under "params")' : '';
  throw new Error(`${where}: "${field}" is not part of a call${hint}; use ${roots.join(', ')}`);
}

/**
 * What an operator can be given. A deny rule with `in` and a single name, not
 * a list, compared false with everything.
 *
 * @param {string} op
 * @param {unknown} operand
 * @returns {string | null}  What it needs instead, or null.
 */
function operandProblem(op, operand) {
  switch (op) {
    case 'in':
    case 'nin':
      return Array.isArray(operand) ? null : 'needs a list';
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte':
      return operand !== null && operand !== '' && typeof operand !== 'boolean' && Number.isFinite(Number(operand)) ? null : 'needs a number';
    case 'exists':
      return typeof operand === 'boolean' ? null : 'needs true or false';
    case 'contains':
      return typeof operand === 'string' || typeof operand === 'number' ? null : 'needs text';
    case 'matches':
      return typeof operand === 'string' ? null : 'needs a pattern, as text';
    default:
      return null;
  }
}

/**
 * @param {any} rule
 * @param {'rules' | 'budgets' | 'rateLimits'} where
 */
function validateRule(rule, where) {
  if (!rule?.id) throw new Error(`${where}: every rule needs an id`);
  checkFields(rule, where, `${where} (${rule.id})`);
  if (rule.then !== undefined && !OUTCOMES.has(rule.then)) {
    throw new Error(`${where} (${rule.id}): "then" must be allow, deny, or escalate`);
  }
  if (rule.when !== undefined && rule.match !== undefined) {
    throw new Error(`${where} (${rule.id}): "when" and "match" are the same thing, and only one would be used`);
  }
  const clause = rule.when ?? rule.match ?? {};
  if (typeof clause !== 'object' || Array.isArray(clause)) {
    throw new Error(`${where} (${rule.id}): "${rule.when !== undefined ? 'when' : 'match'}" must be an object of field to condition`);
  }
  if (rule.per !== undefined) checkPath(rule.per, `${where} (${rule.id}), "per"`);
  for (const [field, cond] of Object.entries(clause)) {
    checkPath(field, `${where} (${rule.id})`);
    if (cond !== null && typeof cond === 'object' && !Array.isArray(cond)) {
      if (Object.keys(cond).length === 0) {
        throw new Error(`${where} (${rule.id}): the condition on "${field}" is empty, and would match anything`);
      }
      for (const [op, operand] of Object.entries(cond)) {
        if (!Object.hasOwn(OPERATORS, op)) {
          throw new Error(`${where} (${rule.id}): unknown operator "${op}" on "${field}"`);
        }
        const problem = operandProblem(op, operand);
        if (problem) throw new Error(`${where} (${rule.id}): "${op}" on "${field}" ${problem}, got ${JSON.stringify(operand)}`);
        // Compile now so a broken pattern fails at load, not at the moment a
        // deny rule was supposed to fire.
        if (op === 'matches') {
          try {
            toRegExp(String(operand));
          } catch (err) {
            throw new Error(
              `${where} (${rule.id}): invalid regex on "${field}": ${err.message}`,
            );
          }
        }
      }
    }
  }
}

/**
 * @typedef {object} PolicyDecision
 * @property {Outcome} outcome
 * @property {string[]} rules     Ids of every rule that fired.
 * @property {string} reason
 * @property {string} policy      Policy hash, recorded in the receipt.
 * @property {object} [meta]      Budget/limit detail, for the operator's UI.
 */

export class Policy {
  /**
   * @param {object} doc
   */
  constructor(doc) {
    if (doc?.version !== 1) {
      throw new Error('policy: expected { "version": 1 }');
    }
    checkFields(doc, 'policy', 'policy');
    if (doc.defaults !== undefined) checkFields(doc.defaults, 'defaults', 'policy.defaults');
    if (doc.egress !== undefined) checkFields(doc.egress, 'egress', 'policy.egress');
    this.doc = doc;
    this.name = doc.name ?? 'unnamed';

    const fallback = doc.defaults?.outcome ?? 'allow';
    if (!OUTCOMES.has(fallback)) {
      throw new Error(`policy: defaults.outcome must be allow, deny, or escalate`);
    }
    this.fallback = /** @type {Outcome} */ (fallback);

    this.rules = doc.rules ?? [];
    this.budgets = doc.budgets ?? [];
    this.rateLimits = doc.rateLimits ?? [];
    this.egress = doc.egress ?? {};

    this.rules.forEach((r) => validateRule(r, 'rules'));
    this.budgets.forEach((b) => {
      validateRule(b, 'budgets');
      if (typeof b.limit !== 'number') throw new Error(`budgets (${b.id}): numeric limit required`);
      if (!b.field) throw new Error(`budgets (${b.id}): "field" is required`);
      checkPath(b.field, `budgets (${b.id}), "field"`, ['metrics', 'params']);
      parseWindow(b.window ?? '24h');
    });
    this.rateLimits.forEach((r) => {
      validateRule(r, 'rateLimits');
      if (typeof r.limit !== 'number') throw new Error(`rateLimits (${r.id}): numeric limit required`);
      parseWindow(r.window ?? '1h');
    });

    /** Identity of this exact policy text, recorded in every receipt it decides. */
    this.hash = hex(hashObject(RECEIPT_PREFIX, doc));
  }

  /**
   * @param {string} json
   * @returns {Policy}
   */
  static parse(json) {
    // Tolerate `//` comments so a policy file can explain itself.
    const stripped = json.replace(/^\s*\/\/.*$/gm, '');
    return new Policy(JSON.parse(stripped));
  }

  /**
   * Decide on a proposed action.
   *
   * @param {object} ctx
   * @param {string} ctx.kind
   * @param {string} ctx.target
   * @param {unknown} ctx.params
   * @param {Record<string, number>} [ctx.metrics]  Clear-text numbers budgets aggregate over.
   * @param {string[]} [ctx.unreadableMetrics]  Metrics whose source value was
   *   present but not a number. A budget over one of them fails closed.
   * @param {import('./receipt.js').Actor} ctx.actor
   * @param {History} [history]  Prior activity, for budgets and rate limits.
   * @returns {PolicyDecision}
   */
  decide(ctx, history) {
    /** @type {string[]} */
    const fired = [];
    const evalCtx = {
      kind: ctx.kind,
      target: ctx.target,
      params: ctx.params,
      metrics: ctx.metrics ?? {},
      actor: ctx.actor,
    };

    // 1. Egress guard. Runs first because a secret in the arguments is a
    //    problem regardless of what the rest of the policy thinks.
    if (this.egress.denySecrets || this.egress.denyPii) {
      const { findings } = redact(ctx.params);
      // Each flag stands on its own. Both set used to mean secrets only: the
      // `secrets` template composed with `no-personal-data` let PII through.
      const bad =
        (this.egress.denySecrets && hasSecrets(findings)) ||
        (this.egress.denyPii && findings.length > 0);
      if (bad) {
        const types = [...new Set(findings.map((f) => f.type))].join(', ');
        return {
          outcome: 'deny',
          rules: ['egress.guard'],
          reason: `arguments contain ${types}; policy forbids sending these to a tool`,
          policy: this.hash,
          meta: { findings },
        };
      }
    }

    // 2. Explicit rules, in written order. The first rule that states a `then`
    //    decides; a rule with no `then` just records that it matched, which is
    //    how you tag traffic without changing the verdict.
    //
    //    An explicit `allow` is terminal for *rules* — otherwise an allowlist
    //    (`defaults.outcome: "deny"` plus a handful of allow rules) would fall
    //    through every allow rule and deny everything. It is not terminal for
    //    budgets and rate limits below: permission to use a tool is not
    //    permission to exceed your spending cap.
    let verdict = /** @type {Outcome|null} */ (null);
    let reason = '';

    for (const rule of this.rules) {
      const clause = rule.when ?? rule.match ?? {};
      if (!matchClause(clause, evalCtx, rule.then === 'allow')) continue;
      fired.push(rule.id);
      if (rule.then === undefined) continue;

      verdict = /** @type {Outcome} */ (rule.then);
      reason = rule.reason ?? `matched rule ${rule.id}`;
      break;
    }

    if (verdict === 'deny' || verdict === 'escalate') {
      return { outcome: verdict, rules: fired, reason, policy: this.hash };
    }

    if (verdict === null && this.fallback !== 'allow') {
      return {
        outcome: this.fallback,
        rules: fired,
        reason: fired.length
          ? `matched ${fired.join(', ')}, but no rule permitted this; default is ${this.fallback}`
          : `no rule permitted this action; policy default is ${this.fallback}`,
        policy: this.hash,
      };
    }

    // 3–4. Rate limits, then budgets.
    const limited = this._limits(evalCtx, ctx, history, fired, new Set());
    if (limited) return limited;

    return {
      outcome: 'allow',
      rules: fired,
      reason: reason || (fired.length
        ? `matched ${fired.join(', ')}; no rule objected`
        : 'no rule matched; policy default is allow'),
      policy: this.hash,
    };
  }

  /**
   * Budgets and rate limits alone, again, for a call a person has just
   * approved.
   *
   * The decision was taken before the approver was asked, and approval can
   * take minutes. Calls allowed meanwhile have spent against the same caps,
   * so an approval is not a pass to exceed one that has filled up since.
   * Limits the call was escalated for are skipped: those are what the person
   * approved.
   *
   * @param {object} ctx  As for `decide`.
   * @param {History} [history]
   * @param {{ skip?: string[] }} [opts]  Limit ids already approved past.
   * @returns {PolicyDecision | null}  The limit now in the way, or null.
   */
  recheckLimits(ctx, history, opts = {}) {
    const c = /** @type {any} */ (ctx);
    const evalCtx = {
      kind: c.kind,
      target: c.target,
      params: c.params,
      metrics: c.metrics ?? {},
      actor: c.actor,
    };
    return this._limits(evalCtx, c, history, [], new Set(opts.skip ?? []));
  }

  /**
   * @param {any} evalCtx
   * @param {any} ctx
   * @param {History | undefined} history
   * @param {string[]} fired
   * @param {Set<string>} skip
   * @returns {PolicyDecision | null}
   * @private
   */
  _limits(evalCtx, ctx, history, fired, skip) {
    // 3. Rate limits.
    for (const limit of this.rateLimits) {
      if (skip.has(limit.id)) continue;
      if (!matchClause(limit.match ?? limit.when ?? {}, evalCtx)) continue;
      const windowMs = parseWindow(limit.window ?? '1h');
      const used = history ? history.countSince(limit, windowMs, evalCtx) : 0;
      if (used >= limit.limit) {
        fired.push(limit.id);
        // "allow" notes that the limit was passed. It is not a decision, and
        // must not end the search before a later limit that is one.
        if (limit.then === 'allow') continue;
        return {
          outcome: /** @type {Outcome} */ (limit.then ?? 'deny'),
          rules: fired,
          reason:
            `rate limit ${limit.id} exhausted: ${used} of ${limit.limit} ` +
            `calls in the last ${limit.window ?? '1h'}`,
          policy: this.hash,
          meta: { used, limit: limit.limit, window: limit.window ?? '1h' },
        };
      }
    }

    // 4. Budgets. Checked against the proposed spend, not just prior spend —
    //    the point is to stop the action that would breach the cap.
    const unreadable = new Set(Array.isArray(ctx.unreadableMetrics) ? ctx.unreadableMetrics : []);
    for (const budget of this.budgets) {
      if (skip.has(budget.id)) continue;
      if (!matchClause(budget.match ?? budget.when ?? {}, evalCtx)) continue;
      const windowMs = parseWindow(budget.window ?? '24h');
      const field = String(budget.field);
      const raw = pluck(evalCtx, field);
      // Absent means this call spends nothing: a budget over every tool must
      // not stop the ones without an amount. Present but not a number, it
      // fails closed. Skipping it let "9,000" or "1e400" through a $100 cap,
      // to a tool that may well read them as 9000.
      const proposed = raw === undefined || raw === null ? 0 : typeof raw === 'number' || typeof raw === 'string' ? Number(raw) : NaN;
      if (!Number.isFinite(proposed) || (field.startsWith('metrics.') && unreadable.has(field.slice('metrics.'.length)))) {
        fired.push(budget.id);
        if (budget.then === 'allow') continue;
        return {
          outcome: /** @type {Outcome} */ (budget.then ?? 'escalate'),
          rules: fired,
          reason: `budget ${budget.id} cannot be checked: the amount in ${field} is not a number`,
          policy: this.hash,
          meta: { limit: budget.limit, window: budget.window ?? '24h', unreadable: field },
        };
      }
      // How much moves, whichever way. Taken as signed, one call for -1000
      // gave a budget 1000 of room, and nothing says the tool refused it.
      const amount = Math.abs(proposed);
      const spent = history ? history.sumSince(budget, windowMs, evalCtx) : 0;
      if (spent + amount > budget.limit) {
        fired.push(budget.id);
        if (budget.then === 'allow') continue;
        return {
          outcome: /** @type {Outcome} */ (budget.then ?? 'escalate'),
          rules: fired,
          reason:
            `budget ${budget.id} would be exceeded: ${spent} already committed ` +
            `plus ${amount} proposed, against a cap of ${budget.limit} per ` +
            `${budget.window ?? '24h'}`,
          policy: this.hash,
          meta: { spent, proposed: amount, limit: budget.limit, window: budget.window ?? '24h' },
        };
      }
    }
    return null;
  }
}

/**
 * A `per` value as something `===` can compare: objects and arrays by their
 * JSON, everything else as it is.
 *
 * @param {unknown} v
 */
function scopeKey(v) {
  return v !== null && typeof v === 'object' ? JSON.stringify(v) : v;
}

/**
 * Prior activity, read back out of the log.
 *
 * Deriving budget state from the receipt chain rather than a side database is
 * the whole trick: the spend ledger inherits the log's tamper-evidence, so
 * "the agent stayed under its cap" is provable rather than asserted.
 */
export class History {
  /**
   * @param {import('./receipt.js').Receipt[]} entries
   */
  constructor(entries = []) {
    this.entries = entries;
    /**
     * The moment windows are measured back from, in ms. Unset means "now".
     * Replaying a recorded log sets it to each receipt's own time, so a rate
     * limit is judged as it would have been then, not as of today.
     *
     * @type {number | undefined}
     */
    this.now = undefined;
    /**
     * For each entry, the latest time any entry up to it carries. Looking
     * back from the end can stop where this falls behind the window: nothing
     * earlier is in it, even if a clock stepped back somewhere. Without it
     * every decision read the log's whole history, once per limit.
     * @type {number[]}
     */
    this._latest = [];
  }

  /**
   * The entries that may fall after `cutoff`, oldest first.
   *
   * @param {number} cutoff
   * @returns {import('./receipt.js').Receipt[]}
   * @private
   */
  _since(cutoff) {
    if (this._latest.length > this.entries.length) this._latest.length = 0;
    for (let i = this._latest.length; i < this.entries.length; i++) {
      const at = Date.parse(this.entries[i].ts);
      // A time that cannot be read counts as inside every window, as ever.
      this._latest.push(Math.max(this._latest[i - 1] ?? -Infinity, Number.isNaN(at) ? Infinity : at));
    }
    // `_latest` never falls, so the first entry worth reading is a search away.
    let lo = 0;
    let hi = this._latest.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this._latest[mid] < cutoff) lo = mid + 1;
      else hi = mid;
    }
    return this.entries.slice(lo);
  }

  /**
   * @param {import('./receipt.js').Receipt} receipt
   */
  push(receipt) {
    this.entries.push(receipt);
  }

  /**
   * Entries inside the window that the rule's own match clause selects.
   *
   * Only `allow` decisions count. A denied action spent nothing and used no
   * quota, and counting it would let an attacker exhaust a budget with calls
   * the policy already refused.
   *
   * @param {object} rule
   * @param {number} windowMs
   * @param {object} evalCtx
   * @returns {import('./receipt.js').Receipt[]}
   */
  _relevant(rule, windowMs, evalCtx) {
    const cutoff = (this.now ?? Date.now()) - windowMs;
    const clause = rule.match ?? rule.when ?? {};
    // A past call is known by its receipt, where the arguments are a redacted
    // preview, so the call being decided is compared in that same form. Read
    // from the raw arguments on one side and the sealed `{hash, size,
    // preview}` on the other, `per: "params.customer"` never matched anything
    // and a limit of one per customer allowed any number.
    const current = String(rule.per ?? '').startsWith('params.')
      ? { ...evalCtx, params: redact(/** @type {any} */ (evalCtx).params ?? {}).value }
      : evalCtx;
    const scope = rule.per ? scopeKey(pluck(current, rule.per)) : undefined;

    return this._since(cutoff).filter((e) => {
      // An outcome receipt restates an intent that was already counted.
      // Including both would silently halve every budget.
      if (e.phase === 'outcome') return false;
      if (e.decision?.outcome !== 'allow') return false;
      if (Date.parse(e.ts) < cutoff) return false;
      const past = {
        kind: e.action.kind,
        target: e.action.target,
        params: e.action.params?.preview ?? {},
        metrics: e.action.metrics ?? {},
        actor: e.actor,
      };
      if (rule.per && scopeKey(pluck(past, rule.per)) !== scope) return false;
      return matchClause(clause, past);
    });
  }

  /**
   * @param {object} rule
   * @param {number} windowMs
   * @param {object} evalCtx
   * @returns {number}
   */
  countSince(rule, windowMs, evalCtx) {
    return this._relevant(rule, windowMs, evalCtx).length;
  }

  /**
   * @param {object} rule
   * @param {number} windowMs
   * @param {object} evalCtx
   * @returns {number}
   */
  sumSince(rule, windowMs, evalCtx) {
    let total = 0;
    for (const e of this._relevant(rule, windowMs, evalCtx)) {
      const v = Number(
        pluck({ metrics: e.action.metrics ?? {}, params: e.action.params?.preview ?? {} }, rule.field),
      );
      if (Number.isFinite(v)) total += Math.abs(v);
    }
    return total;
  }
}
