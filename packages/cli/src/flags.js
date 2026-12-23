/**
 * The command line's flags: which each command takes, and reading them.
 *
 * A flag a command does not know is an error. It used to be ignored, and
 * `vw check evidence.json --witneses 2` answered "Verified" having required no
 * witness at all. The policy loader holds policies to the same rule, for the
 * same reason: a typo must not quietly mean less protection.
 */

/** Flags that are on or off. Every other one takes a value. */
const SWITCHES = new Set([
  'all', 'backfill', 'denied', 'draft', 'enforce', 'explain', 'fail-on-change', 'fail-on-unfinished', 'force',
  'help', 'h', 'insecure', 'json', 'local', 'monitor', 'no-audit', 'no-remote', 'unfinished', 'user', 'version', 'v',
  'would-block', 'yes',
]);

/** Flags that may be given more than once; the values are joined with commas. */
const REPEATABLE = new Set(['log-key', 'witness-key', 'approver']);

const LOG = ['config', 'log'];
const WITNESSES = ['witnesses', 'witness-key', 'witness-keys'];

/** What each command reads. A command with subcommands lists those that differ. */
export const FLAGS = /** @type {Record<string, string[]>} */ ({
  demo: [],
  help: [],
  init: ['log', 'template'],
  proxy: [
    ...LOG, 'policy', 'policy-name', 'remote', 'no-remote', 'name', 'namespace', 'principal', 'agent', 'session',
    'approve', 'monitor', 'enforce', 'previews',
  ],
  hook: [...LOG, 'policy', 'client', 'agent', 'principal', 'namespace', 'previews', 'evidence', 'monitor', 'enforce'],
  'hook install': ['client', 'user', 'local', 'monitor', 'command'],
  'hook uninstall': ['client', 'user', 'local', 'monitor', 'command'],
  'hook evidence': LOG,
  mcp: LOG,
  log: [...LOG, 'tail', 'n', 'target', 'principal', 'session', 'denied', 'would-block', 'unfinished', 'json'],
  stats: LOG,
  dash: [...LOG, 'port'],
  verify: [...LOG, 'fail-on-unfinished'],
  prove: [...LOG, 'json'],
  export: [...LOG, 'since', 'session'],
  check: ['json', 'root', 'log-key', 'log-keys', ...WITNESSES],
  report: [...LOG, 'framework', 'since', 'until', 'out', 'witness-key', 'witness-keys'],
  keys: [...LOG, 'json'],
  trust: LOG,
  witness: ['out'],
  shred: [...LOG, 'before', 'principal', 'session', 'seq', 'yes'],
  remote: ['url', 'token', 'name', 'log', 'insecure'],
  push: [...LOG, 'remote', 'name'],
  'remote-verify': ['config', 'remote', 'name', 'compare', 'log-key', 'log-keys', ...WITNESSES],
  cosign: [...LOG, 'remote'],
  policy: ['remote', 'name', 'note', 'draft', 'out'],
  'policy test': [...LOG, 'policy', 'since', 'session', 'target', 'json', 'all', 'fail-on-change'],
  'policy template': ['name', 'out', 'explain', 'force'],
  'policy templates': ['json'],
  slack: ['remote', 'webhook-url', 'signing-secret', 'approver'],
  witnesses: ['remote', 'url', 'token'],
  streams: ['remote', 'type', 'url', 'token', 'secret', 'header', 'receipts', 'no-audit', 'backfill'],
});
const SAME = /** @type {Record<string, string>} */ ({ audit: 'verify', ls: 'log' });

/** A flag as it is typed. @param {string} name */
const dashed = (name) => (name.length === 1 ? `-${name}` : `--${name}`);

/** A command line that cannot be read as asked: said, with exit code 2. */
export class UsageError extends Error {}

/**
 * Read a command line. Supports `--switch`, `--key value`, `--key=value`,
 * `-n 5`, and a `--` terminator after which everything is positional — which
 * the proxy command depends on to capture a full wrapped command line.
 *
 * @param {string[]} argv
 * @returns {{ _: string[], rest: string[], [k: string]: any }}
 */
export function parseArgs(argv) {
  /** @type {any} */
  const out = { _: [], rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      out.rest = argv.slice(i + 1);
      break;
    }
    if (!a.startsWith('-') || a === '-') {
      out._.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    const name = a.slice(a.startsWith('--') ? 2 : 1, eq === -1 ? undefined : eq);
    let value = eq === -1 ? undefined : a.slice(eq + 1);

    if (SWITCHES.has(name)) {
      if (value !== undefined && value !== 'true' && value !== 'false') throw new UsageError(`--${name} is on or off, and takes no value`);
      out[name] = value !== 'false';
      continue;
    }
    // A name nothing takes is kept, for `checkFlags` to say which command it
    // was given to.
    const known = Object.values(FLAGS).some((flags) => flags.includes(name));
    if (value === undefined && known) {
      value = argv[i + 1];
      // A value may start with one dash (`--token -x9…`), never with two.
      if (value === undefined || value.startsWith('--')) throw new UsageError(`${dashed(name)} needs a value`);
      i++;
    }
    Object.defineProperty(out, name, {
      value: REPEATABLE.has(name) && typeof out[name] === 'string' ? `${out[name]},${value}` : value ?? true,
      enumerable: true, configurable: true, writable: true,
    });
  }
  return out;
}

/**
 * Throw if a command was given a flag it does not take.
 *
 * @param {ReturnType<typeof parseArgs>} args
 */
export function checkFlags(args) {
  const [first, second] = args._;
  const command = SAME[first] ?? first;
  const own = `${command} ${second}`;
  const key = Object.hasOwn(FLAGS, own) ? own : command;
  if (!Object.hasOwn(FLAGS, key)) return; // Not a command; main says so.
  const takes = FLAGS[key];
  for (const name of Object.keys(args)) {
    if (name === '_' || name === 'rest' || ['help', 'h', 'version', 'v'].includes(name) || takes.includes(name)) continue;
    const near = takes.find((f) => close(name, f));
    const list = takes.length ? `it takes ${takes.map(dashed).join(' ')}` : 'it takes no flags';
    throw new UsageError(`vw ${key} has no ${dashed(name)}${near ? `; did you mean ${dashed(near)}?` : ''}\n  ${list}`);
  }
}

/** Whether two names are a slip apart: at most two single-character edits. @param {string} a @param {string} b */
function close(a, b) {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length] <= (b.length <= 4 ? 1 : 2);
}

/**
 * A date given on the command line, as an ISO time.
 *
 * @param {any} args
 * @param {string} name
 * @returns {string | undefined}
 */
export function dateFlag(args, name) {
  if (args[name] === undefined) return undefined;
  const at = new Date(String(args[name]));
  if (Number.isNaN(at.getTime())) throw new UsageError(`--${name} must be a date, like 2026-09-01 or 2026-09-01T12:00:00Z; got "${args[name]}"`);
  return at.toISOString();
}

/**
 * A whole number given on the command line.
 *
 * @param {any} args
 * @param {string} name
 * @param {number} min
 * @returns {number | undefined}
 */
export function wholeFlag(args, name, min) {
  if (args[name] === undefined) return undefined;
  const n = Number(args[name]);
  if (String(args[name]).trim() === '' || !Number.isInteger(n) || n < min) {
    throw new UsageError(`--${name} must be a whole number, ${min} or more; got "${args[name]}"`);
  }
  return n;
}
