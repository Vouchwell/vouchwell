/**
 * Detection and masking of secrets and personal data in tool arguments.
 *
 * This runs before anything is written to a receipt. The threat here is banal
 * but real: an agent passes an API key or a customer's card number as a tool
 * argument, and the audit log — the one artifact designed to be kept forever
 * and handed to third parties — becomes the worst breach in the building.
 */

/**
 * @typedef {object} Detector
 * @property {string} type
 * @property {RegExp} pattern
 * @property {'secret'|'pii'|'financial'} severity
 * @property {(m: string) => boolean} [confirm]  Extra check to cut false positives.
 * @property {boolean} [tail]  False to show nothing of the match. The last four
 *   characters tell one key or card from another; of a short password they
 *   would be half of it.
 */

/**
 * Luhn check, so we do not flag every 16-digit order number as a card.
 *
 * @param {string} s
 * @returns {boolean}
 */
function luhn(s) {
  const digits = s.replace(/[^0-9]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Whether the credentials of an HTTP Basic header decode to `user:password`,
 * so that "Basic Understanding" is left alone.
 *
 * @param {string} s
 * @returns {boolean}
 */
function basicCredentials(s) {
  const text = Buffer.from(s.replace(/^Basic\s+/, ''), 'base64').toString('latin1');
  return /^[\x20-\x7e]+$/.test(text) && text.includes(':');
}

/** @type {Detector[]} */
export const DEFAULT_DETECTORS = [
  // The whole block, not its first line: the key is what follows. One cut off
  // before its END line is masked to the end of the text, since what is there
  // is still most of a key. First, so nothing else claims a piece of it.
  {
    type: 'private_key_block',
    severity: 'secret',
    pattern: /-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
    tail: false,
  },
  // user:password in a URL: databases and git remotes, mostly, in the shell
  // commands and connection strings agents write all day.
  {
    type: 'url_credentials',
    severity: 'secret',
    pattern: /\b[A-Za-z][A-Za-z0-9+.-]{1,30}:\/\/[^\s/:@"'<>]{0,256}:[^\s/@"'<>]{1,256}@/g,
    tail: false,
  },
  { type: 'aws_access_key', severity: 'secret', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  // Nothing marks the secret half on its own, so it is known by its name.
  {
    type: 'aws_secret_key',
    severity: 'secret',
    pattern: /\baws_secret_access_key["']?\s{0,8}[=:]\s{0,8}["']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/gi,
  },
  { type: 'github_token', severity: 'secret', pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { type: 'github_token', severity: 'secret', pattern: /\bgithub_pat_[A-Za-z0-9_]{36,255}\b/g },
  { type: 'gitlab_token', severity: 'secret', pattern: /\bgl(?:pat|dt|rt|cbt|ptt|soat)-[A-Za-z0-9_-]{20,255}/g },
  { type: 'npm_token', severity: 'secret', pattern: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: 'pypi_token', severity: 'secret', pattern: /\bpypi-AgE[A-Za-z0-9_-]{50,1000}/g },
  // Anthropic first, and OpenAI's pattern excludes `sk-ant-`: both are `sk-`
  // prefixed, and a mislabelled finding sends an incident responder to the
  // wrong vendor's dashboard to rotate the wrong key.
  { type: 'anthropic_key', severity: 'secret', pattern: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g },
  { type: 'openai_key', severity: 'secret', pattern: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
  { type: 'huggingface_token', severity: 'secret', pattern: /\bhf_[A-Za-z0-9]{30,64}\b/g },
  { type: 'stripe_key', severity: 'secret', pattern: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { type: 'webhook_secret', severity: 'secret', pattern: /\bwhsec_[A-Za-z0-9+/_-]{20,255}/g },
  { type: 'slack_token', severity: 'secret', pattern: /\bx(?:ox[abeoprs]|app)-[A-Za-z0-9-]{10,}\b/g },
  // By its path, whichever of Slack's hosts it is on: a tool often takes the
  // host and the path as separate arguments, and the path is the secret.
  { type: 'slack_webhook', severity: 'secret', pattern: /\/(?:services|workflows|triggers)\/T[A-Z]{0,10}\d[A-Z0-9]{4,20}\/[A-Za-z0-9/]{20,255}/g },
  { type: 'google_api_key', severity: 'secret', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'google_oauth', severity: 'secret', pattern: /\b(?:ya29\.|GOCSPX-)[A-Za-z0-9_-]{20,}/g },
  { type: 'sendgrid_key', severity: 'secret', pattern: /\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,128}/g },
  { type: 'digitalocean_token', severity: 'secret', pattern: /\bdo[opr]_v1_[a-f0-9]{64}\b/g },
  { type: 'vault_token', severity: 'secret', pattern: /\bhv[sb]\.[A-Za-z0-9_-]{24,}/g },
  // This project's own hub keys.
  { type: 'vouchwell_key', severity: 'secret', pattern: /\bpwk_[a-f0-9]{24}\.[A-Za-z0-9_-]{20,64}/g },
  {
    type: 'jwt',
    severity: 'secret',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    type: 'bearer_token',
    severity: 'secret',
    pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g,
  },
  {
    type: 'basic_auth',
    severity: 'secret',
    pattern: /\bBasic\s+[A-Za-z0-9+/]{8,512}={0,2}/g,
    confirm: basicCredentials,
    tail: false,
  },
  {
    type: 'credit_card',
    severity: 'financial',
    pattern: /\b(?:\d[ -]?){12,18}\d\b/g,
    confirm: luhn,
  },
  { type: 'us_ssn', severity: 'pii', pattern: /\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b/g },
  { type: 'iban', severity: 'financial', pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  {
    type: 'email',
    severity: 'pii',
    // Lengths capped at the RFC 5321 limits: unbounded, a long run of
    // address-like characters with no @ took quadratic time to rule out.
    pattern: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b/g,
  },
  {
    type: 'phone_e164',
    severity: 'pii',
    pattern: /(?<![\w.])\+[1-9]\d{7,14}(?![\w.])/g,
  },
];

/**
 * Replace a match with a stable, non-reversible tag. Keeping the last four
 * characters is deliberate: it is what lets a human recognise *which* card or
 * key an incident involved without the log containing the value.
 *
 * @param {string} type
 * @param {string} match
 * @param {boolean} [showTail]
 * @returns {string}
 */
function mask(type, match, showTail = true) {
  if (!showTail) return `[redacted:${type}]`;
  const tail = match.replace(/[^A-Za-z0-9]/g, '').slice(-4);
  return `[redacted:${type}:…${tail}]`;
}

/**
 * @typedef {object} RedactionFinding
 * @property {string} path   JSON-pointer-ish location, e.g. `args.body.token`. It is
 *   recorded in the receipt of a refused call, so a secret used as a key is
 *   masked here too.
 * @property {string} type
 * @property {'secret'|'pii'|'financial'} severity
 */

/**
 * @typedef {object} RedactionResult
 * @property {unknown} value     Deep copy with matches masked.
 * @property {RedactionFinding[]} findings
 */

/** A key's name with case and separators set aside: `API-Key`, `api_key` and `apiKey` are one name. */
const plainName = (/** @type {string} */ k) => k.toLowerCase().replace(/[-_\s.]/g, '');

const DENY_KEYS = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'token',
  'api_key',
  'x_api_key',
  'authorization',
  'proxy_authorization',
  'auth',
  'auth_token',
  'access_token',
  'refresh_token',
  'id_token',
  'session_token',
  'bearer_token',
  'credential',
  'credentials',
  'private_key',
  'secret_key',
  'secret_access_key',
  'aws_secret_access_key',
  'client_secret',
  'signing_secret',
  'webhook_secret',
  'session_key',
  'cookie',
  'set_cookie',
  'cvv',
  'cvc',
];

/**
 * Walk a value and mask anything a detector claims, in keys as well as values:
 * a map from email address to record has the addresses in its keys.
 *
 * @param {unknown} value
 * @param {object} [opts]
 * @param {Detector[]} [opts.detectors]
 * @param {string[]} [opts.denyKeys]  Keys whose value is masked outright,
 *   whatever it looks like — `password`, `authorization`, and friends. Case,
 *   dashes, underscores and dots do not matter.
 * @returns {RedactionResult}
 */
export function redact(value, opts = {}) {
  const detectors = opts.detectors ?? DEFAULT_DETECTORS;
  const denyKeys = new Set((opts.denyKeys ?? DENY_KEYS).map(plainName));

  /** @type {RedactionFinding[]} */
  const findings = [];

  /**
   * @param {string} s
   * @param {string} path
   * @returns {string}
   */
  function scanString(s, path) {
    let out = s;
    for (const d of detectors) {
      // Fresh lastIndex each pass: these are /g regexes held in module scope.
      d.pattern.lastIndex = 0;
      out = out.replace(d.pattern, (m) => {
        if (d.confirm && !d.confirm(m)) return m;
        findings.push({ path, type: d.type, severity: d.severity });
        return mask(d.type, m, d.tail !== false);
      });
    }
    return out;
  }

  /**
   * @param {unknown} v
   * @param {string} path
   * @returns {unknown}
   */
  function walk(v, path) {
    if (typeof v === 'string') return scanString(v, path);
    if (Array.isArray(v)) return v.map((item, i) => walk(item, `${path}[${i}]`));
    if (v && typeof v === 'object') {
      /** @type {Record<string, unknown>} */
      const out = {};
      for (const [k, val] of Object.entries(v)) {
        const name = scanString(k, path);
        const child = path ? `${path}.${name}` : name;
        // An empty value under a secret's name holds no secret, and a policy
        // that refuses secrets should not refuse `"token": null`.
        if (denyKeys.has(plainName(k)) && val !== null && val !== undefined && val !== '') {
          // Scanned all the same, for what it says of whose key this is.
          walk(val, child);
          findings.push({ path: child, type: `key:${k.toLowerCase()}`, severity: 'secret' });
          put(out, name, '[redacted:by-key]');
          continue;
        }
        put(out, name, walk(val, child));
      }
      return out;
    }
    return v;
  }

  return { value: walk(value, ''), findings };
}

/**
 * Set a key on a preview. Not `out[key] = …`: under the name `__proto__` that
 * sets the object's prototype, and the argument disappears from the preview
 * while the commitment still covers it. Two keys that mask to the same text
 * are both kept.
 *
 * @param {Record<string, unknown>} out
 * @param {string} key
 * @param {unknown} value
 */
function put(out, key, value) {
  let name = key;
  for (let n = 2; Object.hasOwn(out, name); n++) name = `${key} (${n})`;
  Object.defineProperty(out, name, { value, enumerable: true, configurable: true, writable: true });
}

/**
 * True if anything found would be a reportable disclosure on its own.
 *
 * @param {RedactionFinding[]} findings
 * @returns {boolean}
 */
export function hasSecrets(findings) {
  return findings.some((f) => f.severity === 'secret' || f.severity === 'financial');
}
