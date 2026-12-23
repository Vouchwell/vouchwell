/**
 * Ships locally-signed receipts to a Vouchwell hub.
 *
 * The local log stays the source of truth and the hub is a replica. That
 * ordering is the whole design: receipts are signed and durable on disk before
 * anything is sent, so a hub that is down, slow, or compromised can delay the
 * evidence but never prevent it or alter it. An agent runtime that could not
 * act while the audit service was unreachable would be removed from production
 * the first time the audit service had an outage.
 *
 * Failure handling, in order of how often each actually happens:
 *
 *   network error / 5xx   retry with backoff, keep the queue, keep running:
 *                         registering included, so a hub that was down when
 *                         the agent started gets the backlog when it is back
 *   sequence_gap          the hub is behind or ahead; resync and replay
 *   413                   send less at once
 *   429                   honour Retry-After, up to a minute
 *   422 receipt_rejected  a receipt the hub will never accept — stop and shout,
 *                         because silently dropping it defeats the point
 */

/**
 * Drop trailing slashes from a URL. A loop rather than a `/+$` regex, which
 * backtracks quadratically on a long run of slashes followed by anything else.
 *
 * @param {string} s
 * @returns {string}
 */
export function trimSlashes(s) {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}

const DEFAULT_FLUSH_MS = 2000;
const DEFAULT_BATCH = 200;
/** A batch stops growing here: half of what a hub takes, so one never has to refuse it. */
const BATCH_CHARS = 4 * 1024 * 1024;
const LONGEST_WAIT_MS = 60_000;

/**
 * How long a `Retry-After` header asks to wait: seconds, or a date.
 *
 * @param {string | null} header
 * @returns {number} Milliseconds, from one second to a minute.
 */
export function retryAfterMs(header) {
  const text = String(header ?? '').trim();
  const ms = /^\d+$/.test(text) ? Number(text) * 1000 : Date.parse(text) - Date.now();
  return Math.min(Math.max(Number.isFinite(ms) ? ms : 2000, 1000), LONGEST_WAIT_MS);
}

export class RemoteSink {
  /**
   * @param {object} opts
   * @param {string} opts.url       Hub base URL.
   * @param {string} opts.token     API key with `receipts:write`.
   * @param {string} opts.log       Log slug.
   * @param {import('@vouchwell/core').ProofLog} opts.localLog
   * @param {number} [opts.flushMs]
   * @param {number} [opts.batchSize]
   * @param {(level: string, msg: string) => void} [opts.onLog]
   */
  constructor(opts) {
    this.url = trimSlashes(opts.url);
    this.token = opts.token;
    this.log = opts.log;
    this.localLog = opts.localLog;
    this.flushMs = opts.flushMs ?? DEFAULT_FLUSH_MS;
    this.batchSize = opts.batchSize ?? DEFAULT_BATCH;
    this.onLog = opts.onLog ?? (() => {});

    /** Next local sequence number the hub has not confirmed. */
    this.cursor = 0;
    this.started = false;
    this.stopped = false;
    this.failures = 0;
    this.shipped = 0;
    /** @type {Error|null} */
    this.lastError = null;
    /** Set when the hub has rejected a receipt it will never take. */
    this.fatal = false;
  }

  /**
   * @param {string} path
   * @param {object} [init]
   */
  async _fetch(path, init = {}) {
    const res = await fetch(this.url + path, {
      // Credentials go to this address only: a redirect could carry them elsewhere.
      redirect: 'error',
      ...init,
      headers: {
        authorization: `Bearer ${this.token}`,
        ...(init.body ? { 'content-type': 'application/json' } : {}),
        ...(init.headers ?? {}),
      },
      signal: AbortSignal.timeout(20_000),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON error page */ }
    return { status: res.status, json, text, headers: res.headers };
  }

  /**
   * Register this log with the hub, then find out how much of it the hub
   * already holds.
   *
   * @returns {Promise<boolean>} Whether the hub is usable.
   */
  async connect() {
    try {
      const reg = await this._fetch('/v1/logs', {
        method: 'POST',
        body: JSON.stringify({
          slug: this.log,
          // The agent's receipts are signed with *this* identifier in their
          // `log` field, so the hub has to bind to it. The slug above is only
          // the name humans will see in the console.
          canonical: this.localLog.logId,
          kid: this.localLog.identity.kid,
          publicKey: this.localLog.identity.publicKey,
        }),
      });

      if (reg.status === 409 && reg.json?.error?.code === 'log_key_mismatch') {
        return this._giveUp(
          `the hub has a log named "${this.log}" bound to a different key. ` +
            `Use a different --name, or rotate on the hub.`,
        );
      }
      if (reg.status === 409 && reg.json?.error?.code === 'log_already_registered') {
        const slug = reg.json.error.detail?.slug;
        return this._giveUp(`${reg.json.error.message}${slug ? `: --name ${slug}` : ''}`);
      }
      // A key that may not register logs can still push to one that is
      // registered, which the next request finds out.
      const mayNotRegister = reg.status === 403;
      if (reg.status === 401 || (reg.status >= 400 && reg.status < 500 && ![403, 408, 429].includes(reg.status))) {
        return this._giveUp(`the hub will not take this log: ${reg.json?.error?.message ?? `HTTP ${reg.status}`}`);
      }
      if (reg.status !== 200 && !mayNotRegister) {
        throw new Error(`register failed: ${reg.status} ${reg.json?.error?.message ?? reg.text}`);
      }

      const head = await this._fetch(`/v1/logs/${encodeURIComponent(this.log)}/head`);
      if (head.status !== 200 && mayNotRegister) {
        return this._giveUp(`the hub will not take this log: ${reg.json?.error?.message ?? 'HTTP 403'}`);
      }
      if (head.status !== 200 || !Number.isInteger(head.json?.size)) throw new Error(`head failed: ${head.status}`);

      // Another process may have written, and shipped, entries this one has
      // not read yet.
      this.localLog.refresh?.();
      if (head.json.size > this.localLog.size) {
        return this._giveUp(
          `the hub holds ${head.json.size} receipts for "${this.log}" and this log has only ${this.localLog.size}. ` +
            'Either entries were removed from this log, or it was restored from an old copy. Find out which before anything else.',
        );
      }

      this.cursor = head.json.size;
      this.started = true;
      this.onLog(
        'info',
        `hub ${this.url} holds ${head.json.size} of ${this.localLog.size} entries`,
      );
      return true;
    } catch (err) {
      this.lastError = /** @type {Error} */ (err);
      this.onLog('warn', `hub unreachable (${err.message}); recording locally and retrying`);
      return false;
    }
  }

  /**
   * Stop shipping for good, and say why. The local log is untouched, and a
   * person has to do something: a silently detached replica would leave them
   * believing the hub holds an audit trail it does not.
   *
   * @param {string} why
   * @returns {false}
   * @private
   */
  _giveUp(why) {
    this.fatal = true;
    this.lastError = new Error(why);
    this.onLog('error', why);
    return false;
  }

  /**
   * The next receipts to send: as many as fit in a batch by count and by
   * size, and always at least one.
   *
   * @returns {import('@vouchwell/core').Receipt[]}
   * @private
   */
  _nextBatch() {
    const next = this.localLog.entries.slice(this.cursor, this.cursor + this.batchSize);
    let chars = 0;
    const fits = next.findIndex((receipt) => (chars += JSON.stringify(receipt).length) > BATCH_CHARS);
    return fits === -1 ? next : next.slice(0, Math.max(1, fits));
  }

  /**
   * Push everything the hub has not confirmed. Safe to call concurrently: a
   * second call while one is in flight returns immediately.
   *
   * @param {{ deadline?: number }} [opts]  Do not wait on a busy hub past this.
   * @returns {Promise<number>} Receipts accepted in this call.
   */
  async flush(opts = {}) {
    if (this._inFlight || this.fatal || this.stopped) return 0;
    this._inFlight = true;
    let sent = 0;

    try {
      while (this.cursor < this.localLog.size) {
        const slice = this._nextBatch();
        if (slice.length === 0) break;

        // A stable batch id derived from what is in it, so a retry after a
        // timeout is recognised as the same submission rather than replayed.
        const batchId = `b_${this.log}_${slice[0].seq}_${slice.length}_${this._salt(slice)}`;

        const res = await this._fetch(`/v1/logs/${encodeURIComponent(this.log)}/receipts`, {
          method: 'POST',
          body: JSON.stringify({ receipts: slice, batchId }),
        });

        if (res.status === 200) {
          if (!Number.isInteger(res.json?.size) || res.json.size <= this.cursor) {
            // Not from a hub (a captive portal, a proxy's own page), or not
            // progress. Taken as progress it would be asked for again at once.
            throw new Error('the answer was not one a hub gives');
          }
          this.cursor = res.json.size;
          this.shipped += res.json.accepted;
          sent += res.json.accepted;
          this.failures = 0;
          this.lastError = null;
          continue;
        }

        if (res.status === 409 && res.json?.error?.code === 'sequence_gap') {
          // The hub and we disagree about where the log is. The hub is
          // authoritative about what it has accepted, so trust its number and
          // replay from there.
          const expected = res.json.error.detail?.expected;
          if (Number.isInteger(expected) && expected !== this.cursor) {
            this.onLog('warn', `resyncing to hub sequence ${expected} (was at ${this.cursor})`);
            this.cursor = expected;
            continue;
          }
          throw new Error(res.json.error.message);
        }

        if (res.status === 413) {
          if (slice.length === 1) {
            this._giveUp(
              `receipt ${slice[0].seq} is larger than the hub accepts. It is safe in the local log; ` +
                'record commitments only ("previews": "none") to keep receipts small.',
            );
            return sent;
          }
          this.batchSize = Math.floor(slice.length / 2);
          continue;
        }

        if (res.status === 404) {
          // The hub does not know this log: replaced, or restored to before
          // it was registered. Register again and carry on from what it has.
          this.started = false;
          throw new Error(res.json?.error?.message ?? 'the hub does not know this log');
        }

        if (res.status === 429) {
          const wait = retryAfterMs(res.headers.get('retry-after'));
          if (opts.deadline !== undefined && Date.now() + wait > opts.deadline) return sent;
          this.onLog('warn', `hub rate limited; pausing ${wait}ms`);
          await sleep(wait);
          continue;
        }

        if (res.status === 422 || res.status === 403 || res.status === 401) {
          this._giveUp(
            `hub refused receipts permanently: ${res.json?.error?.message ?? res.text}. ` +
              `Local log is intact; run \`vw push\` after fixing this.`,
          );
          return sent;
        }

        throw new Error(`hub returned ${res.status}: ${res.json?.error?.message ?? res.text}`);
      }
    } catch (err) {
      this.failures++;
      this.lastError = /** @type {Error} */ (err);
      this.onLog('warn', `flush failed (attempt ${this.failures}): ${err.message}`);
    } finally {
      this._inFlight = false;
    }

    return sent;
  }

  /**
   * A short digest of a batch, so the same receipts always produce the same
   * batch id and a different set never does.
   *
   * @param {import('@vouchwell/core').Receipt[]} slice
   */
  _salt(slice) {
    return slice[slice.length - 1].attest.sig.slice(0, 16).replace(/[^A-Za-z0-9]/g, '');
  }

  /**
   * Begin periodic flushing with exponential backoff on failure. A hub that
   * could not be reached at first is tried again on the same clock.
   */
  start() {
    const tick = async () => {
      if (this.stopped || this.fatal) return;
      if (this.started || (await this.connect())) await this.flush();
      else this.failures++;
      if (this.stopped) return;
      // Back off to at most a minute, so a long hub outage does not turn into
      // a retry storm the moment it comes back.
      const delay = this.failures === 0
        ? this.flushMs
        : Math.min(this.flushMs * 2 ** Math.min(this.failures, 5), 60_000);
      this._timer = setTimeout(tick, delay);
      this._timer.unref?.();
    };
    this._timer = setTimeout(tick, this.flushMs);
    this._timer.unref?.();
  }

  /**
   * Flush what remains and stop. Called on shutdown, where getting the last
   * few receipts off the box matters more than anywhere else.
   *
   * @param {number} [graceMs]
   */
  async stop(graceMs = 10_000) {
    clearTimeout(this._timer);
    const deadline = Date.now() + graceMs;
    // A flush already under way finishes first; one asked for now would
    // return at once with nothing sent.
    while (this._inFlight && Date.now() < deadline) await sleep(20);
    // The last chance for a hub that was down when this began.
    if (!this.started && !this.fatal && this.localLog.size > 0) await this.connect();
    while (this.started && this.cursor < this.localLog.size && Date.now() < deadline && !this.fatal) {
      const before = this.cursor;
      await this.flush({ deadline });
      if (this.cursor === before) break;
    }
    this.stopped = true;

    const behind = this.localLog.size - this.cursor;
    if (behind > 0) {
      this.onLog(
        'warn',
        `${behind} receipt(s) never reached the hub. They are safe in the local log; ` +
          `run \`vw push\` to ship them.`,
      );
    }
    return behind;
  }

  /** @returns {object} */
  status() {
    return {
      url: this.url,
      log: this.log,
      shipped: this.shipped,
      behind: Math.max(0, this.localLog.size - this.cursor),
      failures: this.failures,
      fatal: this.fatal,
      lastError: this.lastError?.message ?? null,
    };
  }
}

/**
 * Resolve an escalation through the hub's approvals inbox.
 *
 * Returns the same shape as the local approvers, and keeps their contract: an
 * escalation that cannot be resolved — hub unreachable, nobody answered before
 * the deadline — is a denial, never a default approval.
 *
 * A failed poll is not that. The request is still in the inbox, and someone
 * may be reading it: giving up on one dropped connection denied the call and
 * left them approving something that had already been refused. Polling goes on
 * until the deadline, and the hub is told the deadline, so the request leaves
 * the inbox when the agent stops waiting for it.
 *
 * @param {object} opts
 * @param {string} opts.url
 * @param {string} opts.token
 * @param {string} opts.log
 * @param {number} [opts.timeoutMs]
 * @returns {(req: any) => Promise<{approved: boolean, by: string, note?: string}>}
 */
export function hubApprover(opts) {
  const base = trimSlashes(opts.url);
  const timeoutMs = opts.timeoutMs ?? 300_000;

  return async (req) => {
    const headers = { authorization: `Bearer ${opts.token}`, 'content-type': 'application/json' };
    const deadline = Date.now() + timeoutMs;
    try {
      const created = await fetch(`${base}/v1/approvals`, {
        redirect: 'error',
        method: 'POST',
        headers,
        body: JSON.stringify({
          log: opts.log,
          target: req.target,
          params: req.params,
          reason: req.reason,
          rules: req.rules,
          principal: req.actor.principal,
          agent: req.actor.agent,
          session: req.actor.session,
          expiresInSeconds: Math.ceil(timeoutMs / 1000),
        }),
        signal: AbortSignal.timeout(15_000),
      });
      if (!created.ok) {
        return {
          approved: false,
          by: 'policy:approver-error',
          note: `the approvals service returned HTTP ${created.status}`,
        };
      }
      const { id } = await created.json();

      // Long-poll in hops rather than a tight poll, so the hub can wake us the
      // instant someone clicks. Each hop is capped by the time actually left:
      // a caller who asked to wait two seconds must not be held for thirty
      // because that happens to be the server's maximum.
      while (Date.now() < deadline) {
        const remaining = Math.max(1, Math.ceil((deadline - Date.now()) / 1000));
        const hop = Math.min(30, remaining);
        let state;
        try {
          const res = await fetch(`${base}/v1/approvals/${id}?wait=${hop}`, {
            redirect: 'error',
            headers,
            signal: AbortSignal.timeout((hop + 10) * 1000),
          });
          if (res.status >= 400 && res.status < 500 && ![408, 429].includes(res.status)) {
            // Asking again will not change this one.
            return {
              approved: false,
              by: 'policy:approver-error',
              note: `the approvals service would not say how it was decided: HTTP ${res.status}`,
            };
          }
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          state = await res.json();
        } catch {
          await sleep(Math.min(1000, Math.max(0, deadline - Date.now())));
          continue;
        }
        if (state.status === 'approved') {
          return { approved: true, by: state.decidedBy ?? 'hub', note: state.note || 'approved in the console' };
        }
        if (state.status === 'denied') {
          return { approved: false, by: state.decidedBy ?? 'hub', note: state.note || 'declined in the console' };
        }
        if (state.status === 'expired') {
          return { approved: false, by: 'policy:timeout', note: 'nobody answered before the request expired' };
        }
      }
      return { approved: false, by: 'policy:timeout', note: 'no decision before the deadline' };
    } catch (err) {
      return {
        approved: false,
        by: 'policy:approver-unreachable',
        note: `could not reach the approvals service: ${/** @type {Error} */ (err).message}`,
      };
    }
  };
}

/**
 * Fetch the active policy from the hub.
 *
 * @param {object} opts
 * @param {string} opts.url
 * @param {string} opts.token
 * @param {string} opts.slug
 * @returns {Promise<{ policy: object, version: number, hash: string }|null>}
 */
export async function fetchPolicy(opts) {
  const base = trimSlashes(opts.url);
  const res = await fetch(`${base}/v1/policies/${encodeURIComponent(opts.slug)}`, {
    redirect: 'error',
    headers: { authorization: `Bearer ${opts.token}` },
    signal: AbortSignal.timeout(15_000),
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`could not fetch policy "${opts.slug}": HTTP ${res.status}`);
  return res.json();
}

/** @param {number} ms */
function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}
