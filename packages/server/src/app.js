import http from 'node:http';
import { createRequire } from 'node:module';
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import {
  Policy,
  canonicalize,
  checkpointDigest,
  checkpointBodyProblem,
  verify as verifyBytes,
  identityFromPublicKey,
  unhex,
  verifyConsistency,
  witnessCheckpoint,
} from '@vouchwell/core';
import { guardedRequest, destinationProblem } from './egress.js';
import { Streams, parseDestinations, describeDestination } from './streams.js';
import { WitnessJournal, witnessJournalPath } from './witness-journal.js';
import { openDatabase, newId, now, transact } from './db.js';
import { Store, StoreError } from './store.js';
import { signerFor, disabledSigner } from './signer.js';
import { Auth, Tokens, requireScope, requireLog, scopesForRole, verifyPassword, hashPassword, SCOPES, ROLES } from './auth.js';
import {
  Router,
  RateLimiter,
  readBody,
  redirect,
  sendJson,
  sendHtml,
  parseCookies,
  clientAddress,
  newRequestId,
  errorResponse,
} from './http.js';
import { renderConsole, esc } from './console.js';
import {
  SLACK_HOSTS,
  verifySlackSignature,
  slackUrlProblem,
  approvalMessage,
  decidedMessage,
  slackActor,
} from './slack.js';
import { discover, fetchJson, verifyIdToken, pkce } from './oidc.js';

/**
 * The Vouchwell hub.
 *
 * Read the route table below as the product: agents push signed receipts,
 * humans resolve escalations, auditors pull proofs, witnesses counter-sign.
 * Everything else is plumbing around those four jobs.
 */

/** This package's version, as published — read, not typed, so it cannot drift. */
/** @type {string} */
export const VERSION = createRequire(import.meta.url)('../package.json').version;

/** Shown with a generated webhook secret, when the page renders instead of redirecting. */
const DONE_ADDED = 'Destination added. New events go to it within a second.';

export const DEFAULT_CONFIG = {
  port: 8787,
  host: '0.0.0.0',
  database: './data/vouchwell.db',
  /** 8 MB is ~8,000 receipts in one batch; well past any sane client. */
  maxBodyBytes: 8 * 1024 * 1024,
  maxBatchReceipts: 1000,
  /** Ingest is bursty by nature — an agent session flushes in a clump. */
  ingestRate: { capacity: 600, refillPerSec: 120 },
  apiRate: { capacity: 120, refillPerSec: 20 },
  authRate: { capacity: 10, refillPerSec: 0.2 },
  /**
   * Failed sign-ins per account, from anywhere. The per-address limit above
   * does nothing against credential stuffing spread over thousands of
   * addresses; this one does. Ten wrong guesses, then one more every 90s.
   */
  accountLoginRate: { capacity: 10, refillPerSec: 1 / 90 },
  trustProxy: false,
  approvalTtlSeconds: 900,
  /** Auto-checkpoint after this many new receipts. 0 disables. */
  checkpointEvery: 500,
  publicUrl: '',
  /** Serve only `WITNESS_ONLY_ROUTES`. For a node whose one job is co-signing. */
  witnessOnly: false,
  /** Hosts a Slack webhook or response URL may be on. Tests point this at a fake. */
  slackHosts: SLACK_HOSTS,
  /**
   * Let an identity provider live on a private address, over plain HTTP. For
   * tests, and for a self-hosted hub whose IdP is on the LAN; never on a
   * hosted hub, where the issuer URL is chosen by a tenant.
   */
  oidcAllowPrivate: false,
  /**
   * Let witnesses and event streams an organisation configures live on a
   * private address, over plain HTTP. Same rule as `oidcAllowPrivate`: tests
   * and a self-hosted hub on its own network, never a hosted hub.
   */
  egressAllowPrivate: false,
};

/**
 * Everything a witness-only node answers. Anything else is a plain 404.
 *
 * A witness that is also a full hub exposes org creation, key management, the
 * console and log ingest to the internet for no reason: none of it is needed
 * to co-sign a checkpoint, all of it is attack surface, and a witness is the
 * one component whose compromise defeats the split-view defence outright.
 *
 * `/v1/me` stays because `vw remote add` uses it to prove a credential works
 * before storing it. Keys are minted with `vouchwell-hub witness-key` on the
 * host, not over HTTP.
 */
export const WITNESS_ONLY_ROUTES = Object.freeze([
  'GET /health',
  'GET /ready',
  'GET /.well-known/vouchwell',
  'GET /.well-known/proofwire',
  'GET /v1/me',
  'GET /v1/witness/key',
  'GET /v1/witness/position/:log',
  'POST /v1/witness/cosign',
]);

export class Hub {
  /** @param {Partial<typeof DEFAULT_CONFIG>} [config] */
  constructor(config = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.db = openDatabase(this.config.database);
    this.store = new Store(this.db);
    this.auth = new Auth(this.store);
    this.tokens = new Tokens(this.auth);

    // Signing goes through a `Signer`, which for a KMS or HSM backend holds no
    // key material at all. `local` remains the default so nothing breaks for an
    // existing self-hosted deployment.
    //
    // A witness-only node has no hub role, so it gets no hub key at all — not
    // an unused one sitting in the database, where it would also trip the
    // "a signing key is stored in this database" warning on a node whose real
    // key is in a KMS.
    this.hubSigner = this.config.witnessOnly
      ? disabledSigner('this is a witness-only node; it signs no checkpoints of its own')
      : signerFor(this.store, 'hub', config.env ?? process.env);
    this.witnessSigner = signerFor(this.store, 'witness', config.env ?? process.env);

    // Kept for compatibility with callers that want the identity shape.
    this.hubIdentity = { kid: this.hubSigner.kid, publicKey: this.hubSigner.publicKey };
    this.witnessIdentity = { kid: this.witnessSigner.kid, publicKey: this.witnessSigner.publicKey };

    this.limiters = {
      ingest: new RateLimiter(this.config.ingestRate),
      api: new RateLimiter(this.config.apiRate),
      auth: new RateLimiter(this.config.authRate),
      account: new RateLimiter(this.config.accountLoginRate),
    };

    /** @type {Map<string, { head: string, started: number, result: Promise<any> }>} */
    this._audits = new Map();

    /** Identity providers' endpoints and keys, by issuer. See `_oidcProvider`. */
    this._oidcCache = new Map();

    /** Wakes long-polling approval waiters the moment a human decides. */
    this.approvalBus = new EventEmitter();
    this.approvalBus.setMaxListeners(0);

    /** Logs with a checkpoint being signed, so a burst asks for one, not many. @type {Set<string>} */
    this._checkpointing = new Set();
    this.startedAt = now();

    /**
     * Outside witnessing, one queue per (organisation, log, witness): a
     * witness must see a log's checkpoints in order, or the second of two
     * racing requests would look like the log shrinking.
     * @type {Map<string, { chain: Promise<void>, size: number }>}
     */
    this._witnessQueues = new Map();
    /** Background work `close` waits for. @type {Set<Promise<unknown>>} */
    this._background = new Set();
    /**
     * How each outside witness last answered, per organisation, for the
     * console. In memory: it describes this process's attempts, not history.
     * @type {Map<string, { lastOkAt?: string, lastSize?: number, lastError?: string, lastErrorAt?: string, alarming?: boolean }>}
     */
    this._witnessStatus = new Map();

    /** Event streaming to each organisation's SIEM. See `streams.js`. */
    this.streams = new Streams({
      store: this.store,
      allowPrivate: () => Boolean(this.config.egressAllowPrivate),
      track: (p) => {
        this._background.add(p);
        p.then(() => this._background.delete(p), () => this._background.delete(p));
      },
    });
    this.store.onAuditEvent = (orgId) => this.streams.poke(orgId);

    /** What this witness signed, outside the database. See witness-journal.js. */
    const journalPath = witnessJournalPath(this.config);
    this.witnessJournal = journalPath ? new WitnessJournal(journalPath) : null;
    this._catchUpWitness();

    this.router = new Router();
    this._routes();
    if (this.config.witnessOnly) this._restrictToWitness();
  }

  /**
   * Drop every route not in `WITNESS_ONLY_ROUTES`.
   *
   * Filtering the one route table, rather than guarding each handler, keeps
   * the whole public surface of a witness in a single list someone can audit —
   * and means a route added to `_routes()` later is excluded by default instead
   * of exposed by default.
   */
  _restrictToWitness() {
    const keyOf = (route) => `${route.method} ${route.raw}`;
    const allowed = new Set(WITNESS_ONLY_ROUTES);
    const kept = this.router.routes.filter((route) => allowed.has(keyOf(route)));

    // A route renamed in `_routes()` would otherwise leave a witness quietly
    // unable to do its job while claiming to be up.
    const missing = WITNESS_ONLY_ROUTES.filter((k) => !kept.some((route) => keyOf(route) === k));
    if (missing.length) {
      throw new Error(`witness-only mode names routes that do not exist: ${missing.join(', ')}`);
    }
    this.router.routes = kept;
  }

  // ── principal resolution ──────────────────────────────────────────────

  /**
   * Work out who is calling.
   *
   * A bearer token is a machine and carries its own scopes. A session cookie
   * is a person, whose scopes come from their role in the org they have
   * selected — and selecting an org they are not a member of resolves to no
   * principal at all, not to an error that would confirm the org exists.
   *
   * @param {import('node:http').IncomingMessage} req
   * @param {URL} url
   * @returns {import('./auth.js').Principal|null}
   */
  _principal(req, url) {
    const header = req.headers.authorization;
    if (typeof header === 'string' && header.startsWith('Bearer ')) {
      const key = this.auth.keyForToken(header.slice(7).trim());
      if (!key) return null;
      this.auth.touchKey(key.id);
      return {
        kind: 'key',
        id: key.id,
        orgId: key.orgId,
        label: `${key.name} (${key.id})`,
        scopes: key.scopes,
        logId: key.logId,
      };
    }

    const cookies = parseCookies(req.headers.cookie);
    const user = this.auth.userForSession(cookies.get('pw_session'));
    if (!user) return null;

    const wanted = url.searchParams.get('org') ?? cookies.get('pw_org') ?? null;
    // A session started through an organisation's single sign-on reaches that
    // organisation and no other. Its identity provider is configured by that
    // organisation's admins, so it vouches for nobody anywhere else: honouring
    // it more widely let an admin of one org run a provider that asserted
    // someone else's email and step into every org that person belongs to.
    //
    // And an organisation that requires single sign-on is out of reach of any
    // session not started through its own SSO. API keys are unaffected: they
    // are machines, not people.
    const viaSso = typeof user.via === 'string' && user.via.startsWith('sso:') ? user.via.slice('sso:'.length) : null;
    const orgs = this.auth.orgsFor(user.id).filter((o) => {
      if (viaSso) return o.id === viaSso;
      return !this.store.integration(o.id, 'oidc')?.config.requireSso;
    });
    if (orgs.length === 0) return null;

    const org = wanted ? orgs.find((o) => o.id === wanted || o.slug === wanted) : orgs[0];
    if (!org) return null;

    return {
      kind: 'user',
      id: user.id,
      orgId: org.id,
      label: user.email,
      scopes: scopesForRole(org.role),
      logId: null,
      role: org.role,
      user,
      org,
    };
  }

  /**
   * Throw unless the caller may give `role` to a person (who, if `userId` is
   * set, may already be a member). Admins manage members, but only an owner
   * makes an owner or changes one: otherwise an admin could promote themselves
   * or demote the owner, since adding a membership overwrites its role.
   *
   * @param {import('./auth.js').Principal} principal
   * @param {string} role
   * @param {string} [userId]
   */
  _assertMayGrant(principal, role, userId) {
    if (principal.role === 'owner') return;
    if (role === 'owner') {
      throw new StoreError(403, 'owner_only', 'only an owner can make someone an owner');
    }
    const current = userId ? this.auth.membership(principal.orgId, userId) : null;
    if (current?.role === 'owner') {
      throw new StoreError(403, 'owner_only', "only an owner can change an owner's role");
    }
  }

  /**
   * Throw if taking the owner role from this person would leave the
   * organisation with no owner: nobody could then make one, or set up SSO.
   *
   * @param {string} orgId
   * @param {string | undefined} userId
   */
  _assertNotLastOwner(orgId, userId) {
    if (!userId || this.auth.membership(orgId, userId)?.role !== 'owner') return;
    if (this.auth.ownerCount(orgId) <= 1) {
      throw new StoreError(409, 'last_owner', 'this is the only owner; make someone else an owner first');
    }
  }

  /**
   * Take a person out of the caller's organisation: the API and the console
   * both come through here.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {string} userId
   * @param {string} via
   */
  _removeMember(ctx, userId, via) {
    const orgId = ctx.principal.orgId;
    const current = this.auth.membership(orgId, userId);
    if (!current) throw new StoreError(404, 'no_such_member', 'no such member in this organization');
    if (current.role === 'owner' && ctx.principal.role !== 'owner') {
      throw new StoreError(403, 'owner_only', 'only an owner can remove an owner');
    }
    this._assertNotLastOwner(orgId, userId);
    const { email } = this.db.prepare('SELECT email FROM users WHERE id = ?').get(userId);
    transact(this.db, () => {
      this.auth.removeMember(orgId, userId);
      // An invitation still open would let them straight back in.
      this.tokens.cancelInvites(orgId, userId);
      this.store.recordEvent({
        orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'member.remove',
        subject: email,
        meta: { role: current.role, via },
      });
    });
    // Keys belong to the organisation, not to whoever made them, so they
    // outlive the person. Whoever is removing them should know which.
    const keys = this.auth.keys(orgId)
      .filter((k) => k.created_by === email && !k.revoked_at)
      .map((k) => ({ id: k.id, name: k.name }));
    return { id: userId, email, removed: true, keysTheyMade: keys };
  }

  /**
   * Invite someone: the API and the console both come through here.
   *
   * Three cases. A new address gets an account and a membership at once, both
   * useless until the link sets a password. Someone already in this
   * organisation has their role changed, and gets a link only if they never
   * finished signing up. Anyone else on the hub gets a link and nothing more:
   * it asks for the password they already have, and joins them when they
   * give it. That last case must never hand out a way to *set* a password,
   * because the link goes to whoever asked for it (see `Tokens.claimed`).
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {string} email
   * @param {string} role
   */
  _invite(ctx, email, role) {
    if (!email || !role) throw new StoreError(400, 'missing_fields', 'email and role are required');
    if (!ROLES.includes(role)) {
      throw new StoreError(400, 'bad_role', `role must be one of ${ROLES.join(', ')}`);
    }
    const orgId = ctx.principal.orgId;
    const existing = this.auth.userByEmail(email);
    this._assertMayGrant(ctx.principal, role, existing?.id);
    if (role !== 'owner') this._assertNotLastOwner(orgId, existing?.id);

    const user = existing ?? this.auth.createUser({ email });
    const isMember = Boolean(existing && this.auth.membership(orgId, user.id));
    const claimed = Boolean(existing && this.tokens.claimed(user.id, orgId));

    // The membership of a new or pending person is created now, not on
    // redemption, so an admin can see who has been invited and to what. It
    // grants nothing on its own: the account has no password.
    if (isMember || !claimed) this.auth.addMember(orgId, user.id, role);

    if (isMember && claimed) {
      this.store.recordEvent({
        orgId, actor: ctx.principal.label, actorKind: ctx.principal.kind,
        action: 'member.role', subject: user.email, meta: { role },
      });
      return {
        email: user.email, role, link: null, expiresAt: null,
        note: 'already a member: their role is set, and they sign in as they do now. If they have lost their password, they reset it from the sign-in page',
      };
    }

    const issued = this.tokens.issue({
      kind: 'invite', userId: user.id, orgId, role, createdBy: ctx.principal.label,
    });
    this.store.recordEvent({
      orgId,
      actor: ctx.principal.label,
      actorKind: ctx.principal.kind,
      action: 'member.invite',
      subject: user.email,
      meta: { role, expiresAt: issued.expiresAt },
    });
    const link = `${this._publicUrl(ctx)}/accept?token=${encodeURIComponent(issued.token)}`;
    this._deliver({ kind: 'invite', email: user.email, link, expiresAt: issued.expiresAt });
    return {
      email: user.email,
      role,
      expiresAt: issued.expiresAt,
      link,
      note: 'this link is shown once and grants account access — send it over a channel you trust. ' +
        'Someone who already has an account on this hub is asked for its password, and joins when they give it',
    };
  }

  /**
   * Redeem an invitation or reset, for the API and the console. When the
   * password given is one being checked rather than set, failures count
   * against the account's sign-in limit like any other wrong password.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {string} token
   * @param {string} password
   * @param {string} [via]
   */
  _redeem(ctx, token, password, via) {
    const row = this.tokens.peek(token);
    const joining = row && this.tokens.mode(row) === 'join';
    const key = row ? `login:${row.email}` : '';
    if (joining) {
      const gate = this.limiters.account.peek(key);
      if (!gate.ok) {
        ctx.res.setHeader('retry-after', String(gate.retryAfter));
        throw new StoreError(429, 'too_many_attempts', 'too many failed sign-ins for this account; try again later');
      }
    }
    let result;
    try {
      result = this.tokens.redeem({ token, password });
    } catch (err) {
      if (joining && err instanceof StoreError && err.code === 'invalid_credentials') this.limiters.account.take(key);
      throw err;
    }
    const { user, orgId, mode } = result;
    // A new password concerns every organisation the person is in; joining
    // one concerns that one.
    const orgs = mode === 'join' ? [{ id: orgId }] : this.auth.orgsFor(user.id);
    for (const org of orgs) {
      this.store.recordEvent({
        orgId: org.id,
        actor: user.email,
        actorKind: 'user',
        action: mode === 'join' ? 'member.join' : 'password.set',
        subject: user.email,
        ...(via ? { meta: { via } } : {}),
      });
    }
    const session = this.auth.createSession(user.id);
    return {
      user,
      cookies: [
        cookie('pw_session', session.token, { maxAge: 14 * 86400 }),
        ...(orgId ? [cookie('pw_org', orgId, { maxAge: 14 * 86400 })] : []),
      ],
    };
  }

  /**
   * The one log this caller's key is pinned to, or null for a caller that
   * may see the whole organisation.
   *
   * @param {import('./auth.js').Principal} principal
   */
  _pinnedTo(principal) {
    return principal.logId ?? null;
  }

  /**
   * Resolve a `:log` path segment, which may be an id or a slug, within the
   * caller's org and no other.
   *
   * @param {import('./auth.js').Principal} principal
   * @param {string} ref
   */
  _log(principal, ref) {
    const log =
      this.store.log(principal.orgId, ref) ?? this.store.logBySlug(principal.orgId, ref);
    if (!log) throw new StoreError(404, 'no_such_log', `no log "${ref}" in this organization`);
    requireLog(principal, log.id);
    return log;
  }

  // ── routes ────────────────────────────────────────────────────────────

  _routes() {
    const r = this.router;

    // ── health ──────────────────────────────────────────────────────────
    r.get('/health', () => ({ status: 'ok', startedAt: this.startedAt }));

    r.get('/ready', () => {
      // Readiness means the database answers, not merely that we are running.
      this.db.prepare('SELECT 1').get();
      return { status: 'ready' };
    });

    /**
     * Everything a verifier needs to check this hub's signatures, served
     * without credentials. A verifier that has to authenticate to get the key
     * it verifies with is not independent.
     */
    const wellKnown = () => {
      // Every key that has ever signed here, including retired ones. A
      // signature made before a rotation stays verifiable; without this, a
      // rotation would quietly invalidate the history it was meant to protect.
      const keys = this.store.serverKeys().map((k) => ({
        kid: k.kid,
        role: k.role,
        publicKey: k.public_key,
        retiredAt: k.retired_at,
      }));

      // A witness publishes its witness key and nothing that could be mistaken
      // for it. An auditor pinning a witness copies a key from here; offering
      // a second, unrelated key on the same page invites pinning the wrong one.
      if (this.config.witnessOnly) {
        return {
          service: 'vouchwell-witness',
          version: VERSION,
          witness: { kid: this.witnessSigner.kid, publicKey: this.witnessSigner.publicKey },
          keys: keys.filter((k) => k.role === 'witness'),
          receiptVersion: 1,
        };
      }
      return {
        service: 'vouchwell-hub',
        version: VERSION,
        hub: { kid: this.hubSigner.kid, publicKey: this.hubSigner.publicKey },
        witness: { kid: this.witnessSigner.kid, publicKey: this.witnessSigner.publicKey },
        keys,
        receiptVersion: 1,
      };
    };
    r.get('/.well-known/vouchwell', wellKnown);
    // Where it was before the rename; verifiers and deploy scripts may still ask here.
    r.get('/.well-known/proofwire', wellKnown);

    // ── auth ────────────────────────────────────────────────────────────
    r.post('/v1/auth/login', async (ctx) => {
      const { email, password } = ctx.body ?? {};
      const attempt = this._checkLogin(ctx, email, password);
      if (attempt.throttled) {
        ctx.res.setHeader('retry-after', String(attempt.throttled));
        throw new StoreError(429, 'too_many_attempts', 'too many failed sign-ins for this account; try again later');
      }
      const user = attempt.user;
      if (!user) {
        // One message for both "no such user" and "wrong password": the
        // difference tells an attacker which emails are registered.
        throw new StoreError(401, 'invalid_credentials', 'email or password is incorrect');
      }
      const session = this.auth.createSession(user.id);
      this.db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id);
      const orgs = this.auth.orgsFor(user.id);

      ctx.res.setHeader('set-cookie', [
        cookie('pw_session', session.token, { maxAge: 14 * 86400 }),
        ...(orgs[0] ? [cookie('pw_org', orgs[0].id, { maxAge: 14 * 86400 })] : []),
      ]);
      return { user: { id: user.id, email: user.email, name: user.name }, orgs };
    });

    r.post('/v1/auth/logout', (ctx) => {
      const cookies = parseCookies(ctx.req.headers.cookie);
      if (cookies.get('pw_session')) this.auth.revokeSession(cookies.get('pw_session'));
      ctx.res.setHeader('set-cookie', [
        cookie('pw_session', '', { maxAge: 0 }),
        cookie('pw_org', '', { maxAge: 0 }),
      ]);
      return { ok: true };
    });

    // Any valid credential may ask who it is: it learns only its own label,
    // scopes and organisation. `vw remote add` checks a key with this, and an
    // admin-only or witness-only key must pass that check too.
    r.get('/v1/me', (ctx) => {
      if (!ctx.principal) throw new StoreError(401, 'unauthenticated', 'this endpoint requires credentials');
      return {
        kind: ctx.principal.kind,
        label: ctx.principal.label,
        org: { id: ctx.principal.orgId, ...pick(this.store.org(ctx.principal.orgId), ['slug', 'name', 'plan']) },
        scopes: ctx.principal.scopes,
        role: ctx.principal.role ?? null,
        pinnedLog: ctx.principal.logId,
      };
    });

    // ── logs ────────────────────────────────────────────────────────────
    r.post('/v1/logs', (ctx) => {
      requireScope(ctx.principal, 'logs:write');
      const { slug, kid, publicKey, name, canonical } = ctx.body ?? {};
      if (!slug || !kid || !publicKey) {
        throw new StoreError(400, 'missing_fields', 'slug, kid and publicKey are required');
      }
      // The kid is derived from the key, so a pair that does not match is a
      // mistake, or an attempt to have one key's log answer to another's name.
      let identity;
      try {
        identity = identityFromPublicKey(String(publicKey));
      } catch {
        throw new StoreError(400, 'bad_log_key', 'publicKey must be a raw 32-byte Ed25519 public key, canonical base64url');
      }
      if (identity.kid !== String(kid)) {
        throw new StoreError(400, 'bad_log_key', `kid ${String(kid)} is not the id of that publicKey (${identity.kid})`);
      }
      const pinned = this._pinnedTo(ctx.principal);
      if (pinned && this.store.logBySlug(ctx.principal.orgId, String(slug))?.id !== pinned) {
        throw new StoreError(403, 'wrong_log', 'this credential is pinned to a different log');
      }
      const known = this.store.logBySlug(ctx.principal.orgId, String(slug));
      const log = this.store.createLog({
        orgId: ctx.principal.orgId,
        slug: String(slug),
        canonical: canonical ? String(canonical) : undefined,
        kid: String(kid),
        publicKey: String(publicKey),
        name: name ? String(name) : undefined,
      });
      // Every `vw proxy` registers on every start. Only the first is news.
      if (!known) {
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'log.register',
          subject: log.slug,
          meta: { kid: log.kid },
        });
      }
      return publicLog(log);
    });

    r.get('/v1/logs', (ctx) => {
      requireScope(ctx.principal, 'logs:read');
      // A key pinned to one log is not told what else the organisation has.
      const pinned = this._pinnedTo(ctx.principal);
      return { logs: this.store.logs(ctx.principal.orgId).filter((l) => !pinned || l.id === pinned).map(publicLog) };
    });

    r.get('/v1/logs/:log', (ctx) => {
      requireScope(ctx.principal, 'logs:read');
      return publicLog(this._log(ctx.principal, ctx.params.log));
    });

    /**
     * The resync endpoint. A proxy that crashed mid-flush asks where the hub
     * thinks the log is, and replays from there — which is why a chain gap is
     * a recoverable condition rather than a broken log.
     */
    r.get('/v1/logs/:log/head', (ctx) => {
      requireScope(ctx.principal, 'logs:read');
      const log = this._log(ctx.principal, ctx.params.log);
      return { log: log.slug, size: log.size, head: log.head, root: log.root };
    });

    r.post('/v1/logs/:log/receipts', (ctx) => {
      requireScope(ctx.principal, 'receipts:write');
      const log = this._log(ctx.principal, ctx.params.log);

      const receipts = ctx.body?.receipts;
      if (!Array.isArray(receipts)) {
        throw new StoreError(400, 'missing_receipts', 'body must be { receipts: [...] }');
      }
      if (receipts.length > this.config.maxBatchReceipts) {
        throw new StoreError(
          413,
          'batch_too_large',
          `at most ${this.config.maxBatchReceipts} receipts per batch`,
        );
      }

      const result = this.store.ingest({
        orgId: ctx.principal.orgId,
        logId: log.id,
        receipts,
        batchId: ctx.body?.batchId ? String(ctx.body.batchId) : undefined,
      });

      if (!result.duplicate) {
        this.streams.poke(ctx.principal.orgId);
        // Counted per log. One count for the whole hub checkpointed whichever
        // log happened to cross the line, so a quiet log beside a busy one
        // could go without a checkpoint for good.
        const every = this.config.checkpointEvery;
        if (every > 0 && result.size - this.store.checkpointedSize(log.id) >= every) {
          this._checkpointSoon(ctx.principal.orgId, log);
        }
      }
      return result;
    });

    r.get('/v1/logs/:log/receipts/:seq', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      const row = this.store.receipt(ctx.principal.orgId, log.id, Number(ctx.params.seq));
      if (!row) throw new StoreError(404, 'no_such_entry', 'no such entry in this log');
      if (row.pruned_at) {
        // Gone by the organisation's own retention. Its hash is still in the
        // tree, so an inclusion proof for it works; the content is with the
        // agent's local log, or an export taken before.
        throw new StoreError(410, 'pruned', `entry ${row.seq} was pruned by retention on ${row.pruned_at}`, {
          seq: row.seq,
          hash: row.hash,
          ts: row.ts,
          prunedAt: row.pruned_at,
        });
      }
      return { receipt: JSON.parse(row.body), receivedAt: row.received_at };
    });

    // ── retention ───────────────────────────────────────────────────────
    r.get('/v1/settings/retention', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return this.store.retention(ctx.principal.orgId);
    });

    r.put('/v1/settings/retention', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const raw = ctx.body?.days;
      const days = raw === null || raw === 'forever' ? null : Number(raw);
      if (days !== null && (!Number.isInteger(days) || days < 1 || days > 36_500)) {
        throw new StoreError(400, 'bad_retention', 'days must be a whole number from 1 to 36500, or null to keep forever');
      }
      const { capDays } = this.store.retention(ctx.principal.orgId);
      if (capDays !== null && (days === null || days > capDays)) {
        throw new StoreError(
          400,
          'over_cap',
          `this organization's plan keeps receipts at most ${capDays} days on the hub; choose ${capDays} or fewer`,
          { capDays },
        );
      }
      this.store.setRetention(ctx.principal.orgId, { days });
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'retention.set',
        subject: days === null ? 'forever' : `${days} days`,
        meta: { days },
      });
      const result = this.store.retention(ctx.principal.orgId);
      if (result.effectiveDays !== null && result.effectiveDays < 183) {
        return {
          ...result,
          warning:
            'Shorter than six months: logs of high-risk AI systems must be kept at least that long under ' +
            'the EU AI Act (Arts. 19 and 26(6)). The hub will prune sooner; keep the agents\' local logs or ' +
            'exported evidence packs for the full period.',
        };
      }
      return result;
    });

    r.get('/v1/receipts', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const q = Object.fromEntries(ctx.query);
      if (ctx.principal.logId) q.logId = ctx.principal.logId;
      const { entries, total } = this.store.receipts(ctx.principal.orgId, q);
      return {
        total,
        entries: entries.map((e) => ({ ...e, metrics: JSON.parse(e.metrics), body: undefined })),
      };
    });

    r.get('/v1/logs/:log/proof/:seq', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      return this.store.proof(ctx.principal.orgId, log.id, Number(ctx.params.seq));
    });

    r.get('/v1/logs/:log/consistency', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      const from = Number(ctx.query.get('from'));
      const to = ctx.query.get('to') ? Number(ctx.query.get('to')) : undefined;
      if (!Number.isInteger(from)) {
        throw new StoreError(400, 'bad_range', '?from=<size> is required');
      }
      return this.store.consistency(ctx.principal.orgId, log.id, from, to);
    });

    r.get('/v1/logs/:log/audit', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      return this.store.auditAsync(ctx.principal.orgId, log.id);
    });

    r.get('/v1/logs/:log/unfinished', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      return this.store.unfinished(ctx.principal.orgId, log.id);
    });

    r.get('/v1/logs/:log/bundle', (ctx) => {
      requireScope(ctx.principal, 'receipts:read');
      const log = this._log(ctx.principal, ctx.params.log);
      const bundle = this.store.bundle(ctx.principal.orgId, log.id, {
        since: ctx.query.get('since') ?? undefined,
        until: ctx.query.get('until') ?? undefined,
        session: ctx.query.get('session') ?? undefined,
      });
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'evidence.export',
        subject: log.slug,
        meta: { entries: bundle.entries.length, partial: bundle.partial },
      });
      return bundle;
    });

    // ── checkpoints & witnessing ────────────────────────────────────────
    r.post('/v1/logs/:log/checkpoint', async (ctx) => {
      requireScope(ctx.principal, 'logs:write');
      const log = this._log(ctx.principal, ctx.params.log);
      const cp = await this.store.checkpoint(ctx.principal.orgId, log.id, this.hubSigner);
      // Returned at once; the organisation's witnesses sign in the background
      // and their signatures appear on this checkpoint as they arrive.
      this._witnessOutside(ctx.principal.orgId, log.id, cp);
      return cp;
    });

    r.get('/v1/logs/:log/checkpoints', (ctx) => {
      requireScope(ctx.principal, 'logs:read');
      const log = this._log(ctx.principal, ctx.params.log);
      return { checkpoints: this.store.checkpoints(ctx.principal.orgId, log.id) };
    });

    /**
     * The witness endpoint.
     *
     * This is the part that cannot be faked by the log operator, so it is the
     * part that has to be strictest: a witness signs a root only if it extends
     * the last root it signed for that log, and never signs a second, different
     * root at a size it has already seen. Those two rules are what make a split
     * view impossible without the witness's complicity.
     *
     * And it only takes a log's checkpoints from the log. The first request
     * for a log names the key its checkpoints are signed with
     * (`logPublicKey`); the witness checks that signature and binds the log to
     * that key. From then on a checkpoint must carry a valid `log` signature
     * from the bound key, or it is refused before its position is even looked
     * at. Without this, a witness's memory of a log belongs to whoever reaches
     * it first with a well-formed body. A key rotation is rebound on the host
     * (`vouchwell-hub witness-rebind`), never over this endpoint.
     */
    r.post('/v1/witness/cosign', async (ctx) => {
      requireScope(ctx.principal, 'witness:sign');
      const checkpoint = ctx.body?.checkpoint;
      const proof = ctx.body?.consistencyProof;
      if (!checkpoint?.body) {
        throw new StoreError(400, 'missing_checkpoint', 'body must be { checkpoint: {...} }');
      }
      // Before anything compares its fields. A size of "5" is neither less
      // than, equal to, nor greater than 5 under strict comparison, so it
      // walked past the split-view, shrinking and growth checks below, and
      // moved this witness's position to a root of the sender's choosing.
      const malformed = checkpointBodyProblem(checkpoint.body);
      if (malformed) throw new StoreError(400, 'bad_checkpoint', `the checkpoint's ${malformed}`);

      /** @type {{ kid: string, publicKey: string }|null} */
      let offered = null;
      if (ctx.body?.logPublicKey !== undefined && ctx.body?.logPublicKey !== null) {
        try {
          offered = identityFromPublicKey(String(ctx.body.logPublicKey));
        } catch {
          throw new StoreError(
            400,
            'bad_log_key',
            'logPublicKey must be the log signer\'s raw 32-byte Ed25519 public key, canonical base64url',
          );
        }
      }

      const { body } = checkpoint;
      const logKey = `${ctx.principal.orgId}:${body.log}`;
      const witnessKid = this.witnessSigner.kid;
      /** @type {{ kid: string, public_key: string, bound_at: string, bound_by: string }} */
      let binding;
      let newlyBound = false;

      // Validate and *claim* the position in one transaction, then sign
      // outside it.
      //
      // Signing may be a network call to a KMS. If validation and the claim
      // were not atomic, two concurrent requests offering different roots at
      // the same size could both pass validation while the other was still
      // signing, and the witness would attest to two histories — the precise
      // thing it exists to refuse. Claiming first also fails in the safe
      // direction: if signing then errors, the position is already taken, so a
      // later *different* root at that size is still refused.
      //
      // The key binding is read, checked and — on first use — written inside
      // the same transaction, for the same reason: two first requests naming
      // different keys must not both bind.
      transact(this.db, () => {
        const bound = this.store.witnessBinding(witnessKid, logKey);
        if (bound && offered && offered.kid !== bound.kid) {
          throw new StoreError(
            409,
            'log_key_mismatch',
            `this witness has ${body.log} bound to ${bound.kid}, not ${offered.kid}. If the log's ` +
              `key was rotated on purpose, the witness operator rebinds it: ` +
              `vouchwell-hub witness-rebind <customer> ${body.log} <new public key>`,
            { bound: bound.kid, offered: offered.kid },
          );
        }
        if (!bound && !offered) {
          throw new StoreError(
            400,
            'missing_log_key',
            `this witness has not co-signed for ${body.log} before, so the request must name the key ` +
              `its checkpoints are signed with: { checkpoint, logPublicKey }. (pw 0.2.0 does not ` +
              `send it; upgrade the CLI.)`,
          );
        }
        const key = bound ? { kid: bound.kid, publicKey: bound.public_key } : offered;

        // Checked before the position, so a checkpoint the log never signed
        // cannot move, or even probe, what the witness remembers.
        const logSig = Array.isArray(checkpoint.sigs)
          ? checkpoint.sigs.find((s) => s && s.role === 'log' && s.kid === key.kid)
          : undefined;
        if (
          !logSig ||
          typeof logSig.sig !== 'string' ||
          !verifyBytes(key.publicKey, checkpointDigest(body), logSig.sig)
        ) {
          throw new StoreError(
            422,
            'bad_log_signature',
            `the checkpoint carries no valid log signature from ${key.kid}` +
              (bound ? `, the key this witness has ${body.log} bound to` : ''),
          );
        }

        const hold = this.store.witnessHold(witnessKid, logKey);
        if (hold) {
          throw new StoreError(
            409,
            'witness_restored',
            `this witness is not co-signing for ${body.log} until its operator releases it (${hold.reason}, ` +
              `since ${hold.since}). It was restored from a backup and may have signed later checkpoints of ` +
              'this log that it no longer remembers; signing again could vouch for a conflicting history.',
            { reason: hold.reason, since: hold.since },
          );
        }

        const prior = this.store.witnessPosition(witnessKid, logKey);

        if (prior) {
          if (body.size < prior.size) {
            throw new StoreError(
              409,
              'log_shrank',
              `this witness last saw ${body.log} at size ${prior.size}; it cannot shrink to ${body.size}`,
            );
          }
          if (body.size === prior.size && body.root !== prior.root) {
            throw new StoreError(
              409,
              'split_view',
              `this witness already signed a different root at size ${body.size} — refusing to ` +
                `attest to two histories of the same log`,
              { seen: prior.root, offered: body.root },
            );
          }
          if (body.size > prior.size) {
            // Growth must be proven, not asserted. Without this the witness is
            // just a second rubber stamp on whatever it is handed.
            if (!Array.isArray(proof)) {
              throw new StoreError(
                400,
                'missing_consistency_proof',
                `extending ${prior.size} → ${body.size} requires a consistency proof`,
              );
            }
            const ok = verifyConsistency({
              firstSize: prior.size,
              secondSize: body.size,
              firstRoot: unhex(prior.root),
              secondRoot: unhex(body.root),
              proof: proof.map((h) => unhex(String(h))),
            });
            if (!ok) {
              throw new StoreError(
                409,
                'not_an_extension',
                `the offered root at size ${body.size} does not extend the root this witness ` +
                  `signed at size ${prior.size} — history was rewritten`,
              );
            }
          }
        }

        this.db
          .prepare(
            `INSERT INTO witness_state(witness_kid, log_id, size, root, updated_at)
             VALUES(?, ?, ?, ?, ?)
             ON CONFLICT(witness_kid, log_id) DO UPDATE SET
               size = excluded.size, root = excluded.root, updated_at = excluded.updated_at`,
          )
          .run(witnessKid, logKey, body.size, body.root, now());

        // A position recorded before bindings existed is bound here too, on its
        // next co-signing — the same first-use rule, applied late.
        binding = bound ?? this.store.bindWitnessLogKey({
          witnessKid, positionKey: logKey, kid: key.kid, publicKey: key.publicKey, by: 'first-use',
        });
        newlyBound = !bound;
      });

      // On disk outside the database before any signature leaves: a witness
      // restored from a backup catches up from this. If it can't be written,
      // nothing is signed. The position is already claimed, which fails safe.
      if (this.witnessJournal) {
        try {
          this.witnessJournal.append({
            t: 'sign', witness: witnessKid, log: logKey, size: body.size, root: body.root,
            logKid: binding.kid, logPublicKey: binding.public_key, at: now(),
          });
        } catch (err) {
          console.error(JSON.stringify({ level: 'error', event: 'witness.journal_failed', message: /** @type {Error} */ (err).message }));
          throw new StoreError(503, 'witness_journal_unavailable', 'this witness could not record the signature, so it did not sign; try again');
        }
      }

      const sig = {
        role: /** @type {const} */ ('witness'),
        kid: this.witnessSigner.kid,
        sig: await this.witnessSigner.sign(checkpointDigest(body)),
        ts: now(),
      };

      try {
        const local = this.store.logBySlug(ctx.principal.orgId, body.log);
        if (local) {
          this.store.addWitnessSignature(ctx.principal.orgId, local.id, body.size, sig);
        }
      } catch {
        // Witnessing a log this hub does not itself host is a legitimate
        // case — the signature is still returned to the caller.
      }

      return {
        signature: sig,
        witness: { kid: this.witnessSigner.kid, publicKey: this.witnessSigner.publicKey },
        logKey: { kid: binding.kid, boundAt: binding.bound_at, boundBy: binding.bound_by, newlyBound },
      };
    });

    /**
     * What this witness last attested to for one of the caller's logs.
     *
     * A client extending that has to prove growth from exactly this size, and
     * without asking it can only guess: a witness that missed a checkpoint
     * would then see a proof from the wrong size and report a rewritten
     * history that never happened. Scoped like cosign: a caller sees only its
     * own organisation's positions.
     */
    r.get('/v1/witness/position/:log', (ctx) => {
      requireScope(ctx.principal, 'witness:sign');
      const pos = this.store.witnessPosition(this.witnessSigner.kid, `${ctx.principal.orgId}:${ctx.params.log}`);
      if (!pos) throw new StoreError(404, 'no_position', `this witness has not signed for ${ctx.params.log}`);
      const hold = this.store.witnessHold(this.witnessSigner.kid, `${ctx.principal.orgId}:${ctx.params.log}`);
      return {
        log: ctx.params.log, size: pos.size, root: pos.root, updatedAt: pos.updated_at,
        ...(hold ? { held: { reason: hold.reason, since: hold.since } } : {}),
      };
    });

    r.get('/v1/witness/key', () => ({
      kid: this.witnessSigner.kid,
      publicKey: this.witnessSigner.publicKey,
      backend: this.witnessSigner.kind,
    }));

    // ── policies ────────────────────────────────────────────────────────
    r.get('/v1/policies', (ctx) => {
      requireScope(ctx.principal, 'policies:read');
      return {
        policies: this.db
          .prepare(
            `SELECT slug, version, hash, note, created_at, created_by, active
             FROM policies WHERE org_id = ? ORDER BY slug, version DESC`,
          )
          .all(ctx.principal.orgId),
      };
    });

    /** What an agent fetches at startup. */
    r.get('/v1/policies/:slug', (ctx) => {
      requireScope(ctx.principal, 'policies:read');
      const row = this.db
        .prepare(
          `SELECT * FROM policies WHERE org_id = ? AND slug = ? AND active = 1
           ORDER BY version DESC LIMIT 1`,
        )
        .get(ctx.principal.orgId, ctx.params.slug);
      if (!row) throw new StoreError(404, 'no_such_policy', `no active policy "${ctx.params.slug}"`);
      return {
        slug: row.slug,
        version: row.version,
        hash: row.hash,
        policy: JSON.parse(row.doc),
      };
    });

    r.post('/v1/policies/:slug', (ctx) => {
      requireScope(ctx.principal, 'policies:write');
      const doc = ctx.body?.policy;
      if (!doc) throw new StoreError(400, 'missing_policy', 'body must be { policy: {...} }');

      // Compile before storing. A policy that fails to load is one an agent
      // would fetch and then refuse to start with — better to reject it here,
      // where a human is watching, than at 3am on a deploy.
      let policy;
      try {
        policy = new Policy(doc);
      } catch (err) {
        throw new StoreError(422, 'invalid_policy', err.message);
      }

      return transact(this.db, () => {
        const last = this.db
          .prepare('SELECT max(version) AS v FROM policies WHERE org_id = ? AND slug = ?')
          .get(ctx.principal.orgId, ctx.params.slug);
        const version = (last?.v ?? 0) + 1;
        const activate = ctx.body?.activate !== false;

        if (activate) {
          this.db
            .prepare('UPDATE policies SET active = 0 WHERE org_id = ? AND slug = ?')
            .run(ctx.principal.orgId, ctx.params.slug);
        }

        this.db
          .prepare(
            `INSERT INTO policies(id, org_id, slug, version, doc, hash, note, created_at, created_by, active)
             VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            newId('policy'), ctx.principal.orgId, ctx.params.slug, version,
            canonicalize(doc), policy.hash, String(ctx.body?.note ?? ''), now(),
            ctx.principal.label, activate ? 1 : 0,
          );

        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: activate ? 'policy.publish' : 'policy.draft',
          subject: `${ctx.params.slug}@${version}`,
          meta: { hash: policy.hash, rules: policy.rules.length },
        });

        return { slug: ctx.params.slug, version, hash: policy.hash, active: activate };
      });
    });

    r.post('/v1/policies/:slug/activate', (ctx) => {
      requireScope(ctx.principal, 'policies:write');
      const version = Number(ctx.body?.version);
      const row = this.db
        .prepare('SELECT * FROM policies WHERE org_id = ? AND slug = ? AND version = ?')
        .get(ctx.principal.orgId, ctx.params.slug, version);
      if (!row) throw new StoreError(404, 'no_such_policy', `no version ${version} of "${ctx.params.slug}"`);

      return transact(this.db, () => {
        this.db
          .prepare('UPDATE policies SET active = 0 WHERE org_id = ? AND slug = ?')
          .run(ctx.principal.orgId, ctx.params.slug);
        this.db.prepare('UPDATE policies SET active = 1 WHERE id = ?').run(row.id);
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'policy.activate',
          subject: `${ctx.params.slug}@${version}`,
          meta: { hash: row.hash },
        });
        return { slug: ctx.params.slug, version, active: true };
      });
    });

    // ── approvals ───────────────────────────────────────────────────────
    r.post('/v1/approvals', (ctx) => {
      requireScope(ctx.principal, 'receipts:write');
      const b = ctx.body ?? {};
      if (!b.target) throw new StoreError(400, 'missing_target', 'target is required');
      const log = this._log(ctx.principal, String(b.log ?? ctx.principal.logId ?? ''));

      const id = newId('approval');
      // No longer than the agent will wait, when it says: approving a request
      // it has given up on would record a yes to something already refused.
      const asked = Number(b.expiresInSeconds);
      const ttl = Math.min(this.config.approvalTtlSeconds, asked > 0 ? asked : Infinity);
      const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
      // The inbox lists these, so a list it must be, whatever was sent.
      const rules = Array.isArray(b.rules) ? b.rules.map(String) : [];
      const params = fitForInbox(b.params ?? {});

      this.db
        .prepare(
          `INSERT INTO approvals(id, org_id, log_id, target, params, reason, rules,
             principal, agent, session, status, requested_at, expires_at)
           VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
        )
        .run(
          id, ctx.principal.orgId, log.id, String(b.target),
          canonicalize(params), String(b.reason ?? ''),
          canonicalize(rules), String(b.principal ?? ''), String(b.agent ?? ''),
          String(b.session ?? ''), now(), expiresAt,
        );

      this._notifySlack(ctx, {
        id,
        target: String(b.target),
        log: log.slug,
        params,
        reason: String(b.reason ?? ''),
        rules,
        principal: String(b.principal ?? ''),
        agent: String(b.agent ?? ''),
        expiresAt,
      });
      return { id, status: 'pending', expiresAt };
    });

    r.get('/v1/approvals', (ctx) => {
      requireScope(ctx.principal, 'approvals:read');
      const status = ctx.query.get('status') ?? 'pending';
      const pinned = this._pinnedTo(ctx.principal);
      return {
        approvals: this.db
          .prepare(
            `SELECT a.*, l.slug AS log_slug FROM approvals a JOIN logs l ON l.id = a.log_id
             WHERE a.org_id = ? AND a.status = ? AND (? IS NULL OR a.log_id = ?)
             ORDER BY a.requested_at DESC LIMIT 200`,
          )
          .all(ctx.principal.orgId, status, pinned, pinned)
          .map(publicApproval),
      };
    });

    /**
     * Poll, optionally long. `?wait=30` holds the connection until a human
     * decides or the deadline passes — which keeps an agent's escalation
     * latency at human speed rather than poll-interval speed.
     */
    r.get('/v1/approvals/:id', async (ctx) => {
      // Whoever may raise an escalation may ask how it went. An agent's key
      // holds receipts:write and not approvals:read, which lists everyone's:
      // asking for the latter here refused the agent its own answer, and
      // every escalation from a key `bootstrap` made was denied at once.
      if (!ctx.principal?.scopes.includes('receipts:write')) requireScope(ctx.principal, 'approvals:read');
      const read = () =>
        this.db
          .prepare('SELECT * FROM approvals WHERE org_id = ? AND id = ?')
          .get(ctx.principal.orgId, ctx.params.id);

      let row = read();
      if (!row) throw new StoreError(404, 'no_such_approval', 'no such approval request');
      requireLog(ctx.principal, row.log_id);

      const wait = Math.min(Number(ctx.query.get('wait') ?? 0), 55);
      if (row.status === 'pending' && wait > 0) {
        row = await this._awaitDecision(ctx.params.id, wait * 1000, read);
      }
      if (row.status === 'pending' && row.expires_at <= now()) {
        return publicApproval({ ...row, status: 'expired' });
      }
      return publicApproval(row);
    });

    r.post('/v1/approvals/:id/decide', (ctx) => {
      requireScope(ctx.principal, 'approvals:write');
      if (ctx.principal.logId) {
        const row = this.db.prepare('SELECT log_id FROM approvals WHERE org_id = ? AND id = ?').get(ctx.principal.orgId, ctx.params.id);
        if (row) requireLog(ctx.principal, row.log_id);
      }
      const res = this._decideApproval(ctx.principal.orgId, ctx.params.id, {
        approved: ctx.body?.approved === true,
        by: ctx.principal.label,
        byKind: ctx.principal.kind,
        note: String(ctx.body?.note ?? ''),
        via: 'api',
      });
      if (res.outcome === 'missing') throw new StoreError(404, 'no_such_approval', 'no such approval request');
      if (res.outcome === 'already') {
        throw new StoreError(409, 'already_decided', `this request was already ${res.row.status}`);
      }
      if (res.outcome === 'expired') {
        throw new StoreError(410, 'expired', 'this request expired before it was decided');
      }
      return { id: res.row.id, status: res.status, decidedBy: ctx.principal.label };
    });

    // ── integrations: Slack approvals ───────────────────────────────────
    r.get('/v1/integrations/slack', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const found = this.store.integration(ctx.principal.orgId, 'slack');
      if (!found) return { configured: false };
      // The webhook URL and signing secret are credentials: report that they
      // are set, never what they are.
      return {
        configured: true,
        webhookHost: new URL(found.config.webhookUrl).host,
        approvers: found.config.approvers,
        interactionsUrl: `${this._publicUrl(ctx)}/v1/integrations/slack/interactions`,
        updatedAt: found.updatedAt,
      };
    });

    r.put('/v1/integrations/slack', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const b = ctx.body ?? {};
      const problem = slackUrlProblem(String(b.webhookUrl ?? ''), this.config.slackHosts);
      if (problem) throw new StoreError(400, 'bad_webhook_url', `webhookUrl ${problem}`);
      // Slack signing secrets are 32 lowercase hex characters.
      if (!/^[0-9a-f]{32}$/.test(String(b.signingSecret ?? ''))) {
        throw new StoreError(400, 'bad_signing_secret', 'signingSecret must be the 32-character hex secret from the Slack app');
      }
      const approvers = Array.isArray(b.approvers) ? b.approvers.map(String) : [];
      const badApprover = approvers.find((id) => !/^[UW][A-Z0-9]{2,20}$/.test(id));
      if (badApprover !== undefined) {
        throw new StoreError(400, 'bad_approver', `"${badApprover}" is not a Slack user ID (like U024BE7LH)`);
      }

      this.store.setIntegration(ctx.principal.orgId, 'slack', {
        webhookUrl: String(b.webhookUrl),
        signingSecret: String(b.signingSecret),
        approvers,
      });
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'integration.slack.set',
        subject: 'slack',
        meta: { webhookHost: new URL(String(b.webhookUrl)).host, approvers },
      });
      return {
        configured: true,
        approvers,
        interactionsUrl: `${this._publicUrl(ctx)}/v1/integrations/slack/interactions`,
      };
    });

    r.delete('/v1/integrations/slack', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const removed = this.store.deleteIntegration(ctx.principal.orgId, 'slack');
      if (removed) {
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'integration.slack.removed',
          subject: 'slack',
        });
      }
      return { configured: false, removed };
    });

    /** A plain message, so an admin can see the webhook works before relying on it. */
    r.post('/v1/integrations/slack/test', async (ctx) => {
      requireScope(ctx.principal, 'admin');
      const found = this.store.integration(ctx.principal.orgId, 'slack');
      if (!found) throw new StoreError(404, 'not_configured', 'Slack is not connected for this organization');
      const res = await this._postToSlack(found.config.webhookUrl, {
        text: `Vouchwell is connected. Escalated agent actions for this organization will appear here, with Approve and Deny buttons.`,
      });
      if (!res.ok) throw new StoreError(502, 'slack_error', `Slack answered: ${res.error}`);
      return { sent: true };
    });

    /**
     * Button clicks, from Slack. No API key: Slack proves it sent the request
     * by signing the raw body with the app's signing secret, and a request
     * that doesn't verify changes nothing.
     */
    r.post('/v1/integrations/slack/interactions', async (ctx) => {
      let payload;
      try {
        payload = JSON.parse(String(ctx.body?.payload ?? ''));
      } catch {
        throw new StoreError(400, 'bad_payload', 'expected a Slack interaction payload');
      }
      const action = Array.isArray(payload?.actions) ? payload.actions[0] : null;
      const approvalId = typeof action?.value === 'string' ? action.value : '';
      const row = approvalId ? this.db.prepare('SELECT * FROM approvals WHERE id = ?').get(approvalId) : null;
      const slack = row ? this.store.integration(row.org_id, 'slack') : null;

      // One answer for "no such approval", "no Slack for that org" and "bad
      // signature", so an unsigned request learns nothing about which ids exist.
      const verified =
        slack &&
        verifySlackSignature({
          signingSecret: slack.config.signingSecret,
          timestamp: ctx.req.headers['x-slack-request-timestamp'],
          signature: ctx.req.headers['x-slack-signature'],
          rawBody: ctx.rawBody ?? '',
        });
      if (!verified) throw new StoreError(401, 'bad_signature', 'request signature did not verify');

      const by = slackActor(payload.user);
      const respond = (/** @type {object} */ message) => {
        const url = String(payload.response_url ?? '');
        if (slackUrlProblem(url, this.config.slackHosts)) return;
        this._postToSlack(url, message).catch(() => {});
      };

      const approvers = slack.config.approvers ?? [];
      if (approvers.length && !approvers.includes(String(payload.user?.id))) {
        this.store.recordEvent({
          orgId: row.org_id,
          actor: by,
          actorKind: 'slack',
          action: 'approval.refused',
          subject: row.target,
          meta: { approval: row.id, reason: 'not an approver' },
        });
        respond({
          response_type: 'ephemeral',
          replace_original: false,
          text: 'You are not on the list of people who can decide Vouchwell approvals for this workspace.',
        });
        return {};
      }

      // Messages posted before the rename carry proofwire_* buttons. Anything
      // that isn't an approve button is a denial, so the old one must count too.
      const approved = action.action_id === 'vouchwell_approve' || action.action_id === 'proofwire_approve';
      const res = this._decideApproval(row.org_id, row.id, {
        approved,
        by,
        byKind: 'slack',
        note: approved ? 'approved in Slack' : 'denied in Slack',
        via: 'slack',
      });
      if (res.outcome === 'decided') respond(decidedMessage(row, res.status, by));
      else if (res.outcome === 'already') respond(decidedMessage(row, res.row.status, res.row.decided_by, true));
      else if (res.outcome === 'expired') respond(decidedMessage(row, 'expired', ''));
      return {};
    });

    // ── outside witnesses ───────────────────────────────────────────────
    //
    // The hub signs its own checkpoints, which on its own proves little: an
    // operator can sign two histories. An organisation names witnesses it
    // trusts, each with a credential that witness issued it, and every
    // checkpoint of its logs is then sent to each for co-signing. Per
    // organisation because a witness keeps one position per customer and log
    // name: two organisations sharing a credential, both with a log called
    // "payments", would look to the witness like one log with two histories.

    r.get('/v1/integrations/witnesses', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const found = this.store.integration(ctx.principal.orgId, 'witnesses');
      return {
        witnesses: (found?.config.witnesses ?? []).map((/** @type {any} */ w) => ({
          name: w.name, url: w.url, kid: w.kid ?? null, publicKey: w.publicKey ?? null,
        })),
      };
    });

    r.put('/v1/integrations/witnesses', async (ctx) => {
      requireScope(ctx.principal, 'admin');
      return this._saveWitnesses(ctx, ctx.body?.witnesses);
    });

    r.delete('/v1/integrations/witnesses', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const removed = this.store.deleteIntegration(ctx.principal.orgId, 'witnesses');
      if (removed) {
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'integration.witnesses.removed',
          subject: 'witnesses',
        });
      }
      return { removed };
    });

    // ── integrations: event streaming ───────────────────────────────────
    r.get('/v1/integrations/streams', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return { destinations: this.streams.status(ctx.principal.orgId) };
    });


    r.put('/v1/integrations/streams', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const input = ctx.body?.destinations;
      if (!Array.isArray(input)) throw new StoreError(400, 'bad_destinations', 'body must be { destinations: [...] }');
      return this._saveStreams(ctx, input);
    });

    /** Add or replace one destination, leaving the others as they are. */
    r.put('/v1/integrations/streams/:name', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const name = ctx.params.name;
      const others = this.streams.destinations(ctx.principal.orgId).filter((d) => d.name !== name);
      return this._saveStreams(ctx, [...others, { ...(ctx.body ?? {}), name }]);
    });

    r.delete('/v1/integrations/streams/:name', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const all = this.streams.destinations(ctx.principal.orgId);
      if (!all.some((d) => d.name === ctx.params.name)) {
        throw new StoreError(404, 'no_such_destination', `no destination named "${ctx.params.name}"`);
      }
      return this._saveStreams(ctx, all.filter((d) => d.name !== ctx.params.name));
    });

    r.delete('/v1/integrations/streams', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const removed = this.streams.remove(ctx.principal.orgId);
      if (removed) {
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'integration.streams.removed',
          subject: 'streams',
        });
      }
      return { removed };
    });

    /** One event to each destination, so an admin sees it arrive before relying on it. */
    r.post('/v1/integrations/streams/test', async (ctx) => {
      requireScope(ctx.principal, 'admin');
      if (this.streams.destinations(ctx.principal.orgId).length === 0) {
        throw new StoreError(404, 'not_configured', 'no event-stream destinations for this organization');
      }
      return { results: await this.streams.test(ctx.principal.orgId) };
    });

    /** Send what is pending now, without waiting out a retry. */
    r.post('/v1/integrations/streams/flush', async (ctx) => {
      requireScope(ctx.principal, 'admin');
      return { destinations: await this.streams.flush(ctx.principal.orgId) };
    });

    // ── admin ───────────────────────────────────────────────────────────
    r.get('/v1/keys', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return { keys: this.auth.keys(ctx.principal.orgId) };
    });

    r.post('/v1/keys', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const { name, scopes, log } = ctx.body ?? {};
      if (!name || !Array.isArray(scopes)) {
        throw new StoreError(400, 'missing_fields', 'name and scopes are required');
      }
      // A key carries no more than whoever made it: otherwise an admin could
      // mint the scopes their role leaves out.
      const beyond = scopes.filter((s) => !ctx.principal.scopes.includes(String(s)));
      if (beyond.length) {
        throw new StoreError(403, 'insufficient_scope', `you cannot give a key scopes you do not hold: ${beyond.join(', ')}`);
      }
      const pinned = log ? this._log(ctx.principal, String(log)).id : undefined;
      const key = this.auth.createKey({
        orgId: ctx.principal.orgId,
        name: String(name),
        scopes,
        logId: pinned,
        createdBy: ctx.principal.label,
        expiresAt: ctx.body?.expiresAt,
      });
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'key.create',
        subject: key.id,
        meta: { name, scopes, log: pinned ?? null },
      });
      return { ...key, warning: 'the token is shown once and is not recoverable' };
    });

    r.delete('/v1/keys/:id', (ctx) => {
      requireScope(ctx.principal, 'admin');
      this.auth.revokeKey(ctx.principal.orgId, ctx.params.id);
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'key.revoke',
        subject: ctx.params.id,
      });
      return { id: ctx.params.id, revoked: true };
    });

    /**
     * Invite someone. Returns the link rather than sending it: mail delivery
     * is an integration, and a hub that silently depends on SMTP being right
     * fails in a way nobody sees until an invitation never arrives.
     */
    r.post('/v1/invites', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return this._invite(ctx, String(ctx.body?.email ?? '').trim(), String(ctx.body?.role ?? ''));
    });

    /**
     * Ask for a password reset.
     *
     * Always answers the same way, whether or not the address exists. A
     * different response for an unknown address turns this endpoint into an
     * account enumeration oracle.
     */
    r.post('/v1/auth/reset', (ctx) => {
      const email = String(ctx.body?.email ?? '');
      const user = email ? this.auth.userByEmail(email) : null;

      // Same answer whether or not a link was issued: a refusal for want of a
      // public URL must not become a way to tell which addresses exist.
      if (user && this._issueReset(ctx, user)) {
        const orgs = this.auth.orgsFor(user.id);
        for (const org of orgs) {
          this.store.recordEvent({
            orgId: org.id,
            actor: user.email,
            actorKind: 'user',
            action: 'password.reset-requested',
            subject: user.email,
          });
        }
      }

      return { ok: true, note: 'if that address has an account, a reset link has been issued' };
    });

    /**
     * Consume an invite or reset token. Sets a password; or, for an
     * invitation to someone who already has an account, checks theirs.
     */
    r.post('/v1/auth/redeem', (ctx) => {
      const { token, password } = ctx.body ?? {};
      if (!token) throw new StoreError(400, 'missing_token', 'token is required');

      const { user, cookies } = this._redeem(ctx, String(token), String(password ?? ''));
      ctx.res.setHeader('set-cookie', cookies);
      return { ok: true, email: user.email };
    });

    r.get('/v1/members', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return {
        members: this.auth.members(ctx.principal.orgId),
        // People with accounts elsewhere on the hub, who join when they accept.
        invited: this.tokens.openInvites(ctx.principal.orgId),
        roles: ROLES,
      };
    });

    r.delete('/v1/members/:id', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return this._removeMember(ctx, ctx.params.id, 'api');
    });

    r.post('/v1/members', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const { email, role, password } = ctx.body ?? {};
      if (!email || !role) throw new StoreError(400, 'missing_fields', 'email and role are required');
      // Never a password chosen here. Accounts are shared across the hub's
      // organisations, so an admin who could set one could create
      // someone@other-company.com with a password they know, and be signed in
      // as that person the moment the other company invited them. A person
      // sets their own password, through an invite link.
      if (password !== undefined) {
        throw new StoreError(400, 'use_invite', 'a password cannot be set for someone else; invite them (POST /v1/invites) and they choose their own');
      }
      if (!ROLES.includes(String(role))) {
        throw new StoreError(400, 'bad_role', `role must be one of ${ROLES.join(', ')}`);
      }
      const existing = this.auth.userByEmail(String(email));
      this._assertMayGrant(ctx.principal, String(role), existing?.id);
      if (role !== 'owner') this._assertNotLastOwner(ctx.principal.orgId, existing?.id);
      // An account made through another organisation proves nothing about who
      // holds it: that organisation's admin was handed the link that set its
      // password. An invitation reaches the person themselves.
      if (existing && !this.auth.membership(ctx.principal.orgId, existing.id) && this.tokens.claimed(existing.id, ctx.principal.orgId)) {
        throw new StoreError(409, 'use_invite', 'this address already has an account on this hub; invite them (POST /v1/invites) and they join by accepting');
      }
      const user = existing ?? this.auth.createUser({ email: String(email) });
      this.auth.addMember(ctx.principal.orgId, user.id, String(role));
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'member.add',
        subject: user.email,
        meta: { role },
      });
      return { id: user.id, email: user.email, role };
    });

    r.get('/v1/events', (ctx) => {
      requireScope(ctx.principal, 'admin');
      return {
        events: this.store.events(ctx.principal.orgId, clampLimit(ctx.query.get('limit'), 100, 500)),
        integrity: this.store.auditEvents(ctx.principal.orgId),
      };
    });

    r.get('/v1/usage', (ctx) => {
      requireScope(ctx.principal, 'logs:read');
      return {
        daily: this.db
          .prepare('SELECT day, receipts, denials FROM usage_daily WHERE org_id = ? ORDER BY day DESC LIMIT 90')
          .all(ctx.principal.orgId),
        logs: this.store.logs(ctx.principal.orgId).length,
      };
    });

    // ── single sign-on (OpenID Connect) ─────────────────────────────────
    r.get('/v1/integrations/oidc', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const found = this.store.integration(ctx.principal.orgId, 'oidc');
      const redirectUri = `${this._publicUrl(ctx)}/sso/callback`;
      if (!found) return { configured: false, redirectUri };
      const c = found.config;
      return {
        configured: true,
        issuer: c.issuer,
        clientId: c.clientId,
        // Whether a secret is set, never what it is.
        clientSecret: c.clientSecret ? 'set' : 'none (public client)',
        domains: c.domains,
        autoProvision: c.autoProvision,
        requireSso: c.requireSso,
        redirectUri,
        signInUrl: `${this._publicUrl(ctx)}/sso/${this.store.org(ctx.principal.orgId)?.slug}`,
        updatedAt: found.updatedAt,
      };
    });

    r.put('/v1/integrations/oidc', async (ctx) => {
      // The provider vouches for who is who: whoever picks it can sign in as
      // any member, the owners included. Only owners hold this scope.
      requireScope(ctx.principal, 'sso:write');
      const b = ctx.body ?? {};
      const issuer = String(b.issuer ?? '');
      const clientId = String(b.clientId ?? '');
      if (!clientId) throw new StoreError(400, 'bad_client_id', 'clientId is required');
      const domains = Array.isArray(b.domains) ? b.domains.map((d) => String(d).toLowerCase().replace(/^@/, '')) : [];
      if (domains.some((d) => !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d))) {
        throw new StoreError(400, 'bad_domain', 'domains must be email domains like acme.com');
      }
      const autoProvision = b.autoProvision == null ? null : String(b.autoProvision);
      // Signing in must never be the way someone becomes an owner.
      if (autoProvision !== null && (!ROLES.includes(autoProvision) || autoProvision === 'owner')) {
        throw new StoreError(400, 'bad_role', `autoProvision must be one of ${ROLES.filter((x) => x !== 'owner').join(', ')}, or null`);
      }
      if (autoProvision !== null && domains.length === 0) {
        throw new StoreError(400, 'domains_required', 'automatic provisioning needs a domain list, or anyone the provider knows could join');
      }
      // Proves the issuer is real, reachable, and names itself, before it is
      // saved; and refuses one on a private address unless this hub allows it.
      try {
        await discover(issuer, { allowPrivate: this.config.oidcAllowPrivate });
      } catch (err) {
        throw new StoreError(400, 'bad_issuer', `could not use ${issuer || 'that issuer'}: ${/** @type {Error} */ (err).message}`);
      }

      const config = {
        issuer,
        clientId,
        clientSecret: b.clientSecret ? String(b.clientSecret) : null,
        domains,
        autoProvision,
        requireSso: b.requireSso === true,
      };
      this.store.setIntegration(ctx.principal.orgId, 'oidc', config);
      this._oidcCache.delete(issuer);
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'integration.oidc.set',
        subject: issuer,
        meta: { clientId, domains, autoProvision, requireSso: config.requireSso },
      });
      return {
        configured: true,
        redirectUri: `${this._publicUrl(ctx)}/sso/callback`,
        signInUrl: `${this._publicUrl(ctx)}/sso/${this.store.org(ctx.principal.orgId)?.slug}`,
        ...(config.requireSso && ctx.principal.kind === 'user' && ctx.principal.user?.via !== `sso:${ctx.principal.orgId}`
          ? { warning: 'SSO is now required: this session will lose access to the organization. Sign in again through SSO.' }
          : {}),
      };
    });

    r.delete('/v1/integrations/oidc', (ctx) => {
      requireScope(ctx.principal, 'admin');
      const removed = this.store.deleteIntegration(ctx.principal.orgId, 'oidc');
      if (removed) {
        this.store.recordEvent({
          orgId: ctx.principal.orgId,
          actor: ctx.principal.label,
          actorKind: ctx.principal.kind,
          action: 'integration.oidc.removed',
          subject: 'oidc',
        });
      }
      return { configured: false, removed };
    });

    // The sign-in page's "Sign in with SSO" form lands here.
    r.get('/sso', (ctx) => {
      const org = String(ctx.query.get('org') ?? '').trim().toLowerCase();
      return { __redirect: org ? `/sso/${encodeURIComponent(org)}` : '/login' };
    });

    // Registered before /sso/:org, which would otherwise match it.
    r.get('/sso/callback', async (ctx) => this._ssoCallback(ctx));

    r.get('/sso/:org', async (ctx) => {
      const org = this.store.orgBySlug(ctx.params.org);
      const sso = org ? this.store.integration(org.id, 'oidc') : null;
      if (!org || !sso) return { __redirect: '/login?e=sso' };

      let meta;
      try {
        ({ meta } = await this._oidcProvider(sso.config));
      } catch (err) {
        console.error(JSON.stringify({ level: 'warn', event: 'sso.provider_unreachable', org: org.id, message: /** @type {Error} */ (err).message }));
        return { __redirect: '/login?e=sso' };
      }

      // Old, abandoned sign-ins are swept as new ones start.
      this.db.prepare('DELETE FROM sso_states WHERE created_at < ?').run(new Date(Date.now() - 600_000).toISOString());
      const state = randomBytes(32).toString('base64url');
      const nonce = randomBytes(32).toString('base64url');
      const { verifier, challenge } = pkce();
      this.db
        .prepare('INSERT INTO sso_states(id, org_id, nonce, verifier, created_at) VALUES(?, ?, ?, ?, ?)')
        .run(state, org.id, nonce, verifier, now());

      const auth = new URL(meta.authorization_endpoint);
      auth.searchParams.set('response_type', 'code');
      auth.searchParams.set('client_id', sso.config.clientId);
      auth.searchParams.set('redirect_uri', `${this._publicUrl(ctx)}/sso/callback`);
      auth.searchParams.set('scope', 'openid email profile');
      auth.searchParams.set('state', state);
      auth.searchParams.set('nonce', nonce);
      auth.searchParams.set('code_challenge', challenge);
      auth.searchParams.set('code_challenge_method', 'S256');

      // A page, not a redirect: the console's CSP (form-action 'self') would
      // block a cross-origin redirect at the end of a form submission, which
      // is how the sign-in form gets here. The cookie ties the callback to
      // this browser, so someone else's half-finished sign-in can't be
      // completed in yours.
      const href = esc(auth.toString());
      return {
        __html: `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="0;url=${href}"><title>Signing in · Vouchwell</title></head>
<body style="font:15px system-ui,sans-serif;margin:40px">
<p>Taking you to your organization's sign-in page…</p>
<p><a href="${href}">Continue</a></p></body></html>`,
        status: 200,
        headers: { 'set-cookie': cookie('pw_sso', state, { maxAge: 600 }) },
      };
    });

    // ── console ─────────────────────────────────────────────────────────
    for (const page of [
      '/', '/logs/:log', '/approvals', '/policies', '/settings', '/settings/integrations', '/events',
      '/login', '/forgot', '/accept', '/reset',
    ]) {
      r.get(page, (ctx) => renderConsole(this, ctx, page));
    }

    // Both flows post here. The page decides its own wording; the handler is
    // the same, because setting a password from a capability is one operation.
    for (const route of ['/accept', '/reset']) {
      r.post(route, (ctx) => {
        const token = String(ctx.body?.token ?? '');
        const password = String(ctx.body?.password ?? '');
        const confirm = String(ctx.body?.confirm ?? '');

        // Joining with an existing account checks a password; there is
        // nothing to type twice.
        const row = this.tokens.peek(token);
        if (!(row && this.tokens.mode(row) === 'join') && password !== confirm) {
          return { __redirect: `${route}?token=${encodeURIComponent(token)}&e=mismatch` };
        }
        try {
          const { cookies } = this._redeem(ctx, token, password, 'console');
          return { __redirect: '/', cookies };
        } catch (err) {
          const code = err instanceof StoreError ? err.code : 'invalid_token';
          return { __redirect: `${route}?token=${encodeURIComponent(token)}&e=${code}` };
        }
      });
    }

    r.post('/forgot', (ctx) => {
      const email = String(ctx.body?.email ?? '');
      const user = email ? this.auth.userByEmail(email) : null;
      if (user) this._issueReset(ctx, user);
      // Same page either way: the response must not reveal whether the
      // address is registered.
      return { __redirect: '/forgot?sent=1' };
    });

    r.post('/login', (ctx) => {
      const attempt = this._checkLogin(ctx, ctx.body?.email, ctx.body?.password);
      if (attempt.throttled) return { __redirect: '/login?e=2' };
      const user = attempt.user;
      if (!user) return { __redirect: '/login?e=1' };
      const session = this.auth.createSession(user.id);
      this.db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id);
      const orgs = this.auth.orgsFor(user.id);
      return {
        __redirect: '/',
        cookies: [
          cookie('pw_session', session.token, { maxAge: 14 * 86400 }),
          ...(orgs[0] ? [cookie('pw_org', orgs[0].id, { maxAge: 14 * 86400 })] : []),
        ],
      };
    });

    r.post('/logout', (ctx) => {
      const cookies = parseCookies(ctx.req.headers.cookie);
      if (cookies.get('pw_session')) this.auth.revokeSession(cookies.get('pw_session'));
      return {
        __redirect: '/login',
        cookies: [cookie('pw_session', '', { maxAge: 0 }), cookie('pw_org', '', { maxAge: 0 })],
      };
    });

    r.post('/approvals/:id/decide', (ctx) => {
      requireScope(ctx.principal, 'approvals:write');
      const res = this._decideApproval(ctx.principal.orgId, ctx.params.id, {
        approved: String(ctx.body?.approved ?? '') === '1',
        by: ctx.principal.label,
        byKind: ctx.principal.kind,
        note: '',
        via: 'console',
      });
      if (res.outcome === 'missing') throw new StoreError(404, 'no_such_approval', 'no such approval request');
      return { __redirect: '/approvals' };
    });

    r.post('/settings/keys/:id/revoke', (ctx) => {
      requireScope(ctx.principal, 'admin');
      this.auth.revokeKey(ctx.principal.orgId, ctx.params.id);
      this.store.recordEvent({
        orgId: ctx.principal.orgId,
        actor: ctx.principal.label,
        actorKind: ctx.principal.kind,
        action: 'key.revoke',
        subject: ctx.params.id,
        meta: { via: 'console' },
      });
      return { __redirect: '/settings' };
    });

    // ── console: members ────────────────────────────────────────────────
    /** @param {string} path @param {(ctx: import('./http.js').Ctx) => string | import('./console.js').Extra} fn */
    const memberAction = (path, fn) => r.post(path, (ctx) => {
      requireScope(ctx.principal, 'admin');
      try {
        const out = fn(ctx);
        if (typeof out === 'string') return { __redirect: `/settings?done=${encodeURIComponent(out)}` };
        return renderConsole(this, ctx, '/settings', out);
      } catch (err) {
        if (!(err instanceof StoreError)) throw err;
        const page = renderConsole(this, ctx, '/settings', { flash: { kind: 'bad', text: err.message } });
        return { ...page, status: err.status };
      }
    });
    memberAction('/settings/members/invite', (ctx) => {
      const res = this._invite(ctx, String(ctx.body?.email ?? '').trim(), String(ctx.body?.role ?? ''));
      return res.link ? { invite: { email: res.email, link: res.link, expiresAt: res.expiresAt } } : 'role-set';
    });
    memberAction('/settings/members/:id/remove', (ctx) => {
      const res = this._removeMember(ctx, ctx.params.id, 'console');
      if (res.keysTheyMade.length === 0) return 'member-removed';
      return {
        flash: {
          kind: 'ok',
          text: `${res.email} removed. API keys they made still work: ${res.keysTheyMade.map((k) => k.name).join(', ')}. Revoke any that should not.`,
        },
      };
    });

    // ── console: integrations ───────────────────────────────────────────
    //
    // The same checks as the API (they call the same methods). A refusal is
    // shown on the page rather than answered as JSON, and what was done is
    // named by a fixed code in the redirect, so nothing a request sent is
    // reflected into the page.
    /**
     * @param {string} path
     * @param {(ctx: import('./http.js').Ctx) => Promise<string | import('./console.js').Extra> | string | import('./console.js').Extra} fn
     *   A done code to redirect with, or something to show once on the page.
     */
    const integrationAction = (path, fn) => r.post(path, async (ctx) => {
      requireScope(ctx.principal, 'admin');
      try {
        const out = await fn(ctx);
        if (typeof out === 'string') return { __redirect: `/settings/integrations?done=${encodeURIComponent(out)}` };
        return renderConsole(this, ctx, '/settings/integrations', out);
      } catch (err) {
        if (!(err instanceof StoreError)) throw err;
        const page = renderConsole(this, ctx, '/settings/integrations', { flash: { kind: 'bad', text: err.message } });
        return { ...page, status: err.status };
      }
    });
    const form = (/** @type {import('./http.js').Ctx} */ ctx, /** @type {string} */ k) => {
      const v = ctx.body?.[k];
      return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
    };

    integrationAction('/settings/integrations/witnesses/add', async (ctx) => {
      const name = form(ctx, 'name') ?? '';
      const current = this.store.integration(ctx.principal.orgId, 'witnesses')?.config.witnesses ?? [];
      // The others go back without tokens: the hub keeps each for its URL.
      await this._saveWitnesses(ctx, [
        ...current.filter((/** @type {any} */ w) => w.name !== name).map((/** @type {any} */ w) => ({ name: w.name, url: w.url })),
        { name, url: form(ctx, 'url') ?? '', token: form(ctx, 'token') ?? '' },
      ]);
      await this._witnessLatest(ctx.principal.orgId);
      return 'witness-added';
    });
    integrationAction('/settings/integrations/witnesses/:name/remove', async (ctx) => {
      const orgId = ctx.principal.orgId;
      const current = this.store.integration(orgId, 'witnesses')?.config.witnesses ?? [];
      const rest = current.filter((/** @type {any} */ w) => w.name !== ctx.params.name);
      if (rest.length === current.length) throw new StoreError(404, 'no_such_witness', `no witness named "${ctx.params.name}"`);
      if (rest.length) {
        await this._saveWitnesses(ctx, rest.map((/** @type {any} */ w) => ({ name: w.name, url: w.url })));
      } else {
        this.store.deleteIntegration(orgId, 'witnesses');
        this.store.recordEvent({
          orgId, actor: ctx.principal.label, actorKind: ctx.principal.kind,
          action: 'integration.witnesses.removed', subject: 'witnesses',
        });
      }
      this._witnessStatus.delete(`${orgId}:${ctx.params.name}`);
      return 'witness-removed';
    });
    integrationAction('/settings/integrations/witnesses/send', async (ctx) => {
      await this._witnessLatest(ctx.principal.orgId);
      return 'witnesses-sent';
    });

    integrationAction('/settings/integrations/streams/add', (ctx) => {
      const orgId = ctx.principal.orgId;
      const name = form(ctx, 'name') ?? '';
      /** @type {any} */
      const dest = {
        name,
        type: form(ctx, 'type') ?? '',
        receipts: form(ctx, 'receipts') ?? 'all',
        audit: ctx.body?.audit === '1',
        backfill: ctx.body?.backfill === '1',
      };
      for (const k of ['url', 'token', 'secret']) if (form(ctx, k)) dest[k] = form(ctx, k);
      const header = form(ctx, 'header');
      if (header) {
        const eq = header.indexOf('=');
        if (eq < 1) throw new StoreError(400, 'bad_headers', 'a header is written name=value');
        dest.headers = { [header.slice(0, eq).trim()]: header.slice(eq + 1).trim() };
      }
      const others = this.streams.destinations(orgId).filter((d) => d.name !== name);
      const res = this._saveStreams(ctx, [...others, dest]);
      const secret = res.secrets?.[name];
      if (secret) return { flash: { kind: 'ok', text: DONE_ADDED }, secret: { name, secret } };
      return 'stream-added';
    });
    integrationAction('/settings/integrations/streams/:name/remove', (ctx) => {
      const all = this.streams.destinations(ctx.principal.orgId);
      if (!all.some((d) => d.name === ctx.params.name)) {
        throw new StoreError(404, 'no_such_destination', `no destination named "${ctx.params.name}"`);
      }
      this._saveStreams(ctx, all.filter((d) => d.name !== ctx.params.name));
      return 'stream-removed';
    });
    integrationAction('/settings/integrations/streams/test', async (ctx) => ({
      results: await this.streams.test(ctx.principal.orgId),
    }));
    integrationAction('/settings/integrations/streams/flush', async (ctx) => {
      await this.streams.flush(ctx.principal.orgId);
      return 'streams-flushed';
    });
    integrationAction('/settings/integrations/slack/test', async (ctx) => {
      const found = this.store.integration(ctx.principal.orgId, 'slack');
      if (!found) throw new StoreError(404, 'not_configured', 'Slack is not connected for this organization');
      const res = await this._postToSlack(found.config.webhookUrl, {
        text: 'Vouchwell is connected. Escalated agent actions for this organization will appear here, with Approve and Deny buttons.',
      });
      if (!res.ok) throw new StoreError(502, 'slack_error', `Slack answered: ${res.error}`);
      return 'slack-tested';
    });
  }

  /**
   * Checkpoint a log in the background, and send it to be witnessed.
   *
   * A checkpoint is an optimisation of detection, not a precondition for
   * storing receipts, and with an external signer it is a network call. So
   * nothing waits for one, and nothing fails over one.
   *
   * @param {string} orgId
   * @param {{ id: string, slug: string }} log
   * @returns {Promise<void>}
   */
  _checkpointSoon(orgId, log) {
    if (this._checkpointing.has(log.id)) return Promise.resolve();
    this._checkpointing.add(log.id);
    const task = this.store.checkpoint(orgId, log.id, this.hubSigner)
      .then((cp) => { this._witnessOutside(orgId, log.id, cp); })
      .catch((err) => {
        console.error(
          JSON.stringify({ level: 'warn', event: 'checkpoint.failed', log: log.slug, message: err.message }),
        );
      })
      .finally(() => {
        this._checkpointing.delete(log.id);
        this._background.delete(task);
      });
    this._background.add(task);
    return task;
  }

  /**
   * Checkpoint every log that has grown since its last one. Run on a
   * schedule: `checkpointEvery` alone leaves the newest receipts of a log
   * that receives a handful a day uncovered for months, and what no signed
   * root covers can be removed without contradicting anything.
   */
  async checkpointStale() {
    if (this.config.witnessOnly) return;
    for (const org of this.db.prepare('SELECT id FROM orgs').all()) {
      for (const log of this.store.logs(String(org.id))) {
        if (this._closed) return;
        if (log.size > this.store.checkpointedSize(log.id)) await this._checkpointSoon(String(org.id), log);
      }
    }
  }

  /**
   * A log's audit for the console, reused for a minute while the log has not
   * changed. Auditing checks every signature ever stored, so doing it on
   * each view let anyone with a console login hold the hub's one thread by
   * reloading a page. The API's `/audit` always does it afresh.
   *
   * @param {string} orgId
   * @param {any} log
   * @returns {Promise<{ ok: boolean, size: number, root: string, issues: any[], at: number }>}
   */
  _recentAudit(orgId, log) {
    const cached = this._audits.get(log.id);
    if (cached && cached.head === log.head && Date.now() - cached.started < 60_000) return cached.result;
    const started = Date.now();
    const result = this.store.auditAsync(orgId, log.id).then((r2) => ({ ...r2, at: started }));
    this._audits.set(log.id, { head: log.head, started, result });
    result.catch(() => this._audits.delete(log.id));
    return result;
  }

  /**
   * Send the latest checkpoint of each of an organisation's logs to its
   * outside witnesses, and wait for them to answer.
   *
   * @param {string} orgId
   */
  async _witnessLatest(orgId) {
    /** @type {Promise<void>[]} */
    const tasks = [];
    for (const log of this.store.logs(orgId)) {
      const [cp] = this.store.checkpoints(orgId, log.id, 1);
      if (cp) tasks.push(...this._witnessOutside(orgId, log.id, cp));
    }
    await Promise.allSettled(tasks);
  }

  /**
   * Decide a pending approval: the one path the API, the console and Slack
   * all take, so they can't drift apart in what they check or record.
   *
   * The update itself is conditional on the request still being pending and
   * unexpired, so two people clicking at once can't both decide it: exactly
   * one update lands, and the other caller is told who got there first.
   *
   * @param {string} orgId
   * @param {string} id
   * @param {{ approved: boolean, by: string, byKind: string, note: string, via: string }} d
   * @returns {{ outcome: 'decided' | 'already' | 'expired' | 'missing', status?: string, row?: any }}
   */
  _decideApproval(orgId, id, d) {
    const read = () => this.db.prepare('SELECT * FROM approvals WHERE org_id = ? AND id = ?').get(orgId, id);
    const row = read();
    if (!row) return { outcome: 'missing' };

    const status = d.approved ? 'approved' : 'denied';
    const at = now();
    const changed = this.db
      .prepare(
        `UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, note = ?
         WHERE id = ? AND status = 'pending' AND expires_at > ?`,
      )
      .run(status, at, d.by, d.note, id, at).changes;

    if (!changed) {
      const current = read();
      return current.status === 'pending' ? { outcome: 'expired', row: current } : { outcome: 'already', row: current };
    }

    this.store.recordEvent({
      orgId,
      actor: d.by,
      actorKind: d.byKind,
      action: `approval.${status}`,
      subject: row.target,
      meta: { approval: id, note: d.note, via: d.via },
    });
    this.approvalBus.emit(id);
    return { outcome: 'decided', status, row: read() };
  }

  /**
   * Post a new approval request to the organisation's Slack channel, if it
   * has one. Never awaited by the request that created the approval: an agent
   * escalating must not wait on, or fail because of, Slack.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {Parameters<typeof approvalMessage>[0]} approval
   */
  _notifySlack(ctx, approval) {
    const slack = this.store.integration(ctx.principal.orgId, 'slack');
    if (!slack) return;
    const message = approvalMessage(approval, `${this._publicUrl(ctx)}/approvals`);
    this._postToSlack(slack.config.webhookUrl, message).then((res) => {
      if (!res.ok) {
        console.error(
          JSON.stringify({ level: 'warn', event: 'slack.notify_failed', approval: approval.id, error: res.error }),
        );
      }
    });
  }

  /**
   * @param {string} url  Already checked against `slackHosts`.
   * @param {object} message
   * @returns {Promise<{ ok: boolean, error?: string }>}
   */
  async _postToSlack(url, message) {
    if (slackUrlProblem(url, this.config.slackHosts)) return { ok: false, error: 'URL not allowed' };
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(message),
        // A webhook URL is never a place to follow a redirect to.
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) return { ok: true };
      return { ok: false, error: `HTTP ${res.status} ${(await res.text()).slice(0, 100)}` };
    } catch (err) {
      return { ok: false, error: /** @type {Error} */ (err).message };
    }
  }

  /**
   * The provider's endpoints and signing keys, cached for an hour. Keys are
   * re-fetched early when a token names one we don't have: that is what a
   * provider's key rotation looks like from here.
   *
   * @param {{ issuer: string }} config
   * @param {boolean} [refreshKeys]
   */
  async _oidcProvider(config, refreshKeys = false) {
    const opts = { allowPrivate: this.config.oidcAllowPrivate };
    const cached = this._oidcCache.get(config.issuer);
    if (cached && !refreshKeys && Date.now() - cached.at < 3_600_000) return cached;
    const meta = cached && Date.now() - cached.at < 3_600_000 ? cached.meta : await discover(config.issuer, opts);
    const { status, json } = await fetchJson(meta.jwks_uri, opts);
    if (status !== 200 || !Array.isArray(json?.keys)) throw new Error(`the provider's keys (jwks_uri) returned HTTP ${status}`);
    const entry = { meta, jwks: json, at: Date.now() };
    this._oidcCache.set(config.issuer, entry);
    return entry;
  }

  /**
   * Finish a sign-in: check the state against this browser, trade the code
   * for an ID token, verify it, and decide who this is.
   *
   * Every refusal goes back to the sign-in page with one of two messages, and
   * the reason goes to the organisation's audit trail, where its admins can
   * see it and the person signing in can't probe with it.
   *
   * @param {import('./http.js').Ctx} ctx
   */
  async _ssoCallback(ctx) {
    const stateId = String(ctx.query.get('state') ?? '');
    const bound = parseCookies(ctx.req.headers.cookie).get('pw_sso');
    const clearState = cookie('pw_sso', '', { maxAge: 0 });

    // Single use: taken out of the table whatever happens next.
    const state = stateId ? this.db.prepare('SELECT * FROM sso_states WHERE id = ?').get(stateId) : null;
    if (state) this.db.prepare('DELETE FROM sso_states WHERE id = ?').run(stateId);
    if (!state || bound !== stateId || Date.parse(state.created_at) < Date.now() - 600_000) {
      return { __redirect: '/login?e=sso', cookies: [clearState] };
    }

    const org = this.store.org(state.org_id);
    const sso = this.store.integration(state.org_id, 'oidc');
    const refuse = (/** @type {string} */ reason, /** @type {string} */ who = '', denied = false) => {
      this.store.recordEvent({
        orgId: state.org_id,
        actor: who || 'sso',
        actorKind: 'sso',
        action: 'auth.sso.refused',
        subject: who || 'unknown',
        meta: { reason },
      });
      return { __redirect: denied ? '/login?e=sso_denied' : '/login?e=sso', cookies: [clearState] };
    };
    if (!org || !sso) return refuse('SSO is no longer configured');
    if (ctx.query.get('error')) return refuse(`the provider returned ${String(ctx.query.get('error')).slice(0, 60)}`);
    const code = String(ctx.query.get('code') ?? '');
    if (!code) return refuse('no authorization code');
    const c = sso.config;

    let claims;
    try {
      let provider = await this._oidcProvider(c);
      const redirectUri = `${this._publicUrl(ctx)}/sso/callback`;
      /** @type {Record<string, string>} */
      const form = { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: state.verifier };
      /** @type {Record<string, string>} */
      const headers = {};
      const methods = provider.meta.token_endpoint_auth_methods_supported;
      if (!c.clientSecret) {
        form.client_id = c.clientId;
      } else if (methods && !methods.includes('client_secret_basic') && methods.includes('client_secret_post')) {
        form.client_id = c.clientId;
        form.client_secret = c.clientSecret;
      } else {
        // RFC 6749 2.3.1: each part form-encoded, then joined and base64'd.
        const enc = (/** @type {string} */ s) => encodeURIComponent(s).replace(/%20/g, '+');
        headers.authorization = `Basic ${Buffer.from(`${enc(c.clientId)}:${enc(c.clientSecret)}`).toString('base64')}`;
      }
      const token = await fetchJson(provider.meta.token_endpoint, { allowPrivate: this.config.oidcAllowPrivate, form, headers });
      if (token.status !== 200 || typeof token.json?.id_token !== 'string') {
        return refuse(`the token endpoint answered HTTP ${token.status}${token.json?.error ? ` (${String(token.json.error).slice(0, 60)})` : ''}`);
      }
      const expect = { issuer: c.issuer, clientId: c.clientId, nonce: state.nonce };
      try {
        claims = verifyIdToken(token.json.id_token, { ...expect, jwks: provider.jwks });
      } catch (err) {
        if (!/no signing key/.test(/** @type {Error} */ (err).message)) throw err;
        provider = await this._oidcProvider(c, true);
        claims = verifyIdToken(token.json.id_token, { ...expect, jwks: provider.jwks });
      }
    } catch (err) {
      return refuse(`sign-in could not be verified: ${/** @type {Error} */ (err).message}`);
    }

    const email = String(claims.email ?? '').trim().toLowerCase();
    if (!email || !email.includes('@')) return refuse('the provider sent no email address', claims.sub);
    if (claims.email_verified === false) return refuse('the provider says this email is not verified', email, true);
    if (c.domains.length && !c.domains.includes(email.split('@')[1])) return refuse('email domain not allowed', email, true);

    // Who is this? The provider's subject first: an email address can be
    // reassigned, a subject can't.
    const identity = this.db
      .prepare('SELECT user_id FROM sso_identities WHERE org_id = ? AND issuer = ? AND subject = ?')
      .get(org.id, c.issuer, claims.sub);
    let user = identity ? this.db.prepare('SELECT * FROM users WHERE id = ?').get(identity.user_id) : null;
    if (!user) {
      user = this.auth.userByEmail(email);
      // An account that exists but is not in this organization belongs to
      // someone else's organization: this provider does not get to speak for
      // it. Its owner joins by invitation instead.
      if (user && !this.auth.orgsFor(user.id).some((o) => o.id === org.id)) {
        return refuse('this email already has an account; ask for an invitation', email, true);
      }
      if (user) {
        const other = this.db
          .prepare('SELECT subject FROM sso_identities WHERE org_id = ? AND issuer = ? AND user_id = ?')
          .get(org.id, c.issuer, user.id);
        if (other) return refuse('this email belongs to a different identity at the provider', email, true);
      }
    }

    const member = user && this.auth.orgsFor(user.id).some((o) => o.id === org.id);
    if (!member) {
      if (!c.autoProvision) return refuse('not a member of this organization', email, true);
      if (!user) user = this.auth.createUser({ email, name: String(claims.name ?? '').slice(0, 100) || undefined });
      this.auth.addMember(org.id, user.id, c.autoProvision);
      this.store.recordEvent({
        orgId: org.id,
        actor: email,
        actorKind: 'sso',
        action: 'auth.sso.provisioned',
        subject: email,
        meta: { role: c.autoProvision },
      });
    }
    this.db
      .prepare(
        `INSERT INTO sso_identities(org_id, issuer, subject, user_id, created_at, last_login_at) VALUES(?, ?, ?, ?, ?, ?)
         ON CONFLICT(org_id, issuer, subject) DO UPDATE SET last_login_at = excluded.last_login_at`,
      )
      .run(org.id, c.issuer, claims.sub, user.id, now(), now());

    const session = this.auth.createSession(user.id, 1, `sso:${org.id}`);
    this.db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id);
    this.store.recordEvent({
      orgId: org.id,
      actor: email,
      actorKind: 'sso',
      action: 'auth.sso.login',
      subject: email,
      meta: { issuer: c.issuer },
    });
    return {
      __redirect: '/',
      cookies: [
        clearState,
        cookie('pw_session', session.token, { maxAge: 86400 }),
        cookie('pw_org', org.id, { maxAge: 86400 }),
      ],
    };
  }

  /**
   * Block until an approval is decided, or the deadline passes.
   *
   * Event-driven with a timer as a backstop: the event fires when a human
   * clicks, and the timer covers a decision made by another process against
   * the same database.
   *
   * @param {string} id
   * @param {number} ms
   * @param {() => any} read
   */
  _awaitDecision(id, ms, read) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearInterval(poll);
        clearTimeout(timer);
        this.approvalBus.off(id, onDecided);
        resolve(read());
      };
      const onDecided = () => finish();

      this.approvalBus.once(id, onDecided);
      const poll = setInterval(() => {
        const row = read();
        if (row && row.status !== 'pending') finish();
      }, 1000);
      const timer = setTimeout(finish, ms);
    });
  }

  /**
   * Check and save an organisation's event-stream destinations: the API and
   * the console both come through here.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {unknown[]} input  The whole list, as the admin wants it.
   */
  _saveStreams(ctx, input) {
    const orgId = ctx.principal.orgId;
    const { destinations, generated } = parseDestinations(input, this.streams.destinations(orgId), {
      allowPrivate: Boolean(this.config.egressAllowPrivate),
    });
    const backfill = new Set(
      input.filter((d) => /** @type {any} */ (d)?.backfill === true).map((d) => String(/** @type {any} */ (d).name)),
    );
    this.streams.save(orgId, destinations, backfill);
    this.store.recordEvent({
      orgId,
      actor: ctx.principal.label,
      actorKind: ctx.principal.kind,
      action: 'integration.streams.set',
      subject: 'streams',
      meta: { destinations: destinations.map((d) => ({ name: d.name, type: d.type, host: new URL(d.url).host })) },
    });
    return {
      destinations: destinations.map(describeDestination),
      // A webhook secret made here is shown this once, like an API key.
      ...(Object.keys(generated).length ? { secrets: generated } : {}),
    };
  }

  /**
   * Check and save an organisation's outside witnesses: the API and the
   * console both come through here. Each is reached before it is saved.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {unknown} list
   */
  async _saveWitnesses(ctx, list) {
    if (!Array.isArray(list) || list.length > 5) {
      throw new StoreError(400, 'bad_witnesses', 'body must be { witnesses: [{ name, url, token }] }, at most 5');
    }
    const previous = this.store.integration(ctx.principal.orgId, 'witnesses')?.config.witnesses ?? [];
    const names = new Set();
    const checked = [];
    for (const w of list) {
      const name = String(w?.name ?? '');
      if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(name) || names.has(name)) {
        throw new StoreError(400, 'bad_witness_name', `witness names must be unique, lowercase letters, digits and dashes: "${name}"`);
      }
      names.add(name);
      const url = trimSlashes(String(w?.url ?? ''));
      const problem = destinationProblem(url, { allowPrivate: this.config.egressAllowPrivate });
      if (problem) throw new StoreError(400, 'bad_witness_url', `${name}: url ${problem}`);
      // Left out, the stored token stays, but only for the same name at the
      // same URL: a token is write-only, and must not be sendable to a new
      // address by anyone who can edit this list.
      const kept = previous.find((/** @type {any} */ p) => p.name === name && p.url === url)?.token;
      const token = w?.token === undefined ? String(kept ?? '') : String(w.token);
      if (!token || token.length > 512 || /[\r\n]/.test(token)) {
        throw new StoreError(400, 'bad_witness_token', `${name}: a token is required`);
      }
      // Reach it now, so a typo is refused here and not discovered as a
      // silent failure on every later checkpoint. The key it names is used
      // only to label its signatures in bundles; auditors pin keys they
      // obtained elsewhere.
      let key;
      try {
        const res = await guardedRequest(`${url}/v1/witness/key`, {
          allowPrivate: this.config.egressAllowPrivate, headers: { accept: 'application/json' },
        });
        key = res.status === 200 ? identityFromPublicKey(String(res.json?.publicKey ?? '')) : null;
      } catch {
        key = null;
      }
      if (!key) throw new StoreError(422, 'witness_unreachable', `${name}: no witness answered at ${url}/v1/witness/key`);
      checked.push({ name, url, token, kid: key.kid, publicKey: key.publicKey });
    }

    this.store.setIntegration(ctx.principal.orgId, 'witnesses', { witnesses: checked });
    for (const w of checked) this.store.rememberWitnessKey(ctx.principal.orgId, w);
    this.store.recordEvent({
      orgId: ctx.principal.orgId,
      actor: ctx.principal.label,
      actorKind: ctx.principal.kind,
      action: 'integration.witnesses.set',
      subject: 'witnesses',
      meta: { witnesses: checked.map((w) => ({ name: w.name, host: new URL(w.url).host, kid: w.kid })) },
    });
    return { witnesses: checked.map((w) => ({ name: w.name, url: w.url, kid: w.kid, publicKey: w.publicKey })) };
  }

  /**
   * Bring the witness's positions up to what its journal says it signed.
   *
   * After a restore the database is behind: the journal, which backups don't
   * touch, holds every signature since. Each log it has a later position for
   * moves forward to it (with the key it was bound to then), recorded as
   * `witness.caught_up` in that organisation's audit trail. A journal and
   * database that disagree at the same size put the log on hold. Then the
   * journal is rewritten from the database, one line per log, which also
   * seeds a journal enabled on a witness that already had positions.
   */
  _catchUpWitness() {
    if (!this.witnessJournal) return;
    const kid = this.witnessSigner.kid;
    const memory = this.witnessJournal.read();
    for (const mem of memory.values()) {
      const j = mem.position;
      if (!j || j.witness !== kid) continue;
      const orgId = j.log.slice(0, j.log.indexOf(':'));
      const logName = j.log.slice(j.log.indexOf(':') + 1);
      if (!this.store.org(orgId)) continue; // an organisation since removed
      const db = this.store.witnessPosition(kid, j.log);
      if (!db || db.size < j.size) {
        transact(this.db, () => {
          this.store.setWitnessPosition(kid, j.log, j.size, j.root);
          const b = mem.binding;
          const bound = this.store.witnessBinding(kid, j.log);
          if (b && (!bound || bound.kid !== b.logKid)) {
            this.store.bindWitnessLogKey({
              witnessKid: kid, positionKey: j.log, kid: b.logKid, publicKey: b.logPublicKey,
              by: b.by === 'operator' ? 'operator' : 'first-use',
            });
          }
          this.store.recordEvent({
            orgId, actor: 'witness-journal', actorKind: 'system', action: 'witness.caught_up', subject: logName,
            meta: { from: db?.size ?? null, to: j.size, root: j.root },
          });
        });
        console.error(JSON.stringify({ level: 'warn', event: 'witness.caught_up', log: j.log, from: db?.size ?? null, to: j.size }));
      } else if (db.size === j.size && db.root !== j.root) {
        this.store.holdWitnessLog(kid, j.log, 'journal_conflict');
        this.store.recordEvent({
          orgId, actor: 'witness-journal', actorKind: 'system', action: 'witness.held', subject: logName,
          meta: { reason: 'journal_conflict', size: j.size, journalRoot: j.root, databaseRoot: db.root },
        });
        console.error(JSON.stringify({ level: 'error', event: 'witness.journal_conflict', log: j.log, size: j.size }));
      }
    }

    // The database is now at least as far along as the journal: make the
    // journal say exactly that, keeping any other witness key's entries.
    /** @type {Map<string, import('./witness-journal.js').LogMemory>} */
    const next = new Map([...memory].filter(([, m]) => m.position && m.position.witness !== kid));
    const rows = this.db.prepare('SELECT * FROM witness_state WHERE witness_kid = ?').all(kid);
    for (const row of rows) {
      const bound = this.store.witnessBinding(kid, String(row.log_id));
      if (!bound) continue; // bound on its next co-signing; nothing to remember yet
      next.set(`${kid} ${row.log_id}`, {
        position: {
          t: 'sign', witness: kid, log: String(row.log_id), size: Number(row.size), root: String(row.root),
          logKid: bound.kid, logPublicKey: bound.public_key, at: String(row.updated_at),
        },
        binding: { logKid: bound.kid, logPublicKey: bound.public_key, by: bound.bound_by },
      });
    }
    this.witnessJournal.compact(next);
  }

  /**
   * Send a checkpoint to each of the organisation's outside witnesses, in the
   * background. Never throws and never delays the caller: a witness that is
   * down costs a missing signature, not an ingest.
   *
   * @param {string} orgId
   * @param {string} logId
   * @param {import('@vouchwell/core').Checkpoint} cp
   * @returns {Promise<void>[]}  One per witness, for a caller that wants to wait.
   */
  _witnessOutside(orgId, logId, cp) {
    /** @type {Promise<void>[]} */
    const tasks = [];
    if (this.config.witnessOnly) return tasks;
    const configured = this.store.integration(orgId, 'witnesses')?.config.witnesses ?? [];
    for (const w of configured) {
      const status = this._witnessStatus.get(`${orgId}:${w.name}`) ?? {};
      this._witnessStatus.set(`${orgId}:${w.name}`, status);
      const key = `${orgId}:${logId}:${w.name}`;
      const q = this._witnessQueues.get(key) ?? { chain: Promise.resolve(), size: 0 };
      this._witnessQueues.set(key, q);
      const task = q.chain.then(async () => {
        // A later checkpoint may already have been signed; an earlier one
        // would only be refused as the log shrinking.
        if (cp.body.size <= q.size) return;
        try {
          const res = await witnessCheckpoint({
            url: w.url,
            token: w.token,
            checkpoint: cp,
            tree: this.store.tree(logId),
            logPublicKey: this.hubSigner.publicKey,
            request: async (method, url, headers, body) => {
              const r2 = await guardedRequest(url, {
                method, headers, body, allowPrivate: this.config.egressAllowPrivate, timeoutMs: 15_000,
              });
              return { status: r2.status, json: r2.json };
            },
          });
          this.store.rememberWitnessKey(orgId, { name: w.name, url: w.url, ...res.witness });
          this.store.addWitnessSignature(orgId, logId, cp.body.size, res.signature);
          q.size = cp.body.size;
          status.lastOkAt = now();
          status.lastSize = cp.body.size;
          status.lastError = undefined;
          status.alarming = false;
        } catch (err) {
          const e = /** @type {any} */ (err);
          status.lastError = `${cp.body.log}: ${e.message}`;
          status.lastErrorAt = now();
          status.alarming = Boolean(e.alarming);
          console.error(JSON.stringify({
            level: e.alarming ? 'error' : 'warn', event: 'witness.failed', witness: w.name, code: e.code, message: e.message,
          }));
          // A witness saying two histories disagree is evidence, and goes in
          // the organisation's own tamper-evident trail, not just a log line.
          if (e.alarming) {
            this.store.recordEvent({
              orgId, actor: `witness:${w.name}`, actorKind: 'system', action: 'witness.refused',
              subject: cp.body.log, meta: { code: e.code, size: cp.body.size, message: e.message },
            });
          }
        }
      });
      q.chain = task;
      this._background.add(task);
      task.finally(() => this._background.delete(task));
      tasks.push(task);
    }
    return tasks;
  }

  /**
   * The base URL to put in an invitation or reset link.
   *
   * Configured first, because behind a proxy the Host header is whatever the
   * proxy passes through and a link built from it can point somewhere useless.
   *
   * @param {import('./http.js').Ctx} ctx
   * @returns {string}
   */
  _publicUrl(ctx) {
    if (this.config.publicUrl) return trimSlashes(this.config.publicUrl);
    const host = ctx.req.headers.host ?? `localhost:${this.config.port}`;
    return `http${process.env.VOUCHWELL_INSECURE_COOKIES === '1' ? '' : 's'}://${host}`;
  }

  /**
   * The base for a password-reset link, or null when there is no trustworthy one.
   *
   * Anyone can ask for a reset, and without a configured public URL the base
   * comes from the request's `Host` header, which the requester chooses. A
   * request naming the victim's address and the attacker's host would mail
   * the victim a genuine reset token pointing at the attacker's server. So
   * outside of this machine, a reset link is only ever built from
   * `VOUCHWELL_PUBLIC_URL`.
   *
   * @param {{ req: import('node:http').IncomingMessage }} ctx
   * @returns {string | null}
   */
  _resetLinkBase(ctx) {
    if (this.config.publicUrl) return trimSlashes(this.config.publicUrl);
    if (isLoopbackHost(ctx.req.headers.host)) return this._publicUrl(ctx);
    console.error(
      JSON.stringify({
        level: 'warn',
        event: 'reset.no_public_url',
        message: 'password reset refused: set VOUCHWELL_PUBLIC_URL so reset links cannot be pointed at another host',
      }),
    );
    return null;
  }

  /**
   * Issue and deliver a password reset for `user`, if a safe link can be built.
   *
   * @param {{ req: import('node:http').IncomingMessage }} ctx
   * @param {{ id: string, email: string }} user
   * @returns {boolean}
   */
  _issueReset(ctx, user) {
    const base = this._resetLinkBase(ctx);
    if (!base) return false;
    const issued = this.tokens.issue({ kind: 'reset', userId: user.id });
    const link = `${base}/reset?token=${encodeURIComponent(issued.token)}`;
    this._deliver({ kind: 'reset', email: user.email, link, expiresAt: issued.expiresAt });
    return true;
  }

  /**
   * Hand a link to whatever actually sends mail.
   *
   * Deliberately a webhook rather than built-in SMTP: every organisation
   * already has a way to send transactional mail, and a hub that ships its own
   * is one more thing to configure, monitor, and get onto an allowlist. A
   * delivery failure is logged and never fails the request — the link is
   * returned to the caller either way, so an admin is never stuck.
   *
   * @param {{ kind: string, email: string, link: string, expiresAt: string }} payload
   */
  _deliver(payload) {
    const url = process.env.VOUCHWELL_NOTIFY_URL;
    if (!url) return;

    fetch(url, {
      // Credentials go to this address only: a redirect could carry them elsewhere.
      redirect: 'error',
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(process.env.VOUCHWELL_NOTIFY_TOKEN
          ? { authorization: `Bearer ${process.env.VOUCHWELL_NOTIFY_TOKEN}` }
          : {}),
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10_000),
    }).catch((err) => {
      console.error(
        JSON.stringify({ level: 'warn', event: 'notify.failed', kind: payload.kind, message: err.message }),
      );
    });
  }

  /**
   * Check a sign-in attempt, for both the API and the console form.
   *
   * Two things an attacker learns from a naive version, both closed here:
   *
   *   - Which emails exist. An unknown address used to return before scrypt
   *     ran, ~50ms faster than a known one; now every attempt pays for one
   *     scrypt, known user or not.
   *   - Unlimited guesses. The per-address limiter is useless against a
   *     botnet, so failures are also counted per account. A throttled account
   *     is refused *before* the password is checked, so even the right
   *     password does not get in until the window passes, and the same
   *     refusal is given for addresses that do not exist.
   *
   * @param {import('./http.js').Ctx} ctx
   * @param {unknown} email
   * @param {unknown} password
   * @returns {{ user: any, throttled: number }}
   */
  _checkLogin(ctx, email, password) {
    const address = String(email ?? '').trim();
    const key = `login:${address.toLowerCase()}`;
    const gate = this.limiters.account.peek(key);
    if (!gate.ok) {
      // To the operator's log, not the tenant audit chain: an attempt on an
      // address belongs to no organisation until it succeeds.
      console.error(
        JSON.stringify({
          level: 'warn',
          event: 'auth.login_throttled',
          email: address.slice(0, 200),
          from: clientAddress(ctx.req, this.config.trustProxy),
        }),
      );
      return { user: null, throttled: gate.retryAfter };
    }
    const user = address ? this.auth.userByEmail(address) : null;
    const ok = verifyPasswordSafe(String(password ?? ''), user?.password_hash ?? null) && Boolean(password);
    if (ok) return { user, throttled: 0 };
    this.limiters.account.take(key);
    return { user: null, throttled: 0 };
  }

  /**
   * Whether a state-changing request originated from this hub's own pages.
   *
   * `Sec-Fetch-Site` comes first: every current browser sets it, page script
   * can't, and it says directly whether the request came from this origin
   * (`same-site`, a sibling subdomain, is not enough). Without it, `Origin`
   * is set by the browser on every POST and cannot be forged by page script,
   * and `Referer` is the fallback for the handful of cases that omit Origin.
   * `Origin: null` is no evidence either way: a browser sends it when a
   * referrer policy withholds the origin. A request carrying none of these is
   * refused rather than trusted: for a cookie-authenticated write, absence of
   * evidence is not evidence of innocence.
   *
   * @param {import('node:http').IncomingMessage} req
   * @returns {boolean}
   */
  _sameOrigin(req) {
    const host = req.headers.host;
    if (!host) return false;

    const site = req.headers['sec-fetch-site'];
    if (typeof site === 'string') return site === 'same-origin';

    const origin = req.headers.origin && req.headers.origin !== 'null' ? req.headers.origin : undefined;
    const stated = origin ?? req.headers.referer;
    if (typeof stated !== 'string' || stated === '') return false;

    try {
      return new URL(stated).host === host;
    } catch {
      return false;
    }
  }

  // ── request pipeline ──────────────────────────────────────────────────

  /**
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async handle(req, res) {
    const requestId = newRequestId();
    res.setHeader('x-request-id', requestId);
    res.setHeader('x-content-type-options', 'nosniff');
    // Not no-referrer: under that, browsers send `Origin: null` on the
    // console's own form posts, and the cross-site check refuses them. With
    // same-origin, this hub sees its own origin and no other site sees
    // anything, which is what keeps invite and reset tokens in URLs private.
    res.setHeader('referrer-policy', 'same-origin');
    // Suppressed alongside Secure cookies, because a local HTTP development
    // hub that pins the browser to HTTPS for a year is a foot-gun.
    if (process.env.VOUCHWELL_INSECURE_COOKIES !== '1') {
      res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
    }

    const started = Date.now();
    let status = 500;
    /** @type {URL | undefined} */
    let url;

    try {
      // Never from the Host header: the requester writes it, and a malformed
      // one ("a b") made this throw outside any handler and took the process
      // down. Nothing here reads the URL's host; links come from _publicUrl.
      url = new URL(req.url ?? '/', 'http://hub.invalid');
      // HEAD is GET without the body, which Node leaves off by itself. Load
      // balancers and uptime checks probe with it.
      const matched = this.router.match(req.method === 'HEAD' ? 'GET' : req.method ?? 'GET', url.pathname);
      if (!matched) {
        throw new StoreError(404, 'not_found', `no route for ${req.method} ${url.pathname}`);
      }

      const principal = this._principal(req, url);

      // Cross-site request forgery.
      //
      // Only cookie-authenticated requests are exposed: a browser will never
      // attach an Authorization header to a cross-site request, so the API is
      // structurally immune and the console is not. SameSite=Lax already
      // withholds the cookie on a cross-site POST in current browsers, but
      // that is one mechanism in one layer, and "the browser will protect us"
      // is not a control an auditor can inspect. An explicit origin check is.
      if (
        principal?.kind === 'user' &&
        !['GET', 'HEAD', 'OPTIONS'].includes(req.method ?? 'GET') &&
        !this._sameOrigin(req)
      ) {
        throw new StoreError(
          403,
          'cross_origin',
          'this request did not come from the console; state-changing requests must be same-origin',
        );
      }

      // Rate limit by credential where we have one, by address otherwise. A
      // per-address limit alone would throttle every agent behind one NAT
      // together; a per-key limit alone would let unauthenticated floods past.
      const isIngest = url.pathname.endsWith('/receipts') && req.method === 'POST';
      const isAuth =
        url.pathname.startsWith('/v1/auth/') || url.pathname === '/login' || url.pathname === '/forgot' ||
        url.pathname.startsWith('/sso');
      const limiter = isIngest ? this.limiters.ingest : isAuth ? this.limiters.auth : this.limiters.api;
      const bucketKey = principal
        ? `${principal.kind}:${principal.id}`
        : `ip:${clientAddress(req, this.config.trustProxy)}`;

      const allowed = limiter.take(bucketKey);
      if (!allowed.ok) {
        res.setHeader('retry-after', String(allowed.retryAfter));
        throw new StoreError(
          429,
          'rate_limited',
          `too many requests; retry in ${allowed.retryAfter}s`,
        );
      }

      const { body, raw } =
        req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH'
          ? await readBody(req, this.config.maxBodyBytes)
          : { body: null, raw: null };

      /** @type {import('./http.js').Ctx} */
      const ctx = {
        req, res, url,
        params: matched.params,
        query: url.searchParams,
        body,
        rawBody: raw,
        principal,
        requestId,
        store: this.store,
        auth: this.auth,
        config: this.config,
        hub: this,
      };

      const out = await matched.handler(ctx);
      if (res.writableEnded) return;

      if (out && typeof out === 'object' && out.__redirect !== undefined) {
        status = 303;
        redirect(res, out.__redirect, out.cookies);
      } else if (out && typeof out === 'object' && out.__html !== undefined) {
        status = out.status ?? 200;
        sendHtml(res, status, out.__html, out.headers ?? {});
      } else {
        status = 200;
        sendJson(res, status, out ?? { ok: true });
      }
    } catch (err) {
      const { status: s, body, internal } = errorResponse(err, requestId);
      status = s;
      if (internal) {
        console.error(
          JSON.stringify({
            level: 'error', requestId, path: url?.pathname,
            message: internal.message, stack: internal.stack,
          }),
        );
      }
      if (!res.writableEnded) sendJson(res, status, body);
    } finally {
      if (process.env.VOUCHWELL_ACCESS_LOG !== 'off') {
        console.log(
          JSON.stringify({
            level: status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info',
            requestId,
            method: req.method,
            path: url?.pathname,
            status,
            ms: Date.now() - started,
          }),
        );
      }
    }
  }

  /**
   * @param {number} [port]
   * @returns {Promise<{ url: string, server: import('node:http').Server }>}
   */
  listen(port = this.config.port) {
    // handle() answers every error itself; this is the last guard, so that a
    // request can never become an unhandled rejection, which ends the process.
    this.server = http.createServer((req, res) => {
      this.handle(req, res).catch((err) => {
        console.error(JSON.stringify({ level: 'error', event: 'request.unhandled', message: String(err?.message ?? err) }));
        if (!res.headersSent) res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
        if (!res.writableEnded) res.end('{"error":{"code":"internal_error"}}');
      });
    });
    return new Promise((resolve, reject) => {
      this.server.on('error', reject);
      this.server.listen(port, this.config.host, () => {
        const addr = /** @type {import('node:net').AddressInfo} */ (this.server.address());
        // Destinations that were behind when the hub stopped catch up now.
        this.streams.resume();
        resolve({ url: `http://${this.config.host}:${addr.port}`, server: this.server });
      });
    });
  }

  async close() {
    // Safe to call twice: shutdown paths overlap (a signal during a restore).
    if (this._closed) return;
    this._closed = true;
    if (this.server) {
      const closed = new Promise((r) => this.server.close(r));
      // Agents long-poll for approvals for up to 55 seconds. Answer them now
      // ("still pending"; they ask again), or a restart waits them out and
      // whatever is stopping this process kills it first, mid-write.
      for (const id of this.approvalBus.eventNames()) this.approvalBus.emit(id);
      const stragglers = setTimeout(() => this.server.closeAllConnections(), 5000);
      await closed;
      clearTimeout(stragglers);
    }
    await this.streams.close();
    await Promise.allSettled([...this._background]);
    this.db.close();
  }
}

// ── helpers ─────────────────────────────────────────────────────────────

/**
 * Drop trailing slashes from a URL. A loop rather than a `/+$` regex, which
 * backtracks quadratically on a long run of slashes followed by anything else.
 *
 * @param {string} s
 * @returns {string}
 */
function trimSlashes(s) {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}

/**
 * A user with no password set (invited but never activated) must not be able
 * to sign in with an empty one.
 *
 * @param {string} password
 * @param {string|null} hash
 */
function verifyPasswordSafe(password, hash) {
  if (!hash) {
    // Same cost as a real check, so the response time does not say whether
    // the account exists or has a password yet.
    dummyPasswordHash ??= hashPassword(randomBytes(32).toString('hex'));
    verifyPassword(password, dummyPasswordHash);
    return false;
  }
  return verifyPassword(password, hash);
}

/**
 * A hash no password matches in practice; only its cost matters. Made on
 * first use rather than at import, so a hub that never serves a sign-in (a
 * witness node) never pays for it.
 *
 * @type {string | undefined}
 */
let dummyPasswordHash;

/**
 * A page size from a query string: a default when absent or not a number,
 * otherwise clamped to [1, max]. SQLite reads a negative LIMIT as "no limit".
 *
 * @param {string | null} raw
 * @param {number} fallback
 * @param {number} max
 */
function clampLimit(raw, fallback, max) {
  const n = raw === null ? fallback : Math.trunc(Number(raw));
  return Number.isFinite(n) ? Math.min(Math.max(n, 1), max) : fallback;
}

/** Arguments larger than this are shown to an approver in part, and said to be. */
const INBOX_PARAMS_MAX = 64 * 1024;

/**
 * An escalated call's arguments, bounded: one enormous request must not make
 * the page everyone approves from unusable. What is left out is stated, so
 * nobody approves a part believing it is the whole.
 *
 * @param {unknown} params
 */
function fitForInbox(params) {
  const text = canonicalize(params);
  if (text.length <= INBOX_PARAMS_MAX) return params;
  return {
    'NOT SHOWN IN FULL': `these arguments are ${text.length} characters; only the first 8192 are below`,
    start: text.slice(0, 8192),
  };
}

/**
 * Whether a `Host` header names this machine.
 *
 * @param {string | undefined} host
 */
function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  let name;
  try {
    name = new URL(`http://${host}`).hostname;
  } catch {
    return false;
  }
  return name === 'localhost' || name === '[::1]' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(name);
}

/**
 * @param {string} name
 * @param {string} value
 * @param {{ maxAge: number }} opts
 */
function cookie(name, value, opts) {
  return (
    `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${opts.maxAge}` +
    (process.env.VOUCHWELL_INSECURE_COOKIES === '1' ? '' : '; Secure')
  );
}

/** @param {object} log */
function publicLog(log) {
  return {
    id: log.id,
    slug: log.slug,
    canonical: log.canonical,
    name: log.name,
    kid: log.kid,
    publicKey: log.public_key,
    size: log.size,
    head: log.head,
    root: log.root,
    createdAt: log.created_at,
    lastSeenAt: log.last_seen_at,
    archivedAt: log.archived_at,
  };
}

/** @param {object} row */
function publicApproval(row) {
  return {
    id: row.id,
    log: row.log_slug ?? row.log_id,
    target: row.target,
    params: JSON.parse(row.params),
    reason: row.reason,
    rules: JSON.parse(row.rules),
    principal: row.principal,
    agent: row.agent,
    session: row.session,
    status: row.status,
    requestedAt: row.requested_at,
    expiresAt: row.expires_at,
    decidedAt: row.decided_at,
    decidedBy: row.decided_by,
    note: row.note,
  };
}

/**
 * @param {object|null} obj
 * @param {string[]} keys
 */
function pick(obj, keys) {
  /** @type {Record<string, unknown>} */
  const out = {};
  if (!obj) return out;
  for (const k of keys) out[k] = obj[k];
  return out;
}

export { SCOPES, ROLES };
