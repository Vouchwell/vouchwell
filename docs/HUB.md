# Running the Vouchwell hub

The hub is the multi-tenant half of Vouchwell: a transparency log your whole
organisation writes to, a policy registry your agents read from, an approvals
inbox your people work out of, and a witness service that makes any of it worth
believing.

---

## The trust model, first

Everything else follows from one property:

> **The hub cannot forge a receipt, because it never holds a signing key.**

Agents sign locally with keys that never leave the machine. The hub verifies
every receipt on arrival and stores what it can verify. That leaves it able to
do exactly three dishonest things, and each has a defence:

| What a malicious hub could try | What stops it |
| --- | --- |
| Alter a receipt | The signature fails. Ingest rejects it; so does any later audit. |
| Drop or reorder receipts | The chain breaks at the next entry, and consistency proofs against a published checkpoint expose the gap. |
| Show two customers two histories | Witness countersignatures. A witness signs only roots signed by the key it bound the log to, that extend the last one it saw, and refuses two roots at one size. |

The corollary matters as much: **the hub is optional.** An agent whose hub is
unreachable keeps running and keeps recording locally, and ships the backlog
when the hub returns. An audit service that could halt production would be
removed from production after its first outage.

An agent *started* during an outage enforces the policy it last fetched, kept in
its log's folder (`hub-policy.json`), or else its local policy file. With
neither, `vw proxy` does not start: running with no policy because a network call
failed is the one thing worse than waiting. `--no-remote` runs without the hub.

---

## Quick start

```bash
docker compose up -d
docker compose exec hub node packages/server/src/bin.js bootstrap
```

That runs on your machine over plain HTTP, for trying it out. **For a real
server** with a domain, automatic HTTPS and a hardened setup, use `deploy/`:
[`docs/DEPLOY.md`](DEPLOY.md) walks through it end to end.

> **Built and driven for real:** CI's `docker` job builds this image, boots it,
> registers a log, signs and pushes receipts, checkpoints, fetches the bundle back
> and verifies it, confirms a bad token is refused, and checks the container
> actually runs read-only and non-root (`scripts/docker-smoke.mjs`). It also caught
> a real bug: a receipt missing an actor field crashed the hub with a raw SQLite
> error instead of a clean 4xx — fixed in `buildReceipt`/`verifyReceipt`. The two-
> container witnessing flow below (`docker compose up -d witness`, `vw remote add
> --name witness`, `vw cosign --remote witness`) was run by hand against both
> containers, through to `vw check --witnesses 1` on the resulting bundle.

`bootstrap` prints an admin password (unless you set `VOUCHWELL_ADMIN_PASSWORD`)
and two API keys, once:

```
  org        acme  org_c8139b3e88ae61b955f1d961
  admin      admin@example.com
  password   kR2mFqXt9

  API keys  (shown once — they are not stored in recoverable form)
  agent      pwk_5f28cece….tZXYRJZMDLgFPpHM…
             receipts:write logs:write logs:read policies:read
  auditor    pwk_72f15eec….2wARtiM9Uq3AwURZ…
             read-only: the credential to hand an outside firm
```

Point an agent at it:

```bash
vw remote add --url https://hub.acme.com --token <agent token>
vw proxy --namespace crm -- npx -y @acme/mcp-crm
```

From that moment the proxy fetches the org's active policy at startup, enforces
it, records every decision locally, and streams the receipts to the hub.

---

## Configuration

Environment only. A config file that anyone who can reach the filesystem can
edit is one more thing to get wrong in a container.

| Variable | Default | Notes |
| --- | --- | --- |
| `VOUCHWELL_PORT` | `8787` | |
| `VOUCHWELL_HOST` | `0.0.0.0` | |
| `VOUCHWELL_DB` | `./data/vouchwell.db` | Put this on a durable volume. |
| `VOUCHWELL_TRUST_PROXY` | `0` | Set to `1` **only** behind a proxy you control. |
| `VOUCHWELL_CHECKPOINT_EVERY` | `500` | New receipts in a log before it is checkpointed. Counted per log. |
| `VOUCHWELL_CHECKPOINT_MINUTES` | `60` | Also checkpoint every log that has grown, this often, so a quiet log's newest receipts do not stay uncovered. `0` disables it. |
| `VOUCHWELL_WITNESS_ONLY` | `0` | Set to `1` to run a witness and nothing else — see [Witnessing](#witnessing). |
| `VOUCHWELL_WITNESS_JOURNAL` | `<db>.witness-journal` | What the witness signed, outside the database, so a restore can't make it forget: see [Backups](#a-witness-must-not-forget-what-it-signed). Put it on another volume. `off` disables it. |
| `VOUCHWELL_EGRESS_ALLOW_PRIVATE` | `0` | Set to `1` to let outside witnesses, [event streams](STREAMING.md) and SSO discovery reach private addresses and plain http. Self-hosted hubs on their own network only; never a hosted one. |
| `VOUCHWELL_SELFCHECK_MINUTES` | `60` | Re-verify every stored log on this interval. |
| `VOUCHWELL_APPROVAL_TTL` | `900` | Seconds before an undecided escalation expires. |
| `VOUCHWELL_ACCESS_LOG` | on | Set `off` to silence per-request JSON logs. |
| `VOUCHWELL_INSECURE_COOKIES` | unset | Drops `Secure` on session cookies and suppresses HSTS. Local development only. |
| `VOUCHWELL_SIGNER` | `local` | `local`, `command`, or `http`. See **Keys** below. |
| `VOUCHWELL_BACKUP_DIR` | unset | Enables scheduled backups. |
| `VOUCHWELL_BACKUP_HOURS` | `6` | |
| `VOUCHWELL_BACKUP_KEEP` | `14` | Snapshots retained before pruning. |
| `VOUCHWELL_NOTIFY_URL` | unset | Webhook for invitation and reset links. |
| `VOUCHWELL_PUBLIC_URL` | unset | Base URL for those links, and for SSO's redirect URI. Set it behind a proxy. Without it, password resets are only issued to requests addressed to this machine (`localhost`, `127.x`, `[::1]`): anyone can request a reset, so its link is never built from a `Host` header the requester chose. |
| `VOUCHWELL_OIDC_ALLOW_PRIVATE` | `0` | `1` lets an SSO provider live on a private address. Only for a self-hosted hub whose provider is on its own network. |
| `VOUCHWELL_RETENTION_SWEEP_MINUTES` | `60` | How often retention runs. `0` disables it. |

A numeric setting that is not a number stops the hub at startup, naming it.

### On `VOUCHWELL_TRUST_PROXY`

`X-Forwarded-For` is a header any client can set. With no proxy in front,
honouring it lets anyone evade the per-address rate limit by inventing an
address. Turn it on only when something you operate is guaranteed to overwrite
it.

Sign-in has a second limit that no header can dodge: failed attempts are
counted per account, whatever address they come from. After ten, the account
accepts one more attempt every 90 seconds, and it refuses even the correct
password until then. The API answers `429 too_many_attempts`; the console says
so on its sign-in page. An address with no account behaves identically, so the
limit reveals nothing about which accounts exist.

---

## Retention

By default the hub keeps every receipt forever. An organisation can choose a
retention period, and the operator of a hosted hub can cap it at what the plan
includes:

```bash
# An admin of the organisation, over the API:
curl -X PUT https://hub.example/v1/settings/retention \
  -H "authorization: Bearer $ADMIN_KEY" -H 'content-type: application/json' \
  -d '{"days": 365}'

# The operator, on the host. The cap exists only here, not in the API:
vouchwell-hub retention acme --cap 365
vouchwell-hub retention acme                  # show
```

The hub applies the shorter of the two, sweeping hourly
(`VOUCHWELL_RETENTION_SWEEP_MINUTES`).

**What pruning does.** A receipt older than the period loses its signed body
and every column that could name a person or a customer: tool, principal,
agent, session, metrics and result. It keeps its sequence number, its hash, its
link to the previous receipt, and four facts that identify nobody: when, what
phase, what kind of action, and the outcome.

A receipt's age is the older of its own timestamp and when the hub received it,
since the agent writes the first. Approval requests past the period are deleted:
each held the same redacted arguments and names as its call's receipt. Who
decided what stays in the audit trail.

**What it doesn't break.** The log's Merkle tree is built from those hashes,
so after pruning:

- the root is unchanged;
- every checkpoint and every witness signature still verifies;
- an inclusion proof for a pruned receipt still works;
- the hub's self-audit still checks the whole chain, including across pruned
  rows, and still catches a tampered one;
- agents keep pushing, and the chain continues.

A pruned receipt answers `410 pruned` with its hash. Bundles leave pruned
receipts out and say so (`partial: true`), and every entry they do carry
still proves inclusion in the full tree.

**What it doesn't touch: your agents' local logs.** They are the
authoritative copy and keep everything. Setting a period under six months
returns a warning, because the EU AI Act asks for logs of high-risk systems to
be kept at least that long (Arts. 19 and 26(6)). If the hub keeps less, keep the
local logs, or `vw report` evidence packs, for the full period.

## Keys

By default the hub generates its own Ed25519 keys and stores them in its
database. That is fine for development and for a self-hosted hub whose operator
accepts the risk knowingly. **It is not what a hosted service should run**, and
the hub says so on every startup.

### Moving keys out

Signing goes through a three-member interface — `{ kid, publicKey, sign(digest) }`
— so every key store is an adapter rather than a rewrite.

```bash
# Anything that reads a digest on stdin and prints a signature.
VOUCHWELL_SIGNER=command
VOUCHWELL_SIGNER_COMMAND=/usr/local/bin/kms-sign
VOUCHWELL_SIGNER_ARGS="--key-id alias/vouchwell-hub"
VOUCHWELL_PUBLIC_KEY=<raw Ed25519 public key, base64url>
```

```bash
# Or a signing sidecar over HTTP.
VOUCHWELL_SIGNER=http
VOUCHWELL_SIGNER_URL=https://signer.internal/sign
VOUCHWELL_SIGNER_TOKEN=<bearer>
VOUCHWELL_PUBLIC_KEY=<raw Ed25519 public key, base64url>
```

Each role can be configured separately with `VOUCHWELL_HUB_SIGNER` and
`VOUCHWELL_WITNESS_SIGNER`. **Put the witness key in different custody** — a
witness whose key sits beside the log's key is not independent of it.

Signatures are accepted as hex, base64 or base64url; an Ed25519 signature is
always 64 bytes, which makes the encodings unambiguous.

### What happens when it is wrong

- **A misconfigured signer disables signing.** It never falls back to a local
  key, because quietly minting one defeats the purpose of moving to a KMS.
- **Startup self-tests** by signing a random digest and verifying it against
  the configured public key. A missing command, a denied grant, the wrong key,
  or an unexpected encoding all surface at boot.
- **A dead signer stops checkpoints, never ingest.** Receipts keep being
  accepted and verified; only the tree-head signature pauses.

### Rotation

Recording a new key for a role retires the old one and keeps it forever, so a
checkpoint signed by a retired key still verifies — otherwise rotating would
silently invalidate the history it was meant to protect.
`/.well-known/vouchwell` publishes every key, retired ones included. Going back
from an external signer to `local` puts the hub's own earlier key back in
service rather than making a new one.

Every signature an external signer returns is checked before it is stored or
sent, so one that goes wrong after startup stops signing instead of leaving bad
checkpoints behind.

---

## Backups

```bash
vouchwell-hub backup ./backups/today.db
vouchwell-hub verify-backup ./backups/today.db
vouchwell-hub restore ./backups/today.db
vouchwell-hub reconcile
```

Set `VOUCHWELL_BACKUP_DIR` and the hub takes them on a schedule with retention.

Backups use `VACUUM INTO`, which reads through SQLite's own MVCC: consistent
without stopping writes, and a single file with none of the WAL sidecars that
make a naive `cp` subtly wrong. Each backup gets a manifest with a SHA-256, and
`verify-backup` re-verifies **every log inside it** — find the bad backup on a
quiet afternoon, not during an incident.

### The thing to understand before you need it

**A restored hub cannot detect its own staleness.**

Restore a snapshot taken at 10 entries onto a hub that had reached 18, and the
result is perfectly self-consistent: 10 entries, a checkpoint covering 10,
everything verifying. The proof that 18 ever existed was in the data the
restore discarded. `reconcile` will report clean — and will tell you that a
clean result here proves internal consistency, not currency.

To an auditor holding the later checkpoint, that gap is **indistinguishable
from deletion**. It has to be: a system where the operator can say "that was a
restore, not a deletion" and be believed has no integrity guarantee at all.

Only a party holding later evidence can see it:

- **the agent**, whose local log is longer. This is the normal path and it
  self-heals — `vw push` notices the shortfall and re-sends the difference,
  idempotently.
- **a witness or auditor** with a later checkpoint:
  `vouchwell-hub reconcile --against checkpoints.json`

So: **after any restore, re-push from every agent.** A restore runbook that
does not end there is incomplete. And this is why the agents' local logs are
never optional — they are the authoritative copy; the hub is a replica.

`reconcile` distinguishes a **recoverable** gap (re-push fixes it) from a
**divergent** one (the stored history contradicts a signed root — no re-push
fixes that, and it should be treated as an incident).

### A witness must not forget what it signed

A restore is worse for a witness than for a log. A witness refuses to sign two
histories of a log because it remembers the last root it signed. Restored to
last Tuesday, it has forgotten everything it signed since, and would co-sign a
fork that branches off after Tuesday: a split view, the one thing it exists to
stop. A test in the suite shows exactly that happening.

So every co-signature is also written to a **witness journal**, a file outside
the database, forced to disk before the signature is returned (if it can't be
written, nothing is signed). Backups copy only the database, so the journal
still holds what was signed after the backup:

- **With the journal**, a restored witness catches up when it starts: each log
  moves forward to the last position it signed, recorded as `witness.caught_up`
  in that organisation's audit trail. This also catches a backup copied into
  place by hand.
- **Without it** (lost with the disk, or switched off), `restore` puts every
  log on hold, and the witness answers `409 witness_restored` for each until
  its operator releases it. Release with evidence: a checkpoint carrying this
  witness's own signature, as late as the customer has. A bundle from
  `vw export` works. The witness verifies its own signature and resumes from
  there:

  ```bash
  vouchwell-hub witness-release acme payments --checkpoint latest.json
  vouchwell-hub witness-release acme --all --no-evidence   # accepting the risk
  ```

The journal defaults to `<database>.witness-journal`. **Put it on a different
volume** (`VOUCHWELL_WITNESS_JOURNAL=/journal/witness.jsonl`) so one lost disk
doesn't take both. The hub prints where it is at startup, and warns when it is
switched off (`VOUCHWELL_WITNESS_JOURNAL=off`).

---

## Credentials

### API keys — machines

Scoped and, for agents, pinned to a single log. A key pinned to `payments`
cannot read or write `support`, which contains a leaked agent credential to the
blast radius of the one runtime that held it.

| Scope | For |
| --- | --- |
| `receipts:write` | An agent runtime pushing receipts |
| `receipts:read` | Auditors, dashboards, CI verification |
| `logs:write` / `logs:read` | Registering logs; reading their state |
| `policies:read` | Agents fetching the active policy at startup |
| `policies:write` | Whoever is allowed to change the rules |
| `approvals:read` / `approvals:write` | The escalation inbox |
| `witness:sign` | A client asking the witness to counter-sign |
| `admin` | Members, keys, org settings |
| `sso:write` | Choosing the single sign-on provider. Owners only: the provider can vouch for any member, owners included |

A key never carries a scope the person or key that made it lacks, so an admin
cannot mint `sso:write`, `witness:sign` or `receipts:write`. Only an owner can
make someone an owner or change an owner's role.

An agent needs `receipts:write logs:write logs:read policies:read`. Nothing more:
with `receipts:write` it can also raise an escalation and see how that one was
decided, but not list anyone else's.
Giving it `receipts:read` lets a compromised agent read back the entire
organisation's history of what other agents did.

### Invitations and resets

```bash
curl -X POST $HUB/v1/invites -H "authorization: Bearer $ADMIN" \
  -d '{"email":"auditor@bigfour.test","role":"auditor"}'
```

An admin can do the same in the console, under **Settings**.

Accounts are shared across a hub's organisations, and the link goes to whoever
asked for it, so what accepting does depends on whose account it is:

- **A new address** gets an account, and accepting sets its password.
- **Someone with an account on this hub** is asked for the password they already
  have, and joins your organisation when they give it. An invitation can never
  change it: if it could, any organisation's admin could invite another's
  owner and sign in as them.
- **Someone already in your organisation** has their role changed, and no link is
  made unless they never finished signing up.

`POST /v1/members` adds an address directly, and refuses one that already has an
account elsewhere: `409 use_invite`.

**When someone leaves**, `DELETE /v1/members/:id`, or **Remove** in the console,
ends their access at once, open sessions included. API keys they made belong to
the organisation and keep working; the answer names them, so you can revoke the
ones that should not. Only an owner can remove an owner, and the last one cannot
be removed or demoted. If your identity provider still vouches for them and
`autoProvision` is on, remove them there too, or they can sign in again.

The link is returned **once** and never stored — only its hash is. Set
`VOUCHWELL_NOTIFY_URL` and it is also POSTed to your own mail service;
delivery is a webhook rather than built-in SMTP so the hub never depends on an
SMTP configuration nobody notices is broken. The link is returned either way,
so an admin is never stuck.

Users reset their own passwords at `/forgot`. Four properties worth knowing:

- Tokens are stored **only as hashes**, so a database leak does not hand over
  working reset links.
- A new token **invalidates any outstanding one** of the same kind, from the
  same organisation.
- Setting a password **revokes every existing session** — a reset exists
  because the account may already be in someone else's hands.
- Requesting a reset answers **identically** whether or not the address exists.

An invited account holds a membership an admin can see, shown as `invited`, but
cannot be signed in to until the invitation is accepted.

### Sessions — people

Console users get scopes from their role, not from a list, because a person's
authority changes when their job does:

| Role | Can |
| --- | --- |
| `owner` | Everything, including minting keys |
| `admin` | Everything except ownership transfer |
| `operator` | Read, and resolve escalations |
| `auditor` | **Read everything, change nothing** |

`auditor` is the role to hand an outside firm. It cannot alter what it is
auditing, which is the point.

---

## Witnessing

A hub signing its own roots proves very little — it can sign two. Independent
witnesses are what close that.

Everything below is for running your own.

```bash
# On the witness's own infrastructure. docker-compose.yml runs it witness-only.
docker compose up -d witness

# Give each customer a key — on the host, not over HTTP. It also prints this
# witness's public key, for the customer and their auditors to pin.
docker compose exec witness node packages/server/src/bin.js witness-key acme

# From the customer's agent machine:
vw remote add --name witness --url https://witness.example.org --token <key>
vw cosign --remote witness
```

**Run a witness witness-only** (`VOUCHWELL_WITNESS_ONLY=1`, which
`docker-compose.yml` already sets). It then answers health, readiness,
`/.well-known/vouchwell`, `/v1/me`, the witness key, the position it last signed
and co-signing — the list is `WITNESS_ONLY_ROUTES` in `app.js` — and 404s
everything else: no console, no log ingest, no key
management over HTTP, and no hub key created at all. A witness is the one
component whose compromise defeats the split-view defence, so it should not
be carrying a whole hub's surface for no reason. `bootstrap` refuses on a
witness-only node; `witness-key` replaces it.

**One customer, one organization.** `witness-key` creates an organization per
customer, and that is load-bearing: a witness binds each log name, per
organization, to the key that signs its first checkpoint (below). Customers
sharing an organization could each bind the other's log name to their own key
first and lock the other out. Running `witness-key` again for the same
customer adds a credential, which is how rotating *that* starts.

The witness enforces three rules and returns a signature only if all hold. First
it checks the checkpoint is well formed (`400 bad_checkpoint`): the rules compare
sizes and roots, and a size of `"5"` is neither equal to 5 nor more or less than it.

1. **Only the log signs for the log.** The first request for a log names the
   key its checkpoints are signed with (`logPublicKey` — `vw cosign` sends it);
   the witness checks the checkpoint is signed by that key and binds the log to
   it. Every later checkpoint must carry a valid `log` signature from the bound
   key. Naming a different key is `409 log_key_mismatch`; a missing or invalid
   signature is `422 bad_log_signature`; a first request naming no key is
   `400 missing_log_key`. This is checked before anything else, so a
   checkpoint the log never signed cannot move or probe what the witness
   remembers.
2. **Never sign two different roots at the same size.** This is the split-view
   refusal, returned as `409 split_view`.
3. **Never sign a larger root without a consistency proof** that it extends the
   last root this witness saw. Returned as `409 not_an_extension`.

A refusal on any of these grounds is not a transient error. It means the
history, or the signer, the witness was shown does not match what it saw
before.

**Rotating a log's key.** A binding changes only on the host, by the witness
operator, never over HTTP — whoever can rebind a log decides whose checkpoints
the witness accepts for it:

```bash
docker compose exec witness node packages/server/src/bin.js \
  witness-rebind <customer> <log> <new public key>
```

Get the new public key from the customer through a channel other than their
witness credential — a stolen credential is exactly what a rebind request
would otherwise be made with. The rebind is recorded in the control-plane
audit trail, and it keeps the recorded position: the new key has to extend the
history the witness already attested to, with a consistency proof, like any
other checkpoint. It cannot start the log over. Switching a hub to a KMS
signer changes its key, so plan the rebind alongside that change.

Positions a witness recorded before it bound keys (anything from 0.2.0) are
bound on their next successful co-signing, under the same first-use rule.

**Witnesses are only as independent as you make them.** Three witnesses on
infrastructure the log operator controls provide one witness's worth of
assurance. They should be run by whoever would be harmed by a split view — the
auditor, the insurer, the counterparty — not by the log's owner.

Auditors then demand the signatures:

```bash
vw check evidence.json --witnesses 2 --witness-keys witnesses.json
```

`witnesses.json` holds the witnesses' public keys **as their operators
published them** — never taken from the bundle. A bundle's own keyring comes
from the party whose honesty is in question, so it cannot vouch for witnesses:
an operator could add any number of fresh keys and "witness" their own
checkpoints. Only signatures from keys you pinned are counted, and asking for
`--witnesses` without pinning any is refused rather than answered by counting
whatever the bundle contains.

`witnesses.json` can be a `{ "kid": "publicKey" }` map or a list of
`{ kid, publicKey }` entries. Vouchwell's own witness keys, once there are any,
are published in that list form at
[`witnesses/keys.json`](../witnesses/keys.json) — append-only, with every
change a commit — and a list entry carrying `revokedAt` is never pinned.

### Having the hub's own checkpoints witnessed

An organisation on a hub can name up to five witnesses. Every checkpoint of
its logs then goes to each of them for co-signing, in the background, and
their signatures appear on the checkpoints and in every bundle:

```bash
# An admin of the organisation. The token is the key that witness issued you.
VOUCHWELL_WITNESS_TOKEN=<key> vw witnesses add notary --url https://witness.example.org
vw witnesses list
vw witnesses remove notary
```

An admin can also do this in the console, under **Settings → Integrations**,
which shows the last checkpoint each witness signed and its last error, and
sends the latest checkpoints on request. A log this hub's own witness is
holding after a restore is listed there with the operator's command; there is
no button to release it, because a hold protects against the log's owner.

The hub checks the witness answers before saving it, never returns a token,
and sends checkpoints to each witness in order. A witness that is down costs
a missing signature, never an ingest. A witness refusing because two
histories disagree (`split_view`, `not_an_extension`, `log_shrank`,
`log_key_mismatch`, or `diverged` below) is recorded in the organisation's
audit trail as `witness.refused`, and is [streamed](STREAMING.md) at error
severity. Witnesses are per organisation because a witness keeps one position
per customer and log name: two organisations sharing a credential, each with
a log called `payments`, would look to the witness like one log with two
histories.

Auditors still pin the witness keys from the witnesses' operators, never from
the hub.

### A local log, automatically

List witness remotes in `vouchwell.config.json` and every `vw proxy` session
ends with each of them signing the new checkpoint, reported on stderr only:

```json
{ "witnesses": ["witness", "auditor"] }
```

`vw cosign` uses the same list, or `--remote a,b`.

### Asking the witness, not guessing

To prove growth, a client needs the size the witness last signed. It asks
(`GET /v1/witness/position/:log`) instead of guessing from its own
checkpoints. A guess is wrong whenever the witness missed a checkpoint, and
the witness then reports a rewritten history that never happened. The answer
also carries the root the witness signed at that size. Clients (`vw cosign`,
`vw proxy`, the hub) check it against their own tree before sending
anything, and a mismatch stops with `diverged`: one of the two histories was
rewritten. A witness older than this endpoint is still supported, falling
back to the latest local checkpoint it signed.

---

## Operating it

### Health

- `GET /health` — the process is up.
- `GET /ready` — the database answers. This is the one to put in a load
  balancer, so a hub with a wedged disk leaves rotation instead of serving
  errors.
- `GET /.well-known/vouchwell` — the hub's and witness's public keys, served
  **without credentials**. A verifier that must authenticate to obtain the key
  it verifies with is not independent.

### Verifying the hub against itself

```bash
docker compose exec hub node packages/server/src/bin.js check
```

Re-derives every log from stored receipts — signatures, chain links, inclusion
proofs, and every checkpoint replayed — and exits non-zero on any failure. The
server also does this on `VOUCHWELL_SELFCHECK_MINUTES` and logs
`selfcheck.failed`. **Alert on that line.**

A hosted log that only ever checks its customers' data and never its own is
asking to be taken at its word.

### Backups

Back up `VOUCHWELL_DB`. SQLite in WAL mode needs the `-wal` and `-shm`
sidecars too, or use `sqlite3 vouchwell.db ".backup out.db"` for a consistent
copy.

A restore from a backup that predates some receipts looks *exactly* like
malicious truncation to any auditor holding a later checkpoint — because from
the evidence alone it is indistinguishable. Agents still hold their local logs,
so re-run `vw push` from each to refill the gap.

### Scaling

One process owns the database. SQLite in WAL mode handles concurrent
readers comfortably, and ingest is a few hundred microseconds of verification
plus one transaction. For more than one hub process, shard by organisation —
each log is one chain, signed by one key, so sharding is natural and needs no
coordination.

Verifying a log checks every signature in it, about a tenth of a millisecond
each. The self-check, `GET /v1/logs/:log/audit` and the console do it in pieces,
so the hub keeps answering agents meanwhile, and the console reuses a result for
up to a minute while a log has not changed.

---

## The API

All endpoints are tenant-scoped by credential. There is deliberately no way to
address a log by id across an organisation boundary.

```
POST   /v1/logs                          register a log (slug, canonical, kid, publicKey)
GET    /v1/logs                          list
GET    /v1/logs/:log                     state: size, head, root
GET    /v1/logs/:log/head                resync point for a reconnecting agent
POST   /v1/logs/:log/receipts            append a verified batch  { receipts, batchId }
GET    /v1/logs/:log/receipts/:seq       one receipt
GET    /v1/receipts                      query across logs  [?denied&target&session&since]
GET    /v1/logs/:log/proof/:seq          inclusion proof
GET    /v1/logs/:log/consistency?from=   consistency proof
GET    /v1/logs/:log/audit               the hub re-verifies its own storage
GET    /v1/logs/:log/unfinished          calls sent but never answered (agent crashed mid-call)
GET    /v1/logs/:log/bundle              evidence bundle for a third party
POST   /v1/logs/:log/checkpoint          sign the current root
GET    /v1/logs/:log/checkpoints

POST   /v1/witness/cosign                counter-sign  { checkpoint, consistencyProof, logPublicKey }
GET    /v1/witness/key
GET    /v1/witness/position/:log         the size and root this witness last signed, for this credential's org

GET    /v1/policies                      versions
GET    /v1/policies/:slug                the active one — what agents fetch
POST   /v1/policies/:slug                publish a new version
POST   /v1/policies/:slug/activate       roll back to a version

POST   /v1/approvals                     raise an escalation  [expiresInSeconds: how long the agent will wait]
GET    /v1/approvals                     the inbox  [?status]
GET    /v1/approvals/:id?wait=30         long-poll for a decision
POST   /v1/approvals/:id/decide          { approved, note }

GET    /v1/integrations/slack            connected? approvers?  (admin)
PUT    /v1/integrations/slack            { webhookUrl, signingSecret, approvers }  (admin)
DELETE /v1/integrations/slack            (admin)
POST   /v1/integrations/slack/test       post a test message  (admin)
POST   /v1/integrations/slack/interactions   Slack's button clicks, signed by Slack

GET    /v1/keys · POST /v1/keys · DELETE /v1/keys/:id
GET    /v1/members · POST /v1/members · DELETE /v1/members/:id
POST   /v1/invites                       { email, role }  (admin)
GET    /v1/events                        the hub's own hash-chained audit trail
GET    /v1/usage
GET    /v1/settings/retention            period, plan cap, pruned so far  (admin)
GET    /v1/integrations/oidc             SSO settings, never the secret  (admin)
PUT    /v1/integrations/oidc             { issuer, clientId, clientSecret, domains, autoProvision, requireSso }  (sso:write: owners)
DELETE /v1/integrations/oidc             (admin)
GET    /sso/:org · /sso/callback         the browser sign-in flow
GET    /v1/integrations/witnesses        outside witnesses, never tokens  (admin)
PUT    /v1/integrations/witnesses        { witnesses: [{ name, url, token }] }; a token left out is kept for the same URL  (admin)
DELETE /v1/integrations/witnesses        (admin)
GET    /v1/integrations/streams          event-stream destinations and delivery state  (admin; see STREAMING.md)
PUT    /v1/integrations/streams[/:name]  the whole list, or one destination  (admin)
DELETE /v1/integrations/streams[/:name]  (admin)
POST   /v1/integrations/streams/test · /flush   (admin)
PUT    /v1/settings/retention            { days | null }  (admin; not above the cap)
```

### Ingest semantics

A batch is accepted whole or rejected whole. Four checks, any failure rejecting
everything:

1. Signature verifies against the key bound to the log at registration.
2. The receipt names the log it is being sent to (the *signed* identifier).
3. Sequence numbers continue from the hub's current size.
4. `prev` equals the hub's current head.

Rejecting the batch rather than its valid prefix is deliberate: a partial accept
leaves the client's head and the hub's silently diverged, and the next batch
fails for a reason unrelated to what actually went wrong.

Pass a `batchId` and retries are idempotent — the hub recognises a resubmission
and returns the original result rather than replaying it.

On `409 sequence_gap` the error carries the sequence to resume from. The
`RemoteSink` handles this automatically.

---

## Hardening checklist

- [ ] TLS terminated in front; `VOUCHWELL_TRUST_PROXY=1` only then
- [ ] `VOUCHWELL_DB` on a durable, backed-up volume
- [ ] Container runs read-only except `/data`, as non-root (the shipped
      compose file does both)
- [ ] Agent keys pinned to one log each, with no `receipts:read`
- [ ] At least one witness run by someone other than you
- [ ] Alerting on `selfcheck.failed` and on `split_view` refusals
- [ ] The hub and witness public keys published somewhere auditors can reach
      independently of the hub
- [ ] Bootstrap admin password rotated

---

## Known limits

Stated plainly, because a security product that hides its edges is selling
confidence rather than evidence.

1. **One key per log.** A chain has one signer. Several processes on one machine
   can write one local log, taking turns; agents on different machines use
   different logs.
2. **Keys are bound to a log for its lifetime.** Rotation means registering a
   new log. A chain signed by two keys over its life is one whose validity
   depends on knowing exactly when the swap happened, which the log cannot
   itself establish.
3. **The default `local` signer still keeps keys in the database.** Set
   `VOUCHWELL_SIGNER` to move them out. Vendor wrapper scripts for AWS/GCP/Azure
   KMS are not written yet — the `command` backend takes any of them.
4. **Timestamps come from the signing host.** A backdated entry is flagged when
   it contradicts its neighbours; a uniformly wrong clock is not detectable
   from the log alone.
5. **SSO is OpenID Connect only** ([`SSO.md`](SSO.md)), one provider per
   organisation, with no SCIM. SAML is not supported.
6. **Slack approvals** ([`SLACK.md`](SLACK.md)) post to one channel per
   organisation, and a request decided in the console keeps its buttons in
   Slack (a click then says who already decided).
7. **Event streams** ([`STREAMING.md`](STREAMING.md)) deliver at least once:
   after a failure a destination can see a batch twice, and should drop
   duplicates by `id`.
8. **`node:sqlite` is still marked experimental** upstream. It is stable in
   practice and the API surface used here is small, but it is worth knowing.
9. **A witness trusts the first key it sees for a log name.** It binds the log
   to that key and holds it to it afterwards, but the first binding itself is
   trust on first use. Each customer having their own organization on the
   witness is what keeps one customer from binding another's log names.
