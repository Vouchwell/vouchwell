# Changelog

All five packages — `vouchwell` and `@vouchwell/{core,proxy,dashboard,server}`,
up to 0.5.0 `proofwire` and `@proof_wire/*` — release together at the same version.

## Unreleased

## 0.9.0 — 2026-12-24

A review of the whole codebase. **Anyone running a hub or a witness for more
than one organisation should upgrade**: in 0.8.5 and earlier, one organisation's
admin could sign in as another's people, and a witness could be made to sign two
histories.

What may need a change on your side:

- A policy with a misspelled or impossible part no longer loads, and the error
  names it. `vw policy test <file>` tries one without putting it in use.
- A flag a command does not take is an error (exit 2), not ignored.
- `vw proxy` with a hub configured does not start when it has no policy at all:
  the hub unreachable, no copy of its policy from an earlier run, no local one.
- An invitation to someone who already has an account asks for their password.
  `POST /v1/invites` returns `link: null` for someone already in the organisation,
  and `POST /v1/members` refuses an account from elsewhere (`409 use_invite`).
- More values count as credentials, so `denySecrets` stops more.
- The hub adds two indexes at its first start (migration 014).

### Security

- **An organisation's admin could take over any account on the same hub.**
  Accounts are shared across organisations, and accepting an invitation set the
  account's password. The link goes to the admin who asked for it, so inviting
  another organisation's owner and opening the link was enough to sign in as
  them everywhere. An invitation now sets a password only for an account nobody
  has claimed; for any other it asks for the current one.
- **A witness could be made to sign two histories.** It compared a checkpoint's
  size with the last it had signed without checking it was a number, and `"5"`
  is neither equal to 5 nor less than it. Malformed checkpoints are refused
  before anything reads them, and a checkpoint must name the log its bundle is
  labelled with, in all three verifiers.
- **Tool calls could go round the policy.** A `tools/call` with no `id`, in a
  batch, or in a line the proxy could not parse but the server might, was passed
  on unchecked. The first two are refused and recorded; the last is not passed on.
- **A negative amount gave a budget room**, so a refund of -1000 allowed another
  1000. Amounts now count by size.
- **The body of a private key could stay in a signed preview.** Only its first
  line was masked. Whole blocks are now, along with credentials in URLs and about
  a dozen more token formats, and secrets used as object keys.
- **A slow pattern could outlast the check.** The argument is the agent's to
  write; padded far enough, a hook was timed out and the call ran. A pattern gets
  one second per argument, and a rule that stops calls counts that as a match.
- A key pinned to one log could list its organisation's others, and their
  approvals.
- Two logs could be registered under one key id with different keys.
- An empty bundle put in a log's place met a pinned log key, there being no
  signature on it to be wrong. A bundle with nothing signed now fails a pin, in
  all three verifiers and the `verify` action.
- A witness's answer is verified before it is stored, and so is every signature
  from an external signer.
- The terminal approval prompt shows all of a call's arguments, or says how much
  it hides.
- `vouchwell-hub bootstrap` printed the admin password even when the operator
  had set it, into whatever keeps a container's output. It prints only one it made.

### Fixed

- **Every escalation was denied with the key `vouchwell-hub bootstrap` makes.**
  Polling for the decision needed a scope agents are told not to have. An agent
  can now follow the escalations it raised itself.
- **A crash or full disk halfway through a write made a log unreadable for good.**
  The half line is moved to `entries.jsonl.torn` and the log carries on; `vw
  verify` reports it. Files rewritten whole are replaced in one step.
- **Python agents could fork a log** shared with `vw proxy` or a coding agent's
  hooks, because they did not take the writer's lock. They do now.
- **`vw shred --before <date> --principal <name>` ignored the principal** and
  destroyed everyone's. Every selector given must now hold.
- **`vw check --witneses 2` said Verified**, the misspelled requirement dropped.
- `vw proxy` printed a policy note on stdout, which belongs to the protocol;
  crashed on a command that does not exist or a failed write; and could outlive
  its server.
- A hub that was down when the proxy started was never tried again. A receipt too
  large to send with others no longer blocks the rest, and one failed poll no
  longer denies an escalation.
- `VOUCHWELL_BACKUP_KEEP=abc` deleted every backup. A numeric setting that is not
  a number now stops the hub at startup.
- Automatic checkpoints were counted across the hub, so a quiet log might never
  get one. They are counted per log, and taken on a clock too.
- Retention missed receipts dated in the future, and approval requests, which
  hold the same arguments.
- Verifying a long log stopped the hub answering anything else meanwhile.
- `vw hook install` run twice, or switched to `--monitor`, left two hooks.
- `vw push` and `vw remote-verify` ignored the config file's log; `vw witness
  keygen` could overwrite a key.
- The dashboard ran off the side of a phone, could not be used by keyboard, and
  verified the whole log every four seconds for each open tab.

### Added

- **Members can be removed**, with `DELETE /v1/members/:id` or in the console,
  which can now invite too. The last owner cannot be removed or demoted.
- **`VOUCHWELL_CHECKPOINT_MINUTES`** (60): how often a hub checkpoints every log
  that has grown.
- **`previews: 'none'`** (or `'params'`) on `Recorder`, in JavaScript and Python,
  for logs that will hold personal data: receipts keep commitments only.
- **Pinning the log's own key** on the website, and `trusted_log_keys` in Python.
- `matches` and `contains` in a policy read lists as well as text.
- `metrics` in the config covers MCP tools a coding agent calls through hooks.
- `vw keys --json`, in the form `verify`'s `log-keys` reads.
- `VOUCHWELL_HUB_TOKEN`, for machines where `vw login` does not suit.
- A new log's folder has a `.gitignore` for its signing key and salts.

### Changed

- `vw proxy` keeps the hub's policy beside the log, and enforces that copy when
  the hub cannot be reached at the next start.
- A call and its outcome are recorded separately, so a result that cannot be
  recorded no longer looks like a call that failed.
- The `coding-agent` template looks at every argument a tool takes a file under.
- Consistency proofs come from hashes the tree already holds: 100 over a log of
  20,000 took three seconds and take about a millisecond.

## 0.8.5 — 2026-11-18

Opening a log beside a process writing to it no longer calls the log corrupt.

### Fixed

- **Opening a log while another process wrote to it could call the log
  corrupt.** Opening takes no lock, so it could catch a writer halfway through
  a line, and it read that half line as the log's last: `entries.jsonl line
  N is not valid JSON`. `vw verify`, `vw log`, or a second proxy starting
  beside a busy one could hit it; CI's multi-process writer test did, now and
  then. A last line that is not JSON yet is now given up to a second to be
  finished before it is called broken.

## 0.8.4 — 2026-11-18

Launch housekeeping: every environment variable listed in one place, and no
key-shaped string left in the published packages.

### Added

- **`.env.example`** lists every environment variable Vouchwell reads, by
  name and grouped by what reads it, with what each does. Every entry is
  commented out, so copying the file sets nothing. A test fails when the code
  reads a variable the file does not list, and the hygiene check refuses a
  value in it.

### Changed

- **The published demo no longer contains a key-shaped string.** `vw demo`'s
  made-up Anthropic key (a 37-character fake the egress guard blocks) was a
  literal in `packages/cli/src/demo.js`, so secret scanners reported the npm
  package as leaking a key. It is assembled at runtime now, with the same
  value and the same demo. The hygiene check refuses any key-shaped string in
  published source, test fixtures included.

## 0.8.3 — 2026-11-18

Terminal approvals on Windows get the answer typed for them, as 0.8.2 made
them on Linux and macOS.

### Fixed

- **Terminal approvals on Windows could answer the wrong call.** The fix in
  0.8.2 covered Linux and macOS; Windows still read the console with a file
  stream, whose read stayed blocked after its prompt was done, took the line
  typed for the next prompt (which then timed out and denied), and kept `vw
  proxy` running after its server had exited. The console's input and screen
  are now read and written through terminal handles, as `process.stdin` and
  `process.stdout` use them, and both are opened for reading and writing,
  which those handles need. Tested by typing into a real console on Windows
  CI.
- **The approval box was garbled in Windows consoles** not set to UTF-8
  (`ΓöîΓöÇ` for `┌─`). It is written to the console as UTF-16 now.
- **The release waits up to ten minutes for npm**, not three and a half, before
  making the GitHub release, PyPI upload and MCP Registry entry.

## 0.8.2 — 2026-11-15

Fifteen fixes from a full review of the codebase, and TypeScript types:

- **Logs stay intact with more than one writer:** two proxies, or a proxy and
  a coding agent's hooks, on one log no longer break its chain.
- **Policy gaps closed:** batched tool calls, unreadable amounts, `per`
  limits, combined egress templates and approvals that outlived a budget.
- **`vw init --log` keeps the signing key out of git.**
- **TypeScript declarations** for every library package.

### Fixed

- **Two writers on one log broke it.** `vw proxy` appended the sequence
  number it remembered, with no lock, so two proxies in one project (two MCP
  servers), or a proxy beside a coding agent's hooks, wrote duplicate entries
  and `vw verify` reported tampering on an honest log. Every write through
  `ProofLog` now takes the log's lock (the one `vw hook` already used, moved
  into the core and made reentrant) and first reads what other writers
  appended. Budgets and rate limits count every writer's calls. On Windows,
  a writer that read the lock just as its holder released it failed with
  EPERM and lost its receipt; it now waits its turn.
- **`vw init --log <dir>` left the signing key out of `.gitignore`.** The
  rules and the config named `.vouchwell` whatever `--log` said, so
  `git add -A` staged `<dir>/key.pem` and the salts, and `vw proxy` could not
  find the log. Both now name the folder the log was made in.
- **`secrets` with `no-personal-data` stopped refusing personal data.** With
  both egress flags set only secrets were checked; each flag now holds.
- **A `tools/call` inside a JSON-RPC batch skipped policy.** Batches went
  straight to the server, with no decision and no receipt. A batch holding a
  tool call is now refused and each call in it recorded as refused.
- **An unreadable amount skipped its budget.** A refund of `"9,000"`,
  `"9000abc"` or `"1e400"` passed a $100 cap. A budgeted call whose amount is
  present but not a number now gets the budget's outcome; an absent amount
  still spends nothing.
- **Approved escalations skipped budgets that filled up while waiting.** A
  call approved after a wait is checked again against budgets and rate
  limits, other than the one it was escalated for.
- **`per` scopes on an argument never counted.** `per: "params.customer"`
  compared raw arguments with sealed ones, so "one refund per customer"
  allowed any number. Both sides are now compared as redacted previews.
- **A sticky `/…/y` pattern alternated deny and allow** on identical calls.
  `y` is dropped like `g`.
- **Multi-byte characters split across chunks were corrupted** by the proxy
  in both directions. Chunks are decoded as a stream.
- **A clock stepping back failed verification.** A 300 ms NTP correction made
  `vw verify`, `vw check`, the verify action and the website report an altered
  log. Timestamps that go backwards are now warnings, in the core, the Python
  SDK and the website's verifier alike.
- **Terminal approvals could answer the wrong call.** Concurrent escalations
  raced for the next line typed. And at a real terminal, a prompt that had
  been answered or had timed out went on reading it, in a worker thread
  nothing could stop: it took the line typed for the next prompt, which then
  timed out and denied, and it kept `vw proxy` running after its server had
  exited. Prompts now come one at a time, and on Linux and macOS the terminal
  is opened once and read through a terminal handle, as `process.stdin` is,
  which stops when the prompt is done. Tested against a pseudo-terminal.
  Windows still reads the console as before.
- **`vw check` printed bundle fields unescaped**, so a hostile bundle could
  put escape sequences on the auditor's terminal. Everything it shows from the
  bundle is escaped.
- **The hub's tree could run ahead of its database** when a batch failed
  mid-commit, and a batch id reused from another log reached that path. The
  tree is dropped on failure and the id is refused up front.
- **A receipt with a non-string `prev` crashed hub ingest** with a 500; it is a
  422.

- **`RecorderOptions.policy` accepts a `Policy`.** Its JSDoc described a
  `decide` that takes any object, which TypeScript would not match against
  `Policy.decide`, so the README's own `new Recorder({ policy })` would not
  have type-checked.

### Changed

- **`vw shred` says what it cannot erase.** A receipt's redacted preview is
  signed, so it stays, and redaction does not mask names or addresses. `vw
  shred` now says how many matched receipts keep one, and `vw proxy` takes
  `"previews": "all" | "params" | "none"` (or `--previews`) as `vw hook` does,
  so logs that will hold personal data can keep commitments only. The README
  and the website no longer call shredding a complete erasure on its own.

### Added

- **TypeScript declarations** for `@vouchwell/core`, `@vouchwell/proxy`,
  `@vouchwell/dashboard` and `@vouchwell/server`, every entry point included.
  They are generated from the JSDoc already in the source, committed under
  each package's `types/`, and wired into `exports`, so nothing changes for
  JavaScript users and there is still no build step and no dependency.
  `npm run types` regenerates them with a pinned TypeScript; CI fails when
  they are out of date and type-checks a consumer against them. Checked with
  TypeScript 5.9, 6.0 and 7.0, with `nodenext` and `bundler` resolution.
- **The public types are exported from `@vouchwell/core`:** `Receipt`,
  `Actor`, `Decision`, `Checkpoint`, `RecorderOptions`, `PolicyDecision` and
  the others a caller handles.
- **`terminalStreams(fd)`** in `@vouchwell/proxy/approve`: the input and
  output `ttyApprover`'s `open` option takes, over one descriptor, for
  embedders with a terminal of their own.

## 0.8.1 — 2026-11-13

Seeing Vouchwell work no longer needs a clone, and `vw dash` works for
everyone who installed from npm, for the first time:

- **`npx vouchwell demo`:** the whole demo, nothing to install.
- **`vw dash` fixed** for installs from npm.
- **Receipts name the real client** (Cursor, Claude Code, …), not a default.
- **Easier to find** on npm, npm.io and PyPI.

### Added

- **`vw demo`.** The demo that `npm run demo` ran from a checkout now ships
  with the CLI: a real agent session through a real proxy, three actions
  blocked, then four attacks on the log, each caught. `npx vouchwell demo`
  runs it with nothing installed and writes only to a temporary directory.
  Every outcome is now checked as well as printed: if a call is allowed or
  blocked against expectation, or an attack goes undetected, the demo says so
  and exits 1, which makes `npm run demo` in CI and the release workflow a
  real end-to-end test. The tampered copies it attacks, which hold a copy of
  the demo's signing key, are deleted as it goes.
- **Receipts name the MCP client that sent the call.** `vw proxy` reads the
  `clientInfo` an MCP client sends when it connects and records it in every
  receipt as `actor.client` (`{ "name": "cursor-vscode", "version": "1.2.3" }`):
  the client's own claim, strings only and length-bounded. When the config
  names no agent, `actor.agent` is that client's name rather than a fixed
  default. The field is optional and inside the signature; the 0.8.0 CLI, the
  Python SDK and the website's verifier all verify receipts that carry it.
- **A `test` script in every package,** so `npm test -w @vouchwell/core` runs
  one package's tests.

### Fixed

- **`vw dash` failed on every install from npm**, in every release so far,
  with "Cannot find package '@vouchwell/dashboard'". The CLI loads the
  dashboard but did not list it as a dependency; in this repository the
  workspaces link every package to every other, so nothing noticed. The CLI
  now depends on it, and a new test fails if any package imports something it
  does not declare.
- **The Python SDK's README said it was not on PyPI** and installed from
  git. It has been on PyPI since 0.6.0, and that README is the PyPI page:
  `pip install vouchwell`.

### Changed

- **npm and PyPI metadata.** Keywords on every package for what people search
  for (`mcp-proxy`, `mcp-security`, `mcp-gateway`, `agent-security`,
  `guardrails`, `claude-code`, `cursor`, `codex`, `audit-log`,
  `tamper-evident`, …); the website as the homepage; and a CLI description that
  names the coding agents it works with.
- **The CLI's npm page** leads with `npx vouchwell demo`, covers Claude Code
  (plugin and hook), Codex, Cursor and `vw mcp`, and wraps a real MCP server
  in its example rather than the fictional `@acme/mcp-crm`.
- **`vw init` no longer writes `"agent": "claude-opus-5"`** into every new
  config, whatever agent was in use: every receipt from such a config named
  that model. New configs name no agent, so the client's name is used. A
  config that still has the old value keeps it, since it is the operator's
  config, but `vw proxy` now says once at startup that it is the old
  placeholder and how to change it.
- **The website's top strip** links to Axonscape alone.

## 0.8.0 — 2026-10-13

Vouchwell records more coding agents, and its tools come to the agent:

- **Codex CLI and Cursor:** `vw hook install --client codex|cursor`.
- **The Claude Code plugin's native MCP tools** for showing and proving the log.
- **The MCP Registry entry publishes itself** with every release.

### Added

- **`vw hook` for OpenAI's Codex CLI and Cursor.** `vw hook install --client
  codex` writes `.codex/hooks.json` and `--client cursor` writes
  `.cursor/hooks.json` (`--user` for the user-wide file). Their events are
  translated to the same receipts, and refusals and escalations are answered
  in each agent's own format. Codex hooks cannot ask a person, so an
  escalation is refused with the reason. Cursor's `preToolUse` hook is
  installed fail-closed, and its log is kept in the workspace the event
  names.
- **The MCP Registry entry publishes itself.** A new workflow,
  `mcp-registry.yml`, signs in to the registry with GitHub Actions OIDC and
  publishes `server.json` after every release, so no one's GitHub login or
  organization role is involved. It can also be run by hand for a tag that is
  already released.
- **The Claude Code plugin's MCP tools.** The plugin now runs `vw mcp`, so
  Claude Code has `log_entries`, `verify_log`, `log_stats`, `check_bundle`
  and `export_evidence` as native tools. CLI installs started by the session
  and by the MCP server take a lock, so npm never runs twice at once.

## 0.7.0 — 2026-10-13

Vouchwell reaches agents where they already are:

- **A Claude Code plugin:** two commands, nothing to configure.
- **`vw mcp`,** so any MCP client can show and prove what its agent did.
- **An MCP Registry entry,** ready to publish.

### Added

- **`vw mcp`: a log as an MCP server.** Any MCP client can call `log_entries`,
  `verify_log`, `log_stats`, `check_bundle` and `export_evidence`, so an agent
  can answer "what did you do?" and "prove it" from the record. Every tool
  reads the log and none changes it. Export writes a new file inside the
  working directory and never overwrites one.
- **An MCP Registry entry** (`server.json`, and `mcpName` in the CLI's
  package.json), ready to publish after the next release. `npm run bump`
  keeps its version in step. Steps are in `docs/PUBLISHING.md`.
- **A Claude Code plugin.** `/plugin marketplace add Vouchwell/vouchwell`, then
  `/plugin install vouchwell@vouchwell`, records and gates every tool call with
  nothing else to install or configure. It installs the CLI of its own version
  into its data folder, records into `~/.vouchwell/claude-code` unless a project
  has its own config, enforces the `coding-agent` and `shell-safety` templates
  by default (options: monitor, off, log folder, policy), and adds a skill that
  shows, verifies and exports the log. `npm run bump` keeps its version in step.
- **A 30-second demo video** on the website and in the README: unedited
  `npm run demo` output.
- **`llms.txt`, `robots.txt` and a sitemap on the website.** `llms.txt` tells
  AI assistants and agents, in their own conventional format, what Vouchwell
  is, how to install it, how it plugs in, and what it does not do, with
  links a site test keeps from going stale.

### Changed

- **Releases can be finished, not just started.** A version already on npm no
  longer stops the release workflow when it is finishing a tag: it skips npm
  and goes on to PyPI and the GitHub release. **Actions → Release → Run
  workflow** takes a `tag` to finish one by hand.
- **npm releases use trusted publishing; there is no npm token.** npm accepts
  uploads from the release workflow because GitHub vouches for it, as PyPI
  already did. The workflow waits until every package is visible on npm before
  creating the GitHub release. Setup: `docs/PUBLISHING.md`, Path 2.

### Fixed

- **`vw hook` with no policy file wrote a note to stdout,** where Claude Code
  reads the hook's JSON answer. It now goes to stderr.
- **`vw hook` could lose a receipt when tool calls ran in parallel.** A
  waiting hook that found the lock's holder had exited would delete the lock,
  even if, in that instant, another hook had just taken it. Two hooks then
  wrote at once and one call went unrecorded (seen on Windows CI: 7 receipts
  from 8 calls). A dead holder's lock is now taken over only once it has sat
  unchanged for a second.

## 0.6.0 — 2026-10-12

The first release as **Vouchwell**: `npm i -g vouchwell` and `pip install vouchwell`.
Previously Proofwire; existing logs, configs and bundles keep working.

- A pre-launch security audit, with every finding fixed and tested.
- `vw hook` records and gates Claude Code's own tools.
- A GitHub Action checks evidence bundles in CI.
- Bundles can be pinned to the log's own key.
- The website is now at <https://vouchwell.axonscape.com/>.

### Security

Fixes from the pre-launch security audit. Each has a regression test
(`packages/server/test/security.test.js` and the tests named below).

- **Single sign-on could open another organisation.** A session started
  through one organisation's identity provider reached every organisation
  the person belonged to, so a provider set up to assert someone else's
  email opened that person's other organisations. Such a session now reaches
  the organisation whose provider vouched for it, and nothing else. A
  provider also can no longer sign in, or add, someone whose account belongs
  to another organisation: they join by invitation.
- **Choosing the sign-in provider is now an owner's act** (new `sso:write`
  scope, held by owners only). Whoever picks the provider can sign in as any
  member, owners included.
- **Admins could make owners, or change an owner's role**, through invites or
  `POST /v1/members`. Only owners can now.
- **Admins could set another person's password** through `POST /v1/members`,
  claiming an account before its owner did. Passwords are set only by the
  person, through an invitation link.
- **Keys could carry scopes their maker lacked.** An admin could mint
  `witness:sign` or `receipts:write`. A key now gets no scope its maker
  doesn't hold.
- **A malformed `Host` header or request path stopped the hub.** One request
  ended the process. Bad requests now get a 400, and an unexpected error in a
  handler answers 500 instead of crashing.
- **Outbound requests to any hostname failed** (stream destinations, outside
  witnesses, SSO providers) on Node 20 and later; only IP addresses worked.
  The private-address check now covers every address a name resolves to, and
  IPv6 forms that carry an IPv4 address (NAT64, 6to4, IPv4-compatible),
  Teredo and site-local addresses. A response that trickles in no longer
  holds a request open indefinitely.
- **Redaction could be stalled.** Text an agent passed along, such as a long
  run of `1-1-1-…`, took tens of seconds to scan for email addresses, in both
  the JavaScript and Python recorders. Scanning is now linear.
- **API keys followed redirects.** The CLI, proxy and Python SDK now refuse a
  redirect instead of sending the key wherever it points. Before this, the
  Python client sent it to any host, even over plain HTTP.
- **Terminal control codes in recorded text.** Tool names and reasons are
  printed with control characters shown as escapes in `vw log`, `vw prove`
  and the proxy's approval prompt, so a tool server can't redraw the prompt
  to disguise what is being approved.
- **Smaller fixes:**
  - an API key expiry that is not a date is refused (before, it never expired);
  - dashboard and console values are escaped even when numeric;
  - a non-numeric `latencyMs` is not stored;
  - out-of-range paging values are clamped.

### Added

- **GitHub Action: `Vouchwell/vouchwell/verify`.** Checks evidence bundles
  in any repository's CI and fails the build if one was edited, truncated,
  or signed by an unexpected key. Problems are annotated on the file and
  totals go in the job summary. It runs the verifier from the action's own
  tagged source, with no install, no registry and no token. This repository's
  CI now checks its own evidence with it. See
  [`verify/README.md`](verify/README.md).
- **Pin the log's own key: `vw check --log-key kid=publicKey`** (or
  `--log-keys file`), and `trustedLogKeys` in `verifyBundle`. Without it, a
  bundle proves only that *someone* signed a consistent history: a forger can
  sign one with a fresh key and ship that key inside the bundle. With it,
  every receipt and log signature must come from a key you brought. Unpinned,
  `vw check` now names the key so it can be compared with `vw keys` and then
  pinned.
- **`vw check --json`**, one line of machine-readable results.

- **`vw hook` stays fast however large the log grows.** Every hook call used
  to read and hash the whole log, which took 0.5 s at 5,000 receipts, twice
  per tool call. It now reads only two things:
  - where the last call left off, kept in `append-state.json` and rebuilt
    from the entries whenever the two disagree;
  - the receipts inside the policy's longest window.

  That is about 100 ms per call at any size. The new `LogAppender` in core
  does this for any writer that starts once per action.
- **Evidence written at the end of every session.** With `"evidence": "<folder>"`
  in the hook settings, the session end writes the log there as a
  checkpointed bundle. This repository uses it, so its evidence no longer
  depends on someone remembering `npm run evidence`.
- **`vw hook`: record and gate Claude Code's own tools.** Claude Code runs
  `vw hook` before and after every tool call: shell commands, file reads and
  edits, fetches. Before a call, the policy decides:
  - refused calls are denied in Claude Code, with the reason;
  - escalations are put to the person at the keyboard;
  - allowed calls get an intent receipt before they run.

  After it, an outcome receipt links back to the intent: success, error,
  interruption, or refusal by Claude Code's own permissions. At session end,
  calls that never reported back are closed as not run, and the log is
  checkpointed.
  - Parallel tool calls keep one unbroken chain.
  - When enforcing, a call that cannot be recorded is refused.
    `VOUCHWELL_HOOK=off` turns it off.
  - `vw hook install` and `vw hook uninstall` edit Claude Code's settings
    without touching other hooks. `vw hook evidence` writes a checkpointed
    bundle to publish.
  - See `docs/CODING-AGENTS.md`.
- **The `coding-agent` policy template** refuses reading or writing secret
  files and touching the agent's own audit log, and escalates shell commands
  that name a secret file and `--no-verify`.
- **Receipts can leave out their previews** (`previews: { params, result }` on
  `ProofLog.append`), keeping only the commitments, for logs that will be
  published. `vw hook` has a `previews` setting: `params` (the default),
  `all` or `none`.
- **This repository records its own development.** Its Claude Code hooks
  record every tool call an agent makes working on Vouchwell, and publish the
  logs in `evidence/` with previews off. CI verifies every bundle on every
  push.

- **The deploy kit keeps the witness journal on its own volume.** It gets a
  Docker volume of its own by default, or `PROOFWIRE_JOURNAL_DIR` puts it on a
  separately attached disk, so a lost or restored database disk doesn't take
  the journal with it. `setup.sh` creates the directory owned by the node's
  user (or prints the `sudo` command), refuses a relative path, and warns when
  the directory is on the same disk as Docker's volumes. DEPLOY.md covers
  attaching a block volume. An existing node that moves its journal fills the
  new one from its database on start. CI checks the co-signature it makes
  lands in the journal on its own volume.

### Changed

- **`vw hook` on Windows no longer drops a parallel tool call's receipt.**
  When one hook process released the lock while another was reading it,
  Windows briefly refused to recreate the file (EPERM), and that call failed
  instead of waiting its turn. In enforce mode it was refused, and never
  recorded. Those errors now mean "wait", as they do for the operating system.

- **The website moved to <https://vouchwell.axonscape.com/>.** It is still
  deployed by the same tested workflow; only the address changed. The old
  `github.io` addresses redirect there. Setup steps are in
  [`docs/PUBLISHING.md`](docs/PUBLISHING.md#the-websites-address).

- **`--config` naming a missing file is an error.** It used to fall back to
  the defaults silently, so a hook pointed at a config that had been moved
  started a new log in whatever folder it ran in. `vw hook` now refuses the
  call when enforcing (it cannot be recorded) and says why on stderr when
  monitoring.
- **The logo says Vouchwell everywhere.** It is written in two coloured
  halves, so the rename missed it: the website header, footer and 404 page,
  the local dashboard and the hub console still read "proofwire". A test now
  fails if a split old logo comes back.
- **Renamed from Proofwire to Vouchwell.** Another developer tools company was
  already using "Proofwire" for an API sold to AI-agent developers, and had been
  since before this project's first release. New names: npm `vouchwell` and
  `@vouchwell/{core,proxy,dashboard,server}`, PyPI `vouchwell` (import
  `vouchwell`), the `vouchwell` and `vw` commands (was `pw`), `vouchwell-hub`,
  `VOUCHWELL_*` settings, `.vouchwell/`, `vouchwell.config.json`,
  `vouchwell.policy.json`, `~/.vouchwell/`, `/.well-known/vouchwell`, the
  `vouchwell-signature` webhook header and `vouchwell.bundle` evidence.
  **Nothing existing breaks:**
  - evidence bundles labelled `proofwire.bundle` verify in the CLI, the Python
    SDK and the website (the label was never signed; nothing inside changes);
  - the CLI finds a `.proofwire/` log, `proofwire.*.json` files and
    `~/.proofwire/credentials.json` when those are what exist;
  - every `PROOFWIRE_*` setting is read as its `VOUCHWELL_*` name, with a
    one-line notice, in the CLI, the hub and the deploy kit;
  - a hub keeps using its `proofwire.db` (including the Docker image's
    `/data/proofwire.db`) rather than starting an empty `vouchwell.db`, and
    still answers at `/.well-known/proofwire`;
  - Slack messages posted before the rename still approve and deny correctly
    (an old Approve button would otherwise have counted as a denial);
  - the deploy kit refuses to start a server that has `proofwire_*` volumes on
    new empty ones, and says to set `COMPOSE_PROJECT_NAME=proofwire`.
  Key ids (`pw1…`) and API tokens (`pwk_…`) keep their prefixes: they are
  identifiers of existing keys, not branding. The webhook signature header is
  now `vouchwell-signature` (streaming shipped in 0.5.0, the day before).

## 0.5.0 — 2026-09-28

### Security

- **The console's forms were refused in real browsers.** The hub sent
  `Referrer-Policy: no-referrer`, under which browsers send `Origin: null` on
  a form post, and the cross-site check refused every signed-in console
  action: deciding an approval, revoking a key, signing out. Tests sent an
  explicit Origin and never saw it. The policy is now `same-origin` (this hub
  sees its own origin, and no other site sees anything, so tokens in invite and
  reset links stay private), and `Sec-Fetch-Site: same-origin`, which page
  script can't set, is accepted as proof directly; `same-site` and
  `cross-site` are refused, and `Origin: null` alone is not evidence.
- **A policy pattern could stall the policy check.** `matches` patterns run
  against tool arguments the agent chose, and a pattern like `(a+)+$` takes
  exponential time on a crafted argument; JavaScript can't interrupt a match.
  Policies are now refused at load and at publish (`422 invalid_policy`) when a
  pattern repeats a group that contains its own repetition, alternatives or
  optional parts, or uses a backreference, with a message suggesting the
  rewrite. Globs (`stripe.*`) no longer compile to a regex, which backtracked
  polynomially in the number of stars. A test generates thousands of patterns,
  keeps those the check accepts, and runs them against inputs built to make
  regexes backtrack. **A policy already in use with such a pattern will now
  fail to load**, and the error names the rule.
- **A witness restored from a backup could sign a fork.** It remembered only
  what was in the restored database, so a history branching off after the
  backup looked new to it. Every co-signature is now also written to a
  witness journal outside the database (`PROOFWIRE_WITNESS_JOURNAL`, default
  `<db>.witness-journal`), forced to disk before the signature is returned. A
  restored witness catches up from it on start (`witness.caught_up`), including
  after a backup copied into place by hand. Restored without one, every log is
  held (`409 witness_restored`) until the operator runs
  `proofwire-hub witness-release`, ideally with a checkpoint the witness
  provably signed. Rebinds are journalled too.
- **Witness requirements could be met without the witnesses.** Three gaps,
  identical in `pw check`/`verifyBundle`, the website's verifier and the
  Python SDK:
  - one pinned witness's signature, repeated, counted as several witnesses;
    each public key now counts once;
  - a bundle with no checkpoints met any `--witnesses` minimum; now at least
    one checkpoint has to meet it;
  - in a filtered bundle a checkpoint's root was never tied to the bundle's,
    so a genuine witnessed checkpoint of one log vouched for forged entries
    of another. A checkpoint now counts only when its root is tied to the
    bundle's tree.
- **A password-reset link could point at another host.** Without
  `PROOFWIRE_PUBLIC_URL` the hub built reset links from the request's `Host`
  header, which whoever requests the reset chooses. It now issues resets
  only when that URL is set or the request is addressed to this machine, and
  answers identically either way.
- **`pw check --witnesses abc` silently required no witnesses.** A NaN minimum
  compared false against every count. The CLI now refuses anything but a whole
  number, and `verifyBundle` fails a minimum that is not a non-negative integer.
- **Outbound requests to tenant-chosen addresses share one guard.** SSO
  discovery, outside witnesses and event streams all go through it: https
  only, no private, loopback, link-local or metadata addresses (checked after
  DNS, at connect time), no redirects, and a timeout and size cap.
  `PROOFWIRE_EGRESS_ALLOW_PRIVATE=1` relaxes the address rules for a
  self-hosted hub on its own network. A stored witness token or stream
  credential is reused only for the same URL, so editing a destination can't
  redirect a secret to a new address.

### Added

- **Integrations in the console.** Settings now has General and Integrations
  tabs. An admin can add and remove outside witnesses and event-stream
  destinations from the browser, send a test event, send what's pending, and
  send the latest checkpoints to the witnesses, with each witness's last
  signed checkpoint and last error and each destination's backlog and last
  error. The same checks as the API; credentials are never shown back, and a
  generated webhook secret is shown once. Slack (with a test button) and
  single sign-on moved to the same tab.
- **Streaming to Splunk, Datadog, OpenTelemetry or a webhook.** A hub sends
  each organisation's receipts (all, or only denials and escalations) and its
  control-plane audit events to up to five destinations: Splunk HEC, Datadog
  Logs v2, OTLP/HTTP JSON, or a webhook signed with HMAC-SHA256
  (`proofwire-signature`). An action's parameters and result are never
  streamed. Delivery is at least once and in each log's order: each
  destination is a cursor into the database (migration `012_stream_cursors`), moved only when a
  batch is accepted, so an outage or a restart loses nothing and a backlog
  waits in the database, not in memory. Sending never touches the ingest
  path. `pw streams list|add|remove|test|flush` and
  `/v1/integrations/streams`; tokens and secrets are write-only. See
  `docs/STREAMING.md`.
- **Hub checkpoints witnessed automatically.** An organisation names up to
  five outside witnesses (`pw witnesses add`, `/v1/integrations/witnesses`),
  and every checkpoint of its logs is sent to each for co-signing in the
  background, in order, with signatures landing on the checkpoint and in
  bundles. A witness refusing because histories disagree is recorded as
  `witness.refused` in the audit trail.
- **Local logs witnessed automatically, by several witnesses.**
  `"witnesses": [...]` in `proofwire.config.json` has every `pw proxy`
  session end with each witness signing; `pw cosign --remote a,b` does it by
  hand. `witnessCheckpoint` in `@proof_wire/core` is the shared client.
- **Witnesses report their position** (`GET /v1/witness/position/:log`), so a
  client proves growth from the size the witness actually last signed rather
  than guessing. The old guess caused a false "history rewritten" refusal
  whenever a witness had missed a checkpoint. The client also compares the
  witness's root at that size against its own tree first, and stops with
  `diverged` if they differ.
- **Policy templates.** Eleven ready-made policies in the ordinary policy
  language: `secrets`, `no-personal-data`, `destructive-sql`,
  `sql-writes-need-approval`, `payments`, `outbound-messages`,
  `outbound-rate-limit`, `shell-safety`, `production-guard`, `loop-guard` and
  `read-only`. `pw policy templates` lists them, `pw policy template <id...>`
  prints or writes (`--out`) a policy from any combination and explains each
  one's assumptions (`--explain`), and `pw init --template a,b` starts a
  project with them. `composePolicy` in `@proof_wire/core` does the same in
  code; it puts refusals ahead of escalations ahead of allows, so one
  template's allowlist can never let through what another refuses. Every
  template is tested against calls it must stop and calls it must leave alone.
- **Calls that never finished are found and reported.** Every allowed call
  writes an intent receipt before it runs and an outcome after; an intent with
  no outcome is what an agent killed mid-call leaves behind, and nothing
  looked for it. `findUnfinished` (`find_unfinished` in Python) returns those,
  the ones a recorder gave up on at shutdown, calls still in flight (under
  five minutes old), and outcomes that name no intent. `pw verify` lists them
  (`--fail-on-unfinished` exits 3), `pw log --unfinished` filters to them, the
  evidence report gains an "Actions that never finished" section, `pw dash`
  and the hub console show a banner and a filter, and the hub serves
  `GET /v1/logs/:log/unfinished`, answered by the database (migration
  `011_receipt_links` adds an index) and working across pruned receipts.
- **`Recorder` for JavaScript agents that don't use MCP** (`@proof_wire/core`).
  `rec.run(tool, args, fn)` and `rec.wrap(tool, fn)` apply the proxy's rules
  receipt for receipt: the full policy language with budgets and rate limits
  judged against the log's history, escalations to an `approver` that sees
  only a redacted preview, intent before the call and a linked outcome after,
  `monitor` mode, `PolicyDenied` for a refusal, and `finalize()` on shutdown.
  `recordTools(rec, tools)` wraps every `execute`-style tool at once (the
  Vercel AI SDK's `tool()`, Mastra).
- **Python adapters for LangChain and the OpenAI Agents SDK**
  (`proof_wire.integrations.langchain` / `.openai_agents`, each with a
  `record_tools`). A refused call never runs, and the model is told why in
  the tool's reply, as the proxy does. Install with
  `pip install "proof-wire[langchain]"` or `"proof-wire[openai-agents]"`; the
  frameworks are imported only when the adapter is, and CI tests both against
  the real packages.
- **Bundles carry a consistency proof** (`consistency: { "<size>": [...] }`)
  from the latest witnessed checkpoint to their root, so a filtered bundle —
  which every hub bundle becomes once retention prunes anything — can still
  tie its witnesses to its entries. Older verifiers ignore the field.
- **`verifyBundle` reports `witnessedSize`** when witnesses are required: the
  entries a witnessed checkpoint covers. `pw check` and the website say when
  later entries are signed by the log alone.

### Changed

- The evidence report's "tool errors" no longer counts calls that never
  returned; those are listed on their own.

### Fixed

- `GET /v1/events?limit=` is clamped to 1–500; a negative limit meant "no
  limit" to SQLite.
- `verifyReceipt` looks up a signer only among the keyring's own properties,
  as `verifyCheckpoint` already did.
- `pw remote add` accepts any valid key. `/v1/me`, which it checks the key
  with, required `logs:read`, so an admin-only key (for `pw slack`,
  `pw witnesses`, `pw streams`) or a witness-only key couldn't connect.
  `/v1/me` returns only the caller's own identity.

## 0.4.0 — 2026-09-25

### Security

- **`pw dash` refuses requests whose `Host` is not its own**, which closes DNS
  rebinding: a web page could previously point its own domain at `127.0.0.1`
  and read the local dashboard's receipts. The page's script moved to its own
  file, and the CSP allows only this server's scripts and forbids framing. Internal
  errors no longer echo their message, which could include file paths.
- **Hub sign-in no longer reveals which emails have accounts.** An unknown
  address now costs the same scrypt as a wrong password.
- **Failed sign-ins are limited per account**, as well as per address: ten, then
  one more every 90 seconds (`accountLoginRate`). A throttled account is
  refused before its password is checked (`429 too_many_attempts`, or a notice
  on the console sign-in page). `/forgot` now falls under the strict auth limit.
- **`pw remote add` refuses a plain `http://` hub URL** unless it is on this
  machine or `--insecure` is given, so an API key is not sent unencrypted by
  accident.
- **CI hardening:** every GitHub Action is pinned to a commit SHA, workflows
  default to a read-only token, and CodeQL and Dependabot are configured.
  `scripts/repo-hygiene.mjs` blocks keys, salts, environment and database files,
  and token-shaped strings in CI and in the release preflight.
- **Windows: an argument could break out of its quotes and run a second
  command.** The quoting escaped `"` for the program but not for cmd.exe, which
  ignores backslash escapes, so `x"&echo PWNED` ran `echo`. The arguments come
  from the operator's own config, so this was not reachable remotely, but an
  argument ending in `\` was also silently merged with the next one.
  `pw proxy` now resolves the command first: an `.exe` runs directly with no
  shell at all, and a `.cmd`/`.bat` shim gets every argument escaped for the C
  runtime and for cmd.exe (twice for a shim, which re-parses `%*`). `%VAR%` in
  an argument is no longer expanded. The release script uses the same code.
  Found by CodeQL.
- **Smaller hardening from the first CodeQL scan:** the hub's cookie parser
  ignores `__proto__` and skips malformed escapes instead of failing the
  request; URL trailing-slash trimming no longer uses a regex with quadratic
  backtracking; `pw init` creates its files exclusively (`wx`) instead of
  check-then-write; the dashboard checks and reads a file through one handle;
  unused imports removed.

### Fixed

- **A checkpoint of an empty log no longer fails bundle verification.**
  `verifyBundle`, in the CLI and in the website's verifier, compared a size-0
  checkpoint against no root at all and reported "history was rewritten", a
  false tampering alarm. Found while writing the Python SDK.
- **`pw proxy` no longer triggers Node's DEP0190 warning on Windows** when it
  wraps a bare command such as `npx`. A shim now gets one finished command line
  with no separate args, and an executable no longer goes through a shell.

### Changed

- **`pw check --witness-keys` skips list entries that carry `revokedAt`**, and
  says which. A revoked witness key could "witness" anything; a retired one
  (`retiredAt`) is still pinned, since what it signed before stays good.

### Added

- **A Python SDK, `proof-wire`** ([`sdk/python`](sdk/python/README.md)), imported as
  `proof_wire`. It writes and verifies exactly the format the CLI reads: a log
  written in Python passes `pw verify`, its bundles pass `pw check`, and logs
  and bundles from the JavaScript side verify in Python and can be continued
  there. `Recorder` wraps a Python agent's tools (decorator, async, or context
  manager) with the proxy's intent and outcome receipts, redaction and sealed
  arguments, plus an optional `decide` hook that refuses calls before they
  run. `verify_bundle`, `push` to a hub, checkpoints and witnesses are all
  there too. Tested against the RFC 6962 and RFC 8032 vectors, and in CI
  against the real CLI on Linux and Windows with Python 3.9 and 3.13, including
  byte-level canonicalization parity over hundreds of awkward values. One
  dependency: `cryptography`.
- **Single sign-on with OpenID Connect** ([`docs/SSO.md`](docs/SSO.md)), for Okta,
  Microsoft Entra ID, Google Workspace or any OIDC provider. Authorization code
  flow with PKCE and a browser-bound, single-use state; ID tokens verified in
  full (asymmetric algorithms only; `none` and HMAC refused; issuer, audience,
  authorised party, expiry, nonce), with key rotation followed. Accounts are
  bound to the provider's subject, not only the email. Optional email-domain
  allowlist, just-in-time provisioning (never as owner), and `requireSso`,
  which makes an organisation reachable only by its own SSO sessions (API keys
  unaffected). Requests to the provider refuse private addresses at connect
  time, after DNS, and follow no redirects. SSO sessions last a day. Configured
  with `/v1/integrations/oidc`; "Continue with SSO" on the sign-in page; shown
  on Settings; every sign-in, refusal and provisioning audited.
- **Retention for hub copies of receipts** (HUB.md, *Retention*). An
  organisation's admins set a period (`PUT /v1/settings/retention`), and an
  operator can cap it per plan (`proofwire-hub retention <org> --cap N`); the
  shorter applies. An hourly sweep clears the body of each older receipt and
  every column that could identify someone, and keeps seq, hash, prev and four
  non-identifying facts. The tree is built from the hashes, so roots,
  checkpoints, witness signatures, inclusion proofs, the self-audit and
  further ingest all keep working. Pruned receipts answer `410 pruned` with
  their hash, and are left out of listings and bundles. Agents' local logs are
  untouched. A period under six months returns a warning citing the EU AI Act's
  record-keeping minimum. Shown on the console's Settings page.
- **`pw report`: an evidence pack for auditors** ([`docs/EVIDENCE.md`](docs/EVIDENCE.md)).
  One directory holding `report.html` (self-contained, no scripts),
  `evidence.bundle.json` (verifiable with `pw check`), `summary.json` and
  `SHA256SUMS`. It covers integrity (with pinned witnesses via `--witness-key(s)`),
  activity, every escalation with who approved or declined it, refusals, monitor
  mode, and the policy versions in force. It maps the evidence to the EU AI Act
  (Arts. 12, 14, 19/26(6)) and SOC 2 (CC4.1, CC6.1, CC7.2, CC7.3, CC8.1),
  worded as what the evidence supports, never as compliance. `--since`,
  `--until`, `--framework`, `--out`.
- **Receipts record who declined an escalation**, as `decision.declined = { by,
  at, note }`, inside the signature, as approvals already did. A fallback (no
  approver, a timeout) is recorded as the `policy:*` fallback it was, never as
  a person. `pw policy test` reads these as escalations.
- **Slack approvals** ([`docs/SLACK.md`](docs/SLACK.md)). An escalation is
  posted to the organisation's Slack channel with Approve and Deny buttons; a
  click decides it as the console would, and the receipt records who, as
  `slack:<user id> (<name>)`. Every click is verified with Slack's request
  signature over the raw body, within a five-minute replay window, against the
  organisation's own signing secret. Webhook and response URLs are limited to
  `hooks.slack.com`. An optional approver list restricts who may decide;
  refusals are audited. Nothing in the agent's arguments can mention the
  channel, and the arguments shown are the already-redacted preview. Set up
  with `pw slack connect|status|test|disconnect` (admin key; credentials from
  the environment), and shown on the console's Settings page. The API is
  `/v1/integrations/slack`. Slack being down never delays an escalation.
- **Deciding an approval is atomic.** The API, the console and Slack share one
  path whose update applies only while the request is still pending and
  unexpired, so two simultaneous decisions can't both land.
- **A production deployment kit, `deploy/`, with a runbook,
  [`docs/DEPLOY.md`](docs/DEPLOY.md).** Takes one Linux server and a domain to
  a Proofwire node on HTTPS: Caddy in front (automatic Let's Encrypt
  certificates, HTTP to HTTPS, HSTS), the node's port never published, both
  containers read-only with capabilities dropped, Caddy pinned by digest,
  scheduled backups to their own volume, and log rotation. `setup.sh` checks
  the prerequisites, waits for HTTPS, and prints the node's keys. Witness-only
  by default; one setting makes it a hub. CI runs the kit on every push and
  drives a customer's co-signing through its TLS.
- **`proofwire-hub identity [--json]`** prints the node's public keys from the
  host, with the command that publishes the witness key.
- **`pw policy test [policy-file]`** replays the local log against a policy and
  lists every call whose verdict would change, such as `deny → allow`, with the
  rule responsible. Each call is judged at its recorded time, against only what
  the new policy would have let through, so budgets and rate limits behave as
  they would have live. Monitored calls are compared on what the policy would
  have done. Options: `--since`, `--session`, `--target`, `--json`, `--all`, and
  `--fail-on-change` (exit 1 if anything differs, for CI). Calls whose logged
  arguments were partly masked are marked approximate. No hub is needed.
- **Monitor mode: `pw proxy --monitor`**, or `"monitor": true` in
  `proofwire.config.json` (`--enforce` overrides it). The policy is evaluated
  as usual but every call is forwarded, and escalations never reach an
  approver. Each receipt written in this mode carries `decision.enforced:
  false`. A call the policy would have stopped is recorded as `allow` (it ran)
  with `decision.wouldBe: "deny" | "escalate"` and a reason that says it was
  not enforced. These fields are signed, and monitored calls count toward
  budgets. `pw log --would-block` lists them, `pw stats` tallies them by rule,
  and the dashboard and hub console label them "would deny". `McpProxy` takes
  `monitor: true`.
- **`witnesses/keys.json`**, the published record of Proofwire-operated
  witness keys — empty until there is a real node. Append-only, enforced by
  replaying its git history in CI; `pw check --witness-keys` reads it directly.

## 0.3.0 — 2026-09-22

### Breaking

- **A witness binds each log to its signing key.** The first request to
  co-sign a log must name the key its checkpoints are signed with
  (`logPublicKey`) and carry a valid `log` signature from it; every later
  checkpoint must be signed by that key. A first request naming no key is
  `400 missing_log_key`, another key `409 log_key_mismatch`, a missing or
  invalid signature `422 bad_log_signature`. **`pw` 0.2.0 does not send
  `logPublicKey`**, so it cannot start witnessing a new log against a 0.3.0
  witness — upgrade the CLI. Logs a witness recorded under 0.2.0 bind on their
  next successful co-signing.
- **`buildReceipt` throws on a missing `actor.principal`, `actor.agent`,
  `actor.session`, `action.kind`, `action.target` or `decision.outcome`**,
  and `verifyReceipt` reports them (plus `ts` and `phase`) as format issues.
  Such receipts used to verify and then crash a hub's ingest with a raw
  SQLite error; they are now refused cleanly, before they are signed.
- **Keys and signatures must be canonical base64url.** A string whose final
  character carries non-zero unused bits — `QB`, where `QA` is the canonical
  encoding of the same byte — is rejected, in both the CLI's verifier and the
  browser's. Every encoder in
  common use emits the canonical form, so this only rejects hand-made input.

### Added

- **Witness-only mode** (`PROOFWIRE_WITNESS_ONLY=1`): the hub answers six
  routes — health, readiness, `/.well-known/proofwire`, `/v1/me`, the witness
  key and co-signing — and 404s everything else. No console, no log ingest, no
  key management over HTTP, no hub key. `docker-compose.yml`'s witness uses it.
- **`proofwire-hub witness-key <customer>`** — gives a customer their own
  organization and a witness-scoped key, and prints the witness's public key
  for them to pin.
- **`proofwire-hub witness-rebind <customer> <log> <public key>`** — the only
  way to change a log's binding after a key rotation. Host-only, recorded in
  the audit trail, and it keeps the recorded position: a new key must extend
  what the witness already attested to.
- **`pw cosign`** sends the log's key, shows the binding, and explains a key
  mismatch.

### Fixed

- A hub fed a malformed-but-validly-signed receipt answered 500; it now
  answers `422 receipt_rejected` (see *Breaking*).
- Version strings reported by `pw --version`, the hub banner,
  `/.well-known/proofwire` and the proxy's receipts (`actor.runtime`) are read
  from the package, not typed into source. 0.2.0's all said `0.2.0` by hand.

### Infrastructure

- The Dockerfile is built on every push and driven end to end — as a hub and
  as a separate witness-only node that co-signs the hub's checkpoint, verified
  with the witness key pinned.

## 0.2.0 — 2026-09-22

First release on npm.
