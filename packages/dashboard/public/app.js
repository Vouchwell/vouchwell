const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
const short = (h, n = 12) => (h ? esc(h.slice(0, n)) + '…' : '—');

const state = { entries: [], selected: null, open: new Set() };

/** Rows in the page at once. A log can hold a hundred thousand; a browser table cannot. */
const SHOWN = 300;

/** The version of the log last drawn. Unchanged, the page is left alone, and so is whatever is being read or selected on it. */
let drawn = null;

async function load() {
  let data;
  try {
    const res = await fetch('/api/log');
    if (!res.ok) throw new Error(`the dashboard answered ${res.status}; its terminal says why`);
    const version = res.headers.get('etag');
    if (version && version === drawn) return;
    data = await res.json();
    drawn = version;
  } catch (err) {
    // Said, rather than left at "checking…", or worse at the last "verified".
    drawn = null;
    $('verdict').className = 'verdict bad';
    $('verdict').textContent = '✗ cannot read the log';
    $('alert').innerHTML = `<div class="banner bad"><b>The log cannot be read.</b> ${esc(err.message)}. Trying again every few seconds.</div>`;
    return;
  }

  state.entries = data.entries;
  const never = [...data.unfinished.unfinished, ...data.unfinished.abandoned];
  state.open = new Set(never.map((u) => u.seq));

  $('s-log').textContent = data.log;
  $('s-size').textContent = data.size.toLocaleString();
  $('s-blocked').textContent = data.entries.filter((e) => e.outcome !== 'allow').length.toLocaleString();
  $('s-root').textContent = data.root.slice(0, 12) + '…';
  $('s-root').title = data.root;

  const v = $('verdict');
  v.className = 'verdict ' + (data.audit.ok ? 'ok' : 'bad');
  v.textContent = data.audit.ok ? '✓ verified' : `✗ ${data.audit.issues.length} problem(s)`;

  const problems = data.audit.issues.slice(0, 50)
    .map((i) => esc(`${i.kind}${i.seq !== undefined ? ` @ ${i.seq}` : ''}: ${i.message}`)).join('<br>');
  // A write cut short is the one finding with an innocent cause.
  const onlyTorn = data.audit.torn && data.audit.issues.length === 1;
  $('alert').innerHTML = data.audit.ok
    ? (data.checkpoints.length === 0
        ? `<div class="banner">No checkpoints yet. A signed checkpoint is what lets an outside party detect a later rewrite — one is written when a proxy session ends.</div>`
        : '') + (never.length
        ? `<div class="banner"><b>${esc(never.length)} action(s) were authorised and sent, but never finished.</b> ` +
          `The recorder stopped while they were out, so whether they took effect is not in the log: ` +
          `check each with the system it called. Choose <i>never finished</i> below to list them.</div>`
        : '')
    : `<div class="banner bad"><b>${onlyTorn ? 'The last write to this log was cut short.' : 'This log has been altered since it was written.'}</b><br>${problems}` +
      (data.audit.issues.length > 50 ? `<br>…and ${esc(data.audit.issues.length - 50)} more` : '') + `</div>`;

  render();
}

function render() {
  const q = $('q').value.toLowerCase();
  const outcome = $('outcome').value;
  const phase = $('phase').value;

  const list = state.entries.filter((e) => {
    if (outcome === 'deny' && e.outcome === 'allow') return false;
    if (outcome === 'allow' && e.outcome !== 'allow') return false;
    if (outcome === 'would' && !e.wouldBe) return false;
    if (outcome === 'unfinished' && !state.open.has(e.seq)) return false;
    if (phase && e.phase !== phase) return false;
    if (!q) return true;
    return [e.target, e.principal, e.reason, e.agent].join(' ').toLowerCase().includes(q);
  });

  // Newest first: what just happened is what someone opens this to see.
  const shown = list.slice(-SHOWN).reverse();
  const focused = document.activeElement?.closest?.('.row')?.dataset.seq;
  let day = '';
  $('rows').innerHTML = (shown.length === 0
    ? '<div class="empty">Nothing matches.</div>'
    : shown.map((e) => {
        const date = String(e.ts).slice(0, 10);
        const heading = date === day ? '' : `<div class="day">${esc(date)} UTC</div>`;
        day = date;
        return `${heading}
      <button type="button" class="row" data-seq="${esc(e.seq)}" aria-pressed="${state.selected === e.seq}" title="${esc(e.ts)}">
        <span class="seq">${esc(e.seq)}</span>
        <span class="time">${esc(String(e.ts).slice(11, 19))}</span>
        <span class="outcome">${e.wouldBe
          ? `<span class="pill escalate" title="monitor mode: ran, not enforced">would ${esc(e.wouldBe)}</span>`
          : `<span class="pill ${esc(e.outcome)}">${esc(e.outcome)}</span>`}</span>
        <span class="target">${esc(e.target)}
          ${e.phase !== 'atomic' ? `<span class="phase">${esc(e.phase)}</span>` : ''}
          ${state.open.has(e.seq) ? '<span class="pill escalate" title="authorised and sent; no result was recorded">never finished</span>' : ''}
        </span>
        <span class="meta">${
          e.outcome === 'allow' && !(e.wouldBe && !e.status)
            ? esc(e.status ?? '—') + (e.latencyMs != null ? ` · ${esc(e.latencyMs)}ms` : '')
            : esc((e.reason ?? '').slice(0, 80))
        }</span>
      </button>`;
      }).join('')) + (list.length > shown.length
    ? `<div class="more">The latest ${esc(shown.length)} of ${esc(list.length.toLocaleString())}. Filter to reach older ones, or use <code>vw log</code>.</div>`
    : '');
  if (focused !== undefined) document.querySelector(`.row[data-seq="${Number(focused)}"]`)?.focus({ preventScroll: true });
}

$('rows').addEventListener('click', (event) => {
  const row = event.target.closest('.row');
  if (row) select(Number(row.dataset.seq));
});

async function select(seq) {
  state.selected = seq;
  render();
  if (!Number.isInteger(seq) || seq < 0) return;
  let receipt;
  let proof;
  try {
    const res = await fetch(`/api/entry/${seq}`);
    if (!res.ok) throw new Error(`the dashboard answered ${res.status}`);
    ({ receipt, proof } = await res.json());
  } catch (err) {
    $('detail').innerHTML = `<div class="empty">Receipt ${esc(seq)} could not be read: ${esc(err.message)}.</div>`;
    return;
  }
  if (state.selected !== seq) return; // another was chosen while this one loaded
  const d = receipt.decision;

  $('detail').innerHTML = `
    <h2>Receipt ${esc(receipt.seq)}</h2>
    <dl>
      <dt>tool</dt><dd><code>${esc(receipt.action.target)}</code></dd>
      <dt>decision</dt><dd><span class="pill ${esc(d.outcome)}">${esc(d.outcome)}</span>${
        d.enforced === false
          ? ` <span class="pill escalate">${d.wouldBe ? `would ${esc(d.wouldBe)} · ` : ''}not enforced</span>`
          : ''}</dd>
      <dt>reason</dt><dd>${esc(d.reason ?? '—')}</dd>
      <dt>rules</dt><dd>${(d.rules ?? []).map((r) => `<span class="chip">${esc(r)}</span>`).join('') || '—'}</dd>
      ${d.declined ? `<dt>declined by</dt><dd>${esc(d.declined.by)}${d.declined.note ? ` — ${esc(d.declined.note)}` : ''}</dd>` : ''}
      ${d.approval ? `<dt>approved by</dt><dd>${esc(d.approval.by)}${d.approval.note ? ` — ${esc(d.approval.note)}` : ''}</dd>` : ''}
      <dt>when</dt><dd>${esc(receipt.ts)}</dd>
      <dt>agent</dt><dd>${esc(receipt.actor.agent)}</dd>
      <dt>for</dt><dd>${esc(receipt.actor.principal)}</dd>
      <dt>session</dt><dd><code>${esc(receipt.actor.session)}</code></dd>
      <dt>policy</dt><dd class="hash" title="${esc(d.policy)}">${short(d.policy, 16)}</dd>
      ${receipt.result ? `<dt>result</dt><dd>${esc(receipt.result.status)}${receipt.result.latencyMs != null ? ` · ${esc(receipt.result.latencyMs)}ms` : ''}</dd>` : ''}
    </dl>

    <h2>Arguments (redacted preview)</h2>
    ${(receipt.action.params.redacted ?? []).length
      ? `<p style="color:var(--muted);font-size:12px;margin:0 0 6px">
           Masked before storage: ${receipt.action.params.redacted.map((t) => `<span class="chip">${esc(t)}</span>`).join('')}
         </p>` : ''}
    ${receipt.action.params.preview === undefined
      ? '<p style="color:var(--muted);font-size:12px">None: this log records commitments only.</p>'
      : `<pre>${esc(JSON.stringify(receipt.action.params.preview, null, 2))}</pre>`}
    <p style="color:var(--muted);font-size:12px">
      The log holds a salted commitment, not the payload:
      <code>${short(receipt.action.params.hash, 20)}</code> over ${esc(receipt.action.params.size)} bytes.
    </p>

    <h2>Chain</h2>
    <dl>
      <dt>this entry</dt><dd class="hash">${short(proof.leaf, 24)}</dd>
      <dt>previous</dt><dd class="hash">${short(receipt.prev, 24)}</dd>
      <dt>signed by</dt><dd class="hash">${esc(receipt.attest.kid)}</dd>
      ${receipt.ref ? `<dt>follows</dt><dd class="hash">${short(receipt.ref, 24)}</dd>` : ''}
    </dl>

    <h2>Inclusion proof</h2>
    <dl>
      <dt>tree size</dt><dd>${esc(proof.treeSize)}</dd>
      <dt>root</dt><dd class="hash">${short(proof.root, 24)}</dd>
      <dt>path</dt><dd>${esc(proof.proof.length)} sibling hashes</dd>
    </dl>
    <pre>${proof.proof.map((h) => esc(h)).join('\n') || '(single-entry tree)'}</pre>
    <p style="color:var(--muted);font-size:12px">
      Anyone can recompute the root from this entry and these hashes.
      Verify it offline with <code>vw prove ${esc(receipt.seq)}</code>.
    </p>`;
}

for (const el of ['q', 'outcome', 'phase']) $(el).oninput = render;
load();
setInterval(load, 4000);
