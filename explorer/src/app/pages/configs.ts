// Compare: PQB next to QSB, repriced live at today's fee rate and BTC price.

import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import type { Html } from '../html.ts';
import { route } from '../state.ts';
import { LATEST } from '../../pq/templates.ts';
import { SCHEME } from '../../pq/brand.ts';
import { FEE_FLOOR, market, pqbCost } from '../pricing.ts';
import { term } from '../glossary.ts';
import { fmtInt, fmtUsd } from '../format.ts';

// QSB's mainnet numbers. The grind is the cheapest public figure (QSB Grinding Benchmark,
// Oct 2026), rounded.
const QSB = {
  chainVb: 10_044 + 1_321,        // funding 43d8d42e… + spend 305a24ff…
  grindUsd: 60,             // the contest's $59, rounded
};

const WORD = ['zero', 'one', 'two', 'three', 'four', 'five', 'six'];
const word = (n: number): string => WORD[n] ?? String(n);

function qsbCard(): Html {
  return html`<section class="card qsb-card"><h2>QSB <span class="muted">· Quantum-Safe Bitcoin (StarkWare)</span></h2>
    <p>The bitcoin sits behind <strong>two tables</strong> of 150 hash commitments, one per round. Spending runs three stages: one that welds the spending transaction to its exact contents, then two rounds, each revealing a few secrets from its own table. Its dummy signatures lean on a quirk of SIGHASH_SINGLE, which is compact but constrains the spending transaction: the input has to come after every output index, so the transaction must keep a fixed shape.</p>
  </section>`;
}

export async function configsPage(ctx: PageCtx): Promise<void> {
  const mkt = await market();
  let fee = mkt.fee;
  const usd = mkt.usd;
  // Always the latest construction version: older versions are decoded, never compared.
  const c = LATEST;

  const draw = () => {
    const pc = pqbCost(fee, usd);
    const pChain = pc.chain;
    const qChain = (Math.ceil(QSB.chainVb * Math.max(FEE_FLOOR, fee)) / 1e8) * usd;
    const row = (label: Html | string, p: Html | string, q: Html | string) => html`<tr><th scope="row">${label}</th><td>${p}</td><td>${q}</td></tr>`;
    ctx.render(html`
    <div class="page-head"><div class="crumbs"><a href="${route(ctx.net)}">Explorer</a> › Compare</div>
      <h1>${SCHEME.name} vs QSB</h1>
      <p class="lede small">This explorer supports two post-quantum constructions. Both work under today’s consensus rules, and both are spent by revealing one-time secrets and solving hash puzzles.</p></div>
    <section class="card">
      <table class="tbl compare"><thead><tr><th></th><th>${SCHEME.name} <span class="muted">· ${SCHEME.long} (Fireblocks)</span></th><th>QSB <span class="muted">· Quantum-Safe Bitcoin (StarkWare)</span></th></tr></thead><tbody>
        ${row('Security', html`<strong>${c.security?.sec_bits.toFixed(0)}</strong> classical bits <div class="sub">${c.security?.grover_bits.toFixed(0)} ${term('Grover bits', 'Grover bits')}</div>`, html`<strong>118</strong> classical bits <div class="sub">59 ${term('Grover bits', 'Grover bits')}</div>`)}
        ${row('GPU grind', html`<strong>~$3</strong>`, html`<strong>~$${QSB.grindUsd}</strong>`)}
        ${row('Chain fees', html`<span id="f-p">${fmtUsd(pChain)}</span> <div class="sub">${fmtInt(pc.vb)} vB</div>`, html`<span id="f-q">${fmtUsd(qChain)}</span> <div class="sub">${fmtInt(QSB.chainVb)} vB</div>`)}
        ${row('Signature', 'hash-based + ECDSA', 'hash-based')}
        ${row('Script size', html`${fmtInt(c.script.bytes)} B <div class="sub">${c.script.opcodes}/201 opcodes</div>`, html`9,923 B <div class="sub">201/201 opcodes</div>`)}
        ${row('Transaction shape', 'any', 'input after every output')}
      </tbody></table>
      <form class="inline reprice-form" id="reprice">
        <label class="repricer">Fee <input id="fee" type="number" min="${FEE_FLOOR}" step="1" value="${Math.round(fee)}"> sat/vB</label>
      </form>
    </section>
    <section class="grid2">
      <div class="card"><h2>${SCHEME.name} <span class="muted">· ${SCHEME.long} (Fireblocks)</span></h2>
        <p>The bitcoin sits behind <strong>one table</strong> of ${c.n} hash commitments. Spending runs ${word(c.stages.length)} stages: one that welds the spending transaction to its exact contents, then ${word(c.rounds)} rounds, each revealing a few of that same table’s secrets, ${c.t.reduce((a, b) => a + b, 0)} in all. Both rounds read the one table, at two different hash depths, which is what keeps the script to about half the size. Before any of it, the owner’s ordinary ECDSA signature is checked against a key hash in the locking script: a ${term('hybrid signature')}, so leaked hash secrets alone can’t move the bitcoin. The transaction itself can take any shape.</p></div>
      ${qsbCard()}
    </section>`);
  };
  draw();

  // Patch the two numbers in place: a full redraw flickers and loses the caret.
  const reprice = () => {
    const pc = pqbCost(fee, usd);
    const qChain = (Math.ceil(QSB.chainVb * Math.max(FEE_FLOOR, fee)) / 1e8) * usd;
    const set = (id: string, v: string) => {
      const el = document.getElementById(id);
      if (!el || el.textContent === v) return;
      el.textContent = v;
      el.classList.remove('flash');
      void (el as HTMLElement).offsetWidth;          // restart the animation
      el.classList.add('flash');
    };
    set('f-p', fmtUsd(pc.chain));
    set('f-q', fmtUsd(qChain));
  };
  ctx.onInput((_e, t) => {
    if (t.id === 'fee') fee = Math.max(FEE_FLOOR, Number((t as HTMLInputElement).value) || fee);
    else return;
    reprice();
  });
}
