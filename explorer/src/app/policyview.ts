// The "Relay policy" tab: consensus rules decide whether a block is valid, relay policy rules
// whether a node forwards a transaction. Post-quantum transactions obey the first and break
// some of the second, so they reach a miner directly.

import type { PolicyCheck, PolicyReport } from '../btc/policy.ts';
import { badge } from './components.ts';
import type { Html } from './html.ts';
import { html } from './html.ts';

function rulebooks(): Html {
  return html`<div class="rulebooks">
    <p><strong>Consensus rules</strong> decide whether a block is valid. Every node enforces them,
      so a transaction that breaks one can never be mined.</p>
    <p><strong>Relay policy rules</strong> are each node&rsquo;s own house rules about what it keeps
      in its mempool and passes on. They are stricter than consensus, and a miner is free to
      ignore them.</p>
  </div>`;
}

function verdict(p: PolicyReport, what: 'spend' | 'funding'): Html {
  const n = p.checks.length, broken = p.violations.length;
  const subject = what === 'spend' ? 'This spending transaction' : 'This transaction';
  if (!broken) {
    return html`<p>${subject} follows every rule below, so nodes relay it like any other
      transaction.</p>`;
  }
  const because = what === 'spend'
    ? html`its unlocking script isn&rsquo;t a form ordinary nodes pass on`
    : html`it pays into a bare script, which ordinary nodes don&rsquo;t recognise`;
  return html`<p>${subject} follows the consensus rules in full. It breaks ${broken} of the ${n}
    relay policy rules below, because ${because}.</p>
    <p>So it doesn&rsquo;t travel over the peer-to-peer network. Instead it is sent directly to a
      miner.</p>`;
}

/** Broken rules first, then the passes, so the list is all of Core's relay policy rules. */
export function policyPanel(p: PolicyReport, what: 'spend' | 'funding'): Html {
  const n = p.checks.length;
  const breaks = p.checks.filter(c => !c.ok), passes = p.checks.filter(c => c.ok);
  const row = (c: PolicyCheck) => html`<tr class="${c.ok ? 'pol-pass' : 'pol-break'}"><td>${c.label}<div class="sub mono">${c.rule}</div></td><td>${c.ok ? badge('passes', 'b-ok') : badge('breaks', 'b-warn')}</td><td>${c.why}</td><td class="small">${c.error ?? ''}</td></tr>`;
  const group = (cls: string, head: string, note: string, rows: PolicyCheck[]) => rows.length
    ? html`<tbody class="${cls}"><tr class="pol-gh"><th colspan="4" scope="colgroup">${head}${note ? html` <span class="pol-note">${note}</span>` : ''}</th></tr>${rows.map(row)}</tbody>`
    : html``;
  return html`<div class="panel-lede policy-lede">${rulebooks()}${verdict(p, what)}</div>
  <table class="tbl compact pol"><thead><tr><th>Relay policy rule</th><th>Result</th><th>What it requires</th><th>Why it fails here</th></tr></thead>
  ${group('pol-breaks', `Breaks ${breaks.length} of ${n}`, 'each rule tested on its own, so none hides another', breaks)}
  ${group('pol-passes', `Passes ${passes.length} of ${n}`, '', passes)}
  </table>`;
}
