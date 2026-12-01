// How it works: a visual explainer for someone who has never heard of QSB or HORS.
// Eight chapters, each one idea and one picture, then the glossary.

import type { PageCtx } from '../main.ts';
import { extLink, html, trusted } from '../html.ts';
import type { Html } from '../html.ts';
import { route } from '../state.ts';
import { SCRIPT_TERMS, TERMS, TERM_LABELS } from '../glossary.ts';
import { SCHEME } from '../../pq/brand.ts';
import { icon } from '../fx/icons.ts';
import { grindMarkup, mountGrinds } from '../fx/grind.ts';
import { enhancers } from '../fx/effects.ts';
import { PQB_GRIND_4090_HOURS } from '../pricing.ts';

enhancers.push(root => mountGrinds(root));

// ── illustrations (static SVG, no data) ──────────────────────────────────────────────────────

const svgThreat = trusted(`<svg viewBox="0 0 520 220" class="ill ill-lg" role="img" aria-label="A quantum computer turns a public key into its private key, but only weakens a hash">
  <g font-family="var(--font)" font-size="13">
    <rect x="8" y="20" width="154" height="64" rx="12" class="ill-box"/><text x="85" y="48" text-anchor="middle" class="ill-t">public key</text><text x="85" y="68" text-anchor="middle" class="ill-s">visible on chain</text>
    <path d="M168 52 H290" class="ill-arrow-bad"/><text x="229" y="42" text-anchor="middle" class="ill-bad">Shor’s algorithm</text>
    <rect x="298" y="20" width="214" height="64" rx="12" class="ill-box-bad"/><text x="405" y="48" text-anchor="middle" class="ill-t">private key</text><text x="405" y="68" text-anchor="middle" class="ill-bad">✖ recovered: UTXOs stolen</text>
    <rect x="8" y="136" width="154" height="64" rx="12" class="ill-box"/><text x="85" y="164" text-anchor="middle" class="ill-t">hash</text><text x="85" y="184" text-anchor="middle" class="ill-s">SHA-256, RIPEMD-160</text>
    <path d="M168 168 H290" class="ill-arrow-ok"/><text x="229" y="158" text-anchor="middle" class="ill-ok">Grover’s algorithm</text>
    <rect x="298" y="136" width="214" height="64" rx="12" class="ill-box-ok"/><text x="405" y="164" text-anchor="middle" class="ill-t">still out of reach</text><text x="405" y="184" text-anchor="middle" class="ill-ok">✔ only a square-root speed-up</text>
  </g></svg>`);

function svgTable(): Html {
  // the PQB table: 109 entries. A spend reveals 8 in round 1, then 9 more in round 2; they
  // stay lit as the next ones appear, and the whole picture fades out together to loop.
  const r0 = [3, 11, 19, 27, 41, 53, 76, 97], r1 = [7, 22, 35, 48, 60, 69, 84, 91, 104];
  const LOOP = 11, EACH = 0.45, R1 = 4.6;
  const at = new Map<number, [number, string]>([...r0.map((k, i) => [k, [0.6 + i * EACH, 'r0']] as const), ...r1.map((k, i) => [k, [R1 + i * EACH, 'r1']] as const)]);
  let cells = '', css = '';
  for (let i = 0; i < 109; i++) {
    const x = 6 + (i % 19) * 27, y = 8 + Math.floor(i / 19) * 27;
    const a = at.get(i);
    // revealed cells get a lit copy on top that fades in
    cells += `<rect x="${x}" y="${y}" width="22" height="22" rx="5" class="ill-cell"/>`;
    if (a) cells += `<rect x="${x}" y="${y}" width="22" height="22" rx="5" class="ill-cell ill-cell-on ill-${a[1]} ill-c${i}"/>`;
    if (a) {
      const p = (a[0] / LOOP) * 100;
      css += `@keyframes ill-k${i}{0%,${p.toFixed(1)}%{opacity:0}${(p + 4).toFixed(1)}%,93%{opacity:1}100%{opacity:0}}.ill-c${i}{animation:ill-k${i} ${LOOP}s ease-out infinite}`;
    }
  }
  return trusted(`<svg viewBox="0 0 520 170" class="ill" role="img" aria-label="A table of 109 hashed secrets; a spending transaction reveals 8, then 9 more">
    <style>.ill-cell-on{opacity:0}${css}@media (prefers-reduced-motion: reduce){.ill-cell-on{animation:none!important;opacity:1}}</style>
    ${cells}
</svg>`);
}

const svgPin = trusted(`<svg viewBox="0 0 560 222" class="ill ill-lg" role="img" aria-label="Pinning: the transaction and a fixed signature decide a key; its SHA-256 must read as a signature">
  <g font-family="var(--font)" font-size="12.5">
    <rect x="8" y="16" width="180" height="58" rx="12" class="ill-box"/><text x="98" y="41" text-anchor="middle" class="ill-t">this transaction’s digest</text><text x="98" y="60" text-anchor="middle" class="ill-s">nLockTime, nSequence, …</text>
    <rect x="8" y="112" width="180" height="58" rx="12" class="ill-box"/><text x="98" y="137" text-anchor="middle" class="ill-t">a fixed signature</text><text x="98" y="156" text-anchor="middle" class="ill-s">in the locking script</text>
    <path d="M190 45 C 208 45, 206 86, 222 86" class="ill-arrow"/><path d="M190 141 C 208 141, 206 100, 222 100" class="ill-arrow"/>
    <rect x="224" y="62" width="150" height="62" rx="12" class="ill-box-accent"/><text x="299" y="87" text-anchor="middle" class="ill-t">the recovered key</text><text x="299" y="106" text-anchor="middle" class="ill-s">CHECKSIGVERIFY ✔</text>
    <path d="M376 93 H396" class="ill-arrow"/>
    <rect x="398" y="62" width="154" height="62" rx="12" class="ill-box"/><text x="475" y="87" text-anchor="middle" class="ill-t">SHA-256 of that key</text><text x="475" y="106" text-anchor="middle" class="ill-s">32 bytes</text>
    <path d="M475 126 V150" class="ill-arrow"/>
    <rect x="370" y="152" width="182" height="62" rx="12" class="ill-box-ok"/><text x="461" y="177" text-anchor="middle" class="ill-t">…read as a signature</text><text x="461" y="196" text-anchor="middle" class="ill-ok">fits about 1 in 2⁴⁶</text>
  </g></svg>`);

const svgRounds = trusted(`<svg viewBox="0 0 560 182" class="ill ill-lg" role="img" aria-label="The entries picked decide which dummy signatures are cut, which changes the hash and the key">
  <g font-family="var(--font)" font-size="12.5">
    <rect x="8" y="18" width="160" height="58" rx="12" class="ill-box-accent"/><text x="88" y="43" text-anchor="middle" class="ill-t">entries you pick</text><text x="88" y="62" text-anchor="middle" class="ill-s">and reveal: 7 · 41 · 88 …</text>
    <path d="M170 47 H200" class="ill-arrow"/>
    <rect x="202" y="18" width="166" height="58" rx="12" class="ill-box"/><text x="285" y="43" text-anchor="middle" class="ill-t">their dummies cut</text><text x="285" y="62" text-anchor="middle" class="ill-s">by FindAndDelete</text>
    <path d="M370 47 H400" class="ill-arrow"/>
    <rect x="402" y="18" width="150" height="58" rx="12" class="ill-box"/><text x="477" y="43" text-anchor="middle" class="ill-t">a new hash</text><text x="477" y="62" text-anchor="middle" class="ill-s">of the shorter script</text>
    <path d="M477 78 V104" class="ill-arrow"/>
    <rect x="360" y="106" width="192" height="58" rx="12" class="ill-box-accent"/><text x="456" y="131" text-anchor="middle" class="ill-t">a new recovered key</text><text x="456" y="150" text-anchor="middle" class="ill-s">recovered, as in pinning</text>
    <path d="M358 135 H348" class="ill-arrow"/>
    <rect x="112" y="106" width="234" height="58" rx="12" class="ill-box-ok"/><text x="229" y="131" text-anchor="middle" class="ill-t">its SHA-256 read as a signature</text><text x="229" y="150" text-anchor="middle" class="ill-ok">another 1 in 2⁴⁶</text>
  </g></svg>`);

const svgChain = trusted(`<svg viewBox="0 0 560 176" class="ill ill-lg" role="img" aria-label="One commitment is two hashes of a secret: round 1 reveals the secret and the script runs both hashes, round 2 reveals the middle value and the script runs only the last hash">
  <g font-family="var(--font)" font-size="12.5">
    <rect x="8" y="18" width="130" height="60" rx="12" class="ill-box"/><text x="73" y="43" text-anchor="middle" class="ill-t">secret</text><text x="73" y="62" text-anchor="middle" class="ill-s">known to the owner</text>
    <path d="M140 48 H203" class="ill-arrow"/><text x="171" y="38" text-anchor="middle" class="ill-s" font-size="11.5">SHA-256</text>
    <rect x="205" y="18" width="150" height="60" rx="12" class="ill-box-accent"/><text x="280" y="43" text-anchor="middle" class="ill-t">middle value</text><text x="280" y="62" text-anchor="middle" class="ill-s">SHA-256 of the secret</text>
    <path d="M357 48 H426" class="ill-arrow"/><text x="391" y="38" text-anchor="middle" class="ill-s" font-size="11.5">RIPEMD-160</text>
    <rect x="428" y="18" width="124" height="60" rx="12" class="ill-box-ok"/><text x="490" y="43" text-anchor="middle" class="ill-t">commitment</text><text x="490" y="62" text-anchor="middle" class="ill-s">one table entry</text>
    <path d="M73 94 v8 H490 v-8" class="ill-brace ill-s"/><text x="552" y="122" text-anchor="end" class="ill-t">Round 1: the secret</text>
    <path d="M280 138 v8 H490 v-8" class="ill-brace ill-s"/><text x="552" y="166" text-anchor="end" class="ill-t">Round 2: the middle value</text>
  </g></svg>`);

function svgPuzzle(): Html {
  // the real digest that solved the pinning puzzle of the mainnet QSB spend (305a24ff…)
  const hex = '301d020b136a32e061af495ec20443020e5f9b091a78bcb4d2756b58c06d0138';
  const bytes = hex.match(/../g)!;
  const role = (i: number) => (i < 4 ? 'hdr' : i < 15 ? 'r' : i < 17 ? 'shdr' : i < 31 ? 's' : 'ht');
  const cell = (i: number) => {
    const x = 4 + (i % 16) * 32, y = i < 16 ? 22 : 104;
    return `<rect x="${x}" y="${y}" width="29" height="28" rx="6" class="ill-b-${role(i)}"/><text x="${x + 14.5}" y="${y + 18.5}" text-anchor="middle" class="ill-mono">${bytes[i]}</text>`;
  };
  const brace = (x0: number, x1: number, y: number, label: string, cls: string, anchor: 'start' | 'middle' | 'end' = 'middle') =>
    `<path d="M${x0} ${y} v5 H${x1} v-5" class="ill-brace ${cls}"/><text x="${anchor === 'start' ? x0 : anchor === 'end' ? x1 : (x0 + x1) / 2}" y="${y + 19}" text-anchor="${anchor}" class="${cls}">${label}</text>`;
  const cx = (i: number) => 4 + (i % 16) * 32;
  return trusted(`<svg viewBox="0 0 520 172" class="ill" role="img" aria-label="The parts of a signature, on a real winning SHA-256 of a recovered key">
    <g font-family="var(--mono)" font-size="12">${bytes.map((_, i) => cell(i)).join('')}</g>
    <g font-family="var(--font)" font-size="11.5">
      ${brace(cx(0), cx(3) + 29, 54, 'header · 1 in 330 million', 'ill-ok')}
      ${brace(cx(4) + 4, cx(14) + 25, 54, 'R: any 11 bytes (the header said 0b)', 'ill-s')}
      ${brace(cx(15), cx(15) + 29, 54, 'S’s tag', 'ill-warn', 'end')}
      ${brace(cx(16), cx(16) + 29, 136, 'S’s length', 'ill-warn', 'start')}
      ${brace(cx(17) + 4, cx(30) + 25, 136, 'S: 14 bytes', 'ill-s')}
      ${brace(cx(31), cx(31) + 29, 136, 'sighash flag', 'ill-s', 'end')}
    </g></svg>`);
}

const svgLife = trusted(`<svg viewBox="0 0 560 150" class="ill ill-lg" role="img" aria-label="Fund, then grind, then spend">
  <g font-family="var(--font)" font-size="12.5">
    <rect x="5" y="30" width="166" height="80" rx="14" class="ill-box-accent"/><text x="88" y="62" text-anchor="middle" class="ill-t">Funding Transaction</text><text x="88" y="82" text-anchor="middle" class="ill-s">send BTC to the script</text><text x="88" y="98" text-anchor="middle" class="ill-s">~5 kB, sent to a miner</text>
    <path d="M173 70 H195" class="ill-arrow"/>
    <rect x="197" y="30" width="166" height="80" rx="14" class="ill-box"/><text x="280" y="62" text-anchor="middle" class="ill-t">Grind</text><text x="280" y="82" text-anchor="middle" class="ill-s">3 puzzles, ~2⁴⁶ tries each</text><text x="280" y="98" text-anchor="middle" class="ill-s">rented GPUs, no secrets</text>
    <path d="M365 70 H387" class="ill-arrow"/>
    <rect x="389" y="30" width="166" height="80" rx="14" class="ill-box-ok"/><text x="472" y="62" text-anchor="middle" class="ill-t">Spending Transaction</text><text x="472" y="82" text-anchor="middle" class="ill-s">reveal the secrets, once</text><text x="472" y="98" text-anchor="middle" class="ill-s">~1.5 kB, sent to a miner</text>
  </g></svg>`);

const svgHybrid = trusted(`<svg viewBox="0 0 560 150" class="ill ill-lg" role="img" aria-label="A spending transaction needs the hash-based witness and the ECDSA signature">
  <g font-family="var(--font)" font-size="12.5">
    <rect x="10" y="10" width="200" height="56" rx="14" class="ill-box-accent"/><text x="110" y="34" text-anchor="middle" class="ill-t">Hash-based witness</text><text x="110" y="52" text-anchor="middle" class="ill-s">stops a quantum computer</text>
    <rect x="10" y="84" width="200" height="56" rx="14" class="ill-box"/><text x="110" y="108" text-anchor="middle" class="ill-t">ECDSA signature</text><text x="110" y="126" text-anchor="middle" class="ill-s">stops everyone else</text>
    <path d="M212 38 C 280 38, 280 75, 330 75" class="ill-arrow"/><path d="M212 112 C 280 112, 280 75, 330 75" class="ill-arrow"/>
    <text x="270" y="80" text-anchor="middle" class="ill-t">and</text>
    <rect x="340" y="45" width="210" height="60" rx="14" class="ill-box-ok"/><text x="445" y="70" text-anchor="middle" class="ill-t">Spending transaction</text><text x="445" y="88" text-anchor="middle" class="ill-s">valid only with both</text>
  </g></svg>`);

// ── page ─────────────────────────────────────────────────────────────────────────────────────

function chapter(n: number, title: string, lead: string, ill: Html, body: Html): Html {
  return html`<section class="chapter">
    <div class="ch-text">
      <h2>${title}</h2>
      <p class="ch-lead">${lead}</p>
      ${body}
    </div>
    <div class="ch-art">${ill}</div>
  </section>`;
}

export async function learnPage(ctx: PageCtx): Promise<void> {
  const net = ctx.net;
  ctx.render(html`
  <section class="learn-hero">
    <div class="kicker">How it works</div>
    <h1 class="display">A Bitcoin locking script that a <span class="shine">quantum computer</span> can’t break</h1>
    <p class="lede">Every ordinary bitcoin is protected by a private key. A large enough quantum computer could work that key out. These locking scripts are opened with hash secrets, which it can’t, and they work with the Bitcoin rules that exist today, with no upgrade to the network. A ${SCHEME.name} locking script asks for an ordinary signature as well, so it is never weaker than a normal address.</p>
  </section>

  ${chapter(1, 'The threat', 'Quantum computers can break ECDSA private keys, but not hashes.', svgThreat,
    html`<p>When you spend an ordinary UTXO, you reveal its public key. With Shor’s algorithm, a big enough quantum computer could turn that public key back into the private key and take the UTXOs. Hash functions are different. The best known quantum attack on them, Grover’s algorithm, only takes a square root off the work: a search that needs 2¹²⁸ tries on a normal computer still needs about 2⁶⁴ steps on a quantum one, each far slower than a GPU’s. That’s what the “Grover bits” figures in this explorer measure.</p>
      <p>So the goal is a locking script that cannot be opened without <strong>hash secrets</strong>, whatever happens to the private key.</p>`)}

  ${chapter(2, 'Lock with hashes, not a public key', 'Like a sheet of one-time passwords.', html`${svgTable()}<p class="ill-cap ill-legend"><span><i class="sw sw-r0"></i>round 1: 8 revealed</span> <span><i class="sw sw-r1"></i>round 2: 9 more, 17 of 109 in all</span></p>`,
    html`<p>The locking script holds a table of hashes of secrets that only the owner knows: 109 of them in a ${SCHEME.name} locking script. To spend, the owner reveals a few, 8 and then 9 more; anyone can check that each one hashes to its commitment. This is the core of a hash-based one-time signature; the textbook version is called HORS.</p>
      <p>Someone watching the spending transaction learns only the handful of secrets that were revealed. That is also why each locking script should be spent <strong>exactly once</strong>: a second spending transaction would reveal more.</p>`)}

  ${chapter(3, 'Pinning: this transaction, and no other', 'Revealed secrets must be useless in any other transaction.', html`${svgPin}<p class="ill-cap">Change anything in the transaction and the key changes, so the search for a fitting one starts over.</p>`,
    html`<p>Before a spending transaction is mined, whoever sees it could copy its revealed secrets into a transaction that pays themselves. Pinning makes every check in the locking script depend on this exact transaction, so a copy with any change fails.</p>
      <p>Script can’t read the transaction, so the locking script uses signatures. It holds a fixed <em>signature</em> and the spender supplies a <em>public key</em>; a signature covers the transaction’s hash, so only one key fits, and OP_CHECKSIGVERIFY confirms it. The locking script then checks the SHA-256 of that key <em>as if it were a signature</em>, which a random hash is only about once in 2⁴⁶. The spender varies nLockTime and nSequence until it fits. A copier who changes the destination changes the key and must search again.</p>
      <p class="credit">The ability to introspect the spending transaction from inside a script, with no change to Bitcoin, was discovered in Robin Linus’s ${extLink('https://robinlinus.com/binohash.pdf', '“Binohash: Transaction Introspection Without Softforks”')} (2026).</p>`)}

  ${chapter(4, 'The puzzle', 'What “reads as a signature” means, byte by byte.', html`<p class="ill-cap ill-cap-top">The SHA-256 that passed the mainnet QSB spending transaction’s pinning check. Every part fits:</p>${svgPuzzle()}<p class="ill-cap"><span class="ill-warn-t">S’s tag (02) and length must land exactly where R ends: another 1 in 70,000. S must also not be negative: another 1 in 2.</span> Together: about 1 in 2<sup>45.4</sup> tries. That search is the grind.</p>`,
    html`<p>A signature is a small structure, and Bitcoin checks every part of it: a header saying “a sequence, this long, starting with an integer R of this length”, then R, then a second header for the integer S exactly where R ends, then S, then one byte, the sighash flag, saying which parts of the transaction a signature covers. Neither R nor S may be negative.</p>
      <p>A random hash gets the first header right about once in 330 million tries: a laptop GPU does that in a second or two. S’s tag and length landing in exactly the right place is another 1 in about 70,000, and S being non-negative another 1 in 2. Together that’s about once in 2⁴⁵·⁴ tries. The spender needs three such hits, one for pinning and one per round: about ${PQB_GRIND_4090_HOURS.toFixed(0)} RTX 4090-hours for a ${SCHEME.name} spending transaction, counting the re-pins, which a fleet of rented GPUs typically gets through in 10 to 30 minutes.</p>`)}

  <section class="card grind-card">${grindMarkup()}</section>

  ${chapter(5, 'Rounds: the choice of secrets is part of the puzzle', 'The spender picks the entries, and the pick changes the transaction’s hash.', html`${svgRounds}<p class="ill-cap">Each round, the spender tries choices of entries until one fits. A copier holds only the secrets already revealed, so the choices are fixed. Only the transaction can change, and that redraws every puzzle.</p>`,
    html`<p>After pinning come two rounds. In each, the spender reveals secrets from the table, and each chosen entry’s dummy signature is cut out of the script (a legacy rule called FindAndDelete) before the transaction is hashed again. So the choice of entries changes the hash, which changes the recovered key, whose SHA-256 must again read as a signature. (In textbook HORS the message would decide which secrets to reveal. Script can’t work that out, so the spender chooses and the puzzle checks the choice.)</p>
      <p>That’s the second and third search, this time over choices of entries. The spender solves the three puzzles one after another, so the work adds up: about 2⁴⁷ tries in all. A copier gets no such shortcut. The published secrets fix every choice of entries, so the only thing left to change is the transaction, and each change redraws all three puzzles at once. The odds multiply to about 1 in 2¹²⁸, or 2⁶⁴ steps on a quantum computer.</p>`)}

  ${chapter(6, 'One table, two rounds', 'Each commitment can be opened at two depths, so one table serves both rounds.', html`${svgChain}<p class="ill-cap">Hashes only run forwards. The middle value tells you nothing about the secret, but the secret gives you the middle value. Both are checked against the same commitment, so the table is written into the script only once.</p>`,
    html`<p>Giving each round its own table would pay for every commitment twice. QSB does this, with two tables of 150. ${SCHEME.name} has a single table of 109, which is a large part of why its script is about half the size.</p>
      <p>The trick is that a commitment is two hashes in a row, SHA-256 and then RIPEMD-160, so every entry has a middle value in between. Round 1 opens an entry by revealing the original secret, and the script runs both hashes. Round 2 opens a different entry by revealing its middle value, and the script runs only the last hash. Either way the result has to match the table, so one table serves both rounds.</p>
      <p>Hashes only run forwards: the secret gives you the middle value, but the middle value tells you nothing about the secret. That is why the one-time secrets map marks round 2 entries “one level up”. Each round opens different entries, 8 and then 9 more, so nothing is revealed twice.</p>`)}

  ${chapter(7, 'A hybrid signature', 'Hash secrets and an ordinary ECDSA signature, both required.', html`${svgHybrid}<p class="ill-cap">Each half covers the other’s weakness. Breaking one is not enough.</p>`,
    html`<p>A ${SCHEME.name} locking script starts with the oldest check in Bitcoin: OP_DUP OP_HASH160 &lt;hash&gt; OP_EQUALVERIFY OP_CHECKSIGVERIFY. The owner’s public key has to hash to the value in the locking script, and the owner’s ECDSA signature has to cover the whole transaction. Only after that does the hash-based part run. Combining a classical signature with a post-quantum one like this is called a <strong>hybrid signature scheme</strong>: a forger has to break both.</p>
      <p>The two halves fail in different ways. A quantum computer could work out the ECDSA key once a spending transaction has shown its public key, but it cannot open the hash secrets. A one-time signature weakens if a locking script is spent twice, because a second spending transaction publishes more secrets; but no one without a quantum computer can produce the ECDSA signature, however many secrets are out. So leaked secrets, a second payment to the same locking script, or a mistake in the hash-based part all still leave the bitcoin behind an ordinary signature.</p>
      <p>The locking script holds only the key’s HASH160, so the public key first appears in the spending transaction, the way a normal address works.</p>`)}

  ${chapter(8, 'The life of a post-quantum UTXO', 'Two transactions, with a search in between.', svgLife,
    html`<p>Bitcoin has two rulebooks. <strong>Consensus rules</strong> decide whether a block is valid: break one and the whole network rejects the block, so the transaction can never be mined at all. <strong>Relay policy rules</strong> are each node’s own house rules about what it will forward to its peers: stricter than consensus, and no miner is bound by them.</p>
      <p>Both of these transactions obey consensus in full, and break relay policy. So ordinary nodes won’t pass them along, and they are handed straight to a miner instead. They are completely valid Bitcoin transactions, and once mined, they are as final as any other.</p>`)}

  <section class="chapter chapter-two">
    <div class="ch-text">
      <h2>Two designs</h2>
      <p class="ch-lead">Same idea, different trade-offs.</p>
    </div>
    <div class="two-designs">
      <div class="design"><span class="badge b-pq">${SCHEME.name}</span><h3>${SCHEME.long} <span class="muted">(Fireblocks)</span></h3><p>${SCHEME.summary}</p></div>
      <div class="design"><span class="badge b-qsb">QSB</span><h3>Quantum-Safe Bitcoin <span class="muted">(StarkWare)</span></h3>
        <p>A 9.9 kB locking script opened with one-time hash secrets rather than an ECDSA key. Two rounds over two tables of 150 commitments, first spent on mainnet in August 2026.</p></div>
    </div>
    <p class="ch-links"><a class="pill-link" href="${route(net, 'configs')}">Compare them side by side ${icon.arrow()}</a></p>
  </section>

  <section class="card">
    <h2>The script’s building blocks</h2>
    <p class="muted small panel-lede">The opcodes and rules these locking scripts are built from, in plain words. Wherever one appears on this site, hover or tap it for the same explanation.</p>
    <div class="glossary-grid">${Object.entries(SCRIPT_TERMS).map(([k, v]) => html`<div class="gl-item"><div class="gl-term mono">${k}</div><div class="gl-def">${v}</div></div>`)}</div>
  </section>

  <section class="card">
    <h2>Glossary</h2>
    <div class="glossary-grid">${Object.entries(TERMS).map(([k, v]) => html`<div class="gl-item"><div class="gl-term">${TERM_LABELS[k] ?? k}</div><div class="gl-def">${v}</div></div>`)}</div>
  </section>`);
}
