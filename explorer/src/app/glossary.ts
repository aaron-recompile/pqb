// Plain-language definitions: hover tooltips, and the glossary on the How it works page.

import type { Html } from './html.ts';
import { html } from './html.ts';

export const TERMS: Record<string, string> = {
  'post-quantum': 'Spending needs secrets protected by hash functions. A quantum computer can break private keys (Shor’s algorithm) but only speeds up attacks on hashes (Grover’s algorithm).',
  'hybrid signature': 'Every PQB spending transaction carries two signatures, and the script requires both: a hash-based one-time signature, which stops a quantum computer, and an ordinary ECDSA signature by the owner, which stops everyone else however many hash secrets are public.',
  'co-signature': 'The ECDSA half of PQB’s hybrid signature: OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIGVERIFY, an ordinary signature by the owner’s key. The locking script holds only the key’s HASH160; the public key first appears when a spending transaction is published, signed with SIGHASH_ALL.',
  'hybrid-encoded public key': 'A third way to write a public key (prefix 0x06 or 0x07, 65 bytes) that consensus accepts and relay policy (STRICTENC) rejects. Unrelated to the hybrid signature.',
  lock: 'A scriptPubKey of 4.7 to 9.9 kB. Too big for an address, so it is identified by its locking script address (pqb1…, or qsb1… for QSB), built from the SHA-256 of the script.',
  'lock address': 'An address-style name for a post-quantum locking script: the scheme’s prefix (pqb1…, qsb1…) then the SHA-256 of its script plus its type, with a checksum that catches typos. Use it to look the UTXO up. Ordinary wallets can’t pay to it (the script is too big for any address type), so you fund a locking script by paying to the full script.',
  HORS: 'A one-time signature made of hash commitments: to spend, reveal a few of the secrets behind them. Anyone who watches the spending transaction learns only the few you revealed. In the textbook version the message decides which few; here the spender picks them and the puzzles tie the pick to the transaction.',
  'one-time secrets': 'The HORS secrets (and menu entries) a spending transaction has to reveal. Once published they are public, which is why each locking script should be spent exactly once.',
  FindAndDelete: 'A quirk of pre-segwit Bitcoin: before hashing the transaction for a signature check, the signature being checked is deleted from the hashed script. Choosing which dummy signatures to check therefore changes the hash, welding the choice to the transaction.',
  puzzle: 'A hash of a key recovered from the transaction must itself be a valid DER signature: about one try in 2⁴⁶. The spender grinds for it on GPUs. Someone trying to redirect a published spending transaction would have to grind too, with far less freedom.',
  grind: 'The GPU search for puzzle solutions. It contains no secrets, so it can run on rented hardware: about $3 (8 RTX 4090-hours) per spending transaction, which a rented fleet typically finishes in 10 to 30 minutes.',
  'Grover bits': 'Security against a quantum computer. Grover’s algorithm, the best known quantum attack on a hash, halves the exponent: 128 classical bits become 64 Grover bits. 64 Grover bits is NIST Category 1, the same bar as AES-128.',
  pinning: 'The first stage: a signature fixed in the script is checked against a key the spender supplies, which forces that key to be the one recovered from this very transaction. The transaction dictates its own key.',
  round: 'A stage that opens t hash commitments and checks the matching dummy signatures, so FindAndDelete ties the chosen entries to the transaction.',
  'miner-direct': 'Sent straight to a miner instead of through the public mempool, because these transactions break relay policy rules (never consensus rules). It also means they cannot be front-run from the mempool.',
  'transaction digest': 'The 32-byte digest of a transaction (and the script being run) that a signature commits to: BIP 143 and BIP 341’s term, computed by Bitcoin Core’s SignatureHash(). Its last input, the sighash flag, says which parts of the transaction are covered.',
  'unlocking script': 'The scriptSig: what the spender supplies to spend a UTXO. Here that is recovered public keys, revealed secrets, choices of entries and (for PQB) the owner’s ECDSA signature and public key: all data, no logic, which is what relay policy requires of a scriptSig. These are pre-segwit inputs, so there is no witness.',
  consensus: 'Consensus rules decide whether a block is valid. Every node enforces them, so a transaction that breaks one can never be mined. Changing them needs a soft fork.',
  'relay policy': 'Relay policy rules are each node’s own house rules about which transactions it keeps in its mempool and forwards. They are stricter than consensus, and a miner may ignore them. Breaking one only means the transaction must reach a miner another way: it is still valid.',
  NULLFAIL: 'A relay policy rule: a failing signature check must use an empty signature. PQB relies on it staying a relay policy rule and never becoming a consensus rule.',
  'second witness': 'A second spending transaction from the same locking script reveals a second set of secrets, dropping the hash-based half of the signature far below the bar. PQB’s ECDSA co-signature still stops anyone without a quantum computer, but not anyone with one. Broadcast once; never fee-bump.',
};

/** The script vocabulary these locks use, in plain words. Explained wherever it appears (see annotate()). */
export const SCRIPT_TERMS: Record<string, string> = {
  FindAndDelete: 'Before a pre-segwit signature check (OP_CHECKSIG, OP_CHECKMULTISIG) computes the transaction digest, Bitcoin deletes every copy of the signature being checked from the script it hashes. These locking scripts hold one dummy signature per table entry; checking the chosen entries deletes exactly those, so which entries were chosen changes the digest, and with it the recovered key.',
  OP_CHECKSIG: 'Checks a signature against a public key and this transaction’s digest, and pushes true or false.',
  OP_CHECKSIGVERIFY: 'OP_CHECKSIG, but instead of pushing a result it rejects the spending transaction at once if the check fails.',
  OP_CHECKMULTISIG: 'Checks several signatures against several public keys, in order, and pushes true or false. Every signature it is given is removed from the hashed script first (FindAndDelete). It also pops one extra item, a historical off-by-one bug, which must be empty (NULLDUMMY).',
  OP_CHECKMULTISIGVERIFY: 'OP_CHECKMULTISIG, but rejects the spending transaction at once if the check fails instead of pushing a result.',
  OP_ROLL: 'Takes the item n places down the stack and moves it to the top. The spender supplies n, so it lets the unlocking script choose which table entry to use, without any branching in the script.',
  OP_PICK: 'Like OP_ROLL, but copies the item instead of moving it. A copied dummy signature would let the same entry count twice, so these locking scripts always fetch dummy signatures with OP_ROLL. PQB uses OP_PICK only to copy a commitment that OP_EQUALVERIFY checks straight away; the OP_ROLL that follows takes the dummy signature directly under it.',
  OP_DEPTH: 'Pushes how many items are on the stack. Compared with OP_EQUALVERIFY, it checks that the unlocking script has exactly the expected number of items, so nothing extra can be slipped in.',
  OP_EQUALVERIFY: 'Rejects the spending transaction unless the top two items are byte-for-byte equal. It is how a revealed secret is checked against its commitment.',
  OP_HASH160: 'RIPEMD-160 of SHA-256: a 20-byte hash. The table entries are HASH160 (or RIPEMD-160) commitments to the secrets.',
  OP_RIPEMD160: 'The RIPEMD-160 hash, 20 bytes.',
  OP_SHA1: 'The SHA-1 hash, 20 bytes. Used for the small menu commitments.',
  OP_SHA256: 'The SHA-256 hash, 32 bytes. The puzzles take SHA-256 of the recovered key.',
  DER: 'The strict byte encoding Bitcoin requires for signatures (BIP 66): a header, R, a second header, S, then the sighash flag. Anything else fails the whole script, which is what makes a hash that happens to be valid DER a puzzle.',
  'sighash flag': 'A signature’s last byte. It says which parts of the transaction the signature covers: SIGHASH_ALL (everything), SIGHASH_NONE, SIGHASH_SINGLE, optionally with ANYONECANPAY.',
  'SIGHASH_SINGLE bug': 'A legacy quirk: a SIGHASH_SINGLE signature on an input with no output at the same index signs the number 1 instead of the transaction. QSB’s dummy signatures rely on it, so a QSB spending transaction needs more inputs than outputs.',
  NULLDUMMY: 'The extra item OP_CHECKMULTISIG pops must be empty (BIP 147).',
};

/** Displayed names for terms whose key differs from what people read (keys stay stable for term() links). */
export const TERM_LABELS: Record<string, string> = { lock: 'locking script', 'lock address': 'locking script address' };

const ANNOTATE = /\b(FindAndDelete|OP_CHECKMULTISIGVERIFY|OP_CHECKMULTISIG|OP_CHECKSIGVERIFY|OP_CHECKSIG|CHECKMULTISIGVERIFY|CHECKMULTISIG|CHECKSIGVERIFY|CHECKSIG|OP_ROLL|OP_PICK|OP_DEPTH|OP_EQUALVERIFY|OP_HASH160|HASH160|OP_RIPEMD160|OP_SHA1|OP_SHA256|SIGHASH_SINGLE bug|NULLDUMMY|DER|sighash flag)\b/g;
const ANNOTATE_ANY = new RegExp(ANNOTATE.source);
const keyOf = (w: string) => (SCRIPT_TERMS[w] ? w : SCRIPT_TERMS['OP_' + w] ? 'OP_' + w : null);
const SKIP = 'a, button, input, textarea, select, pre, svg, script, style, summary, .term, .disasm, .decomp, .trace, .rawhex, [data-copy], [data-tip], .rp-v, .rp-node, .tip, .gr-live, .gl-term, .sm-kind';

/** Make every script term in ordinary text under root explainable on hover or tap. */
export function annotate(root: Element): void {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode: n => (ANNOTATE_ANY.test(n.nodeValue ?? '') && !(n.parentElement?.closest(SKIP)) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT),
  });
  const nodes: Text[] = [];
  for (let n = walker.nextNode(); n; n = walker.nextNode()) nodes.push(n as Text);
  for (const n of nodes) {
    const text = n.nodeValue ?? '', frag = document.createDocumentFragment();
    let last = 0;
    ANNOTATE.lastIndex = 0;
    for (let m = ANNOTATE.exec(text); m; m = ANNOTATE.exec(text)) {
      const k = keyOf(m[1]);
      if (!k) continue;
      frag.append(text.slice(last, m.index));
      const sp = document.createElement('span');
      sp.className = 'term'; sp.tabIndex = 0; sp.dataset.tip = SCRIPT_TERMS[k]; sp.textContent = m[1];
      frag.append(sp);
      last = m.index + m[1].length;
    }
    if (!last) continue;
    frag.append(text.slice(last));
    n.replaceWith(frag);
  }
}

/** A term with its definition on hover (and on focus, for keyboards). */
export function term(label: string, key = label): Html {
  const def = TERMS[key] ?? TERMS[key.toLowerCase()];
  if (!def) return html`${label}`;
  return html`<span class="term" tabindex="0" data-tip="${def}" aria-label="${label}: ${def}">${label}</span>`;
}
