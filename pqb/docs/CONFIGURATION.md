# The configuration

The research explored the cost/security frontier of this family and froze the result. pqb ships the
point on it that is cheapest overall: **PQB**. There is no row to pick and no parameter to turn.
`pqb configs` prints it; `pqb cost` prints every number with the name of where
it came from.

---

## The numbers

**What a spending transaction costs.** The grind costs about $3 (8 RTX 4090-hours); five measured runs cost $1.06–$3.79, mean $1.98; typically
10-30 minutes. Chain fees: 6,303 vB for locking transaction plus spending transaction, so 6,303 sats at 1 sat/vB.

The research's frozen cost model, which `pqb cost` prints, is more conservative:

| | Grover | grind | grind $ | chain vB | chain $ | total $ | script | opcodes |
|---|---|---|---|---|---|---|---|---|
| **PQB** | 64.05 | 22.82 GPU-h | $6.85 | 6,303 | $5.36 | **$12.21** | 4,696 B | 199/201 |

A hybrid signature scheme: an ECDSA co-signature (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY
OP_CHECKSIGVERIFY`, right after the depth guard) ANDed with the hash-based one-time signature.
The hash-based half is `R = 2` (one pinning stage and two rounds), a PICK+ROLL selection gadget
(each table entry is a dummy signature directly followed by its commitment; `OP_PICK` copies the
commitment for an immediate `OP_EQUALVERIFY`, `OP_ROLL` consumes the signature under it; sound
because no 20-byte push and no item under the table parses as strict DER, which the generator
asserts and `pqb check` checks again), one shared chained HORS table with 160-bit secrets, the `OP_DEPTH`
guard, an `OP_ROLL` fetch of every dummy signature,
every stage terminating in a VERIFY-form opcode, three self-committing menus checked by HORS, with
`OP_SHA1` commitments, independent scalars and no sentinel under their commitment tables. The pinning stage checks its signature and puzzle
first and its menu gate last, and leaves its puzzle's unread `false` on the stack.

GPU-hours are the published unit, RTX 4070 SUPER hours priced at a 4090 rate, because that is what
`pqb cost` prints. Divide by 1.97 for real RTX 4090-hours: 22.82 is about 11.6. The fleet planner,
at the CUDA grinder's measured rates, expects 8.0 (see the end of this page).

`chain vB` is the **combined** footprint: the funding transaction carries the multi-kilobyte
`scriptPubKey` and the spending transaction carries the ~1.5 kB `scriptSig`. Both are charged, because both have to
be mined.

The script is opcode-bound at **199/201** and uses 47% of the byte cap. The co-signature takes 4
of those opcodes; two are left.

---

## NULLFAIL

Each round's puzzle ends with

```
<digest> OP_0 OP_CHECKSIG OP_DROP
```

and the pinning puzzle with the same `OP_CHECKSIG` and no `OP_DROP`. `DERSIG`, a consensus rule,
hard-fails a non-DER signature before the signature is ever checked, so this enforces "the digest is valid DER" (the
puzzle) and nothing else. The `false` that a *valid but non-verifying* signature leaves is
discarded on purpose: dropped in the rounds, and left on the stack in the pinning stage, where
nothing can read it (`CLEANSTACK` is relay policy, and the script already leaves its unopened table
behind). It is also cheaper: `p = 2^-45.43` instead of `2^-46.01`, because it does not also
require the digest's `(r, s)` to yield a recoverable key.

This works **because `NULLFAIL` is a relay policy rule, not a consensus rule**. If `NULLFAIL` ever
became a consensus rule, a nonempty failing signature would have to abort, and these scripts would
become unspendable.

The public key is empty (`OP_0`), because nothing ever verifies against it. Core checks the
signature's encoding (`CheckSignatureEncoding`, where `DERSIG` lives) before the key's
(`CheckPubKeyEncoding`), and the digest's last byte is a random hashtype, which the `STRICTENC`
relay policy rule already rejects first. A 33-byte key here (the generator G, say) would remove
no relay policy dependence and cost 33 script bytes per stage (99 in all).

Variants that refuse that dependence exist on the research frontier: they end their stages with
`OP_CHECKSIGVERIFY` and take a witness-supplied puzzle key instead, for 8% to 32% more grinding.
None of them ships. If you cannot reason about the likelihood of a future `NULLFAIL` soft fork,
this is not the tool to use.

---

## What the parameters mean

They are frozen, not adjustable, but the script does not make sense without them.

| parameter | meaning | why it is where it is |
|---|---|---|
| `n` = 109 | table entries | more entries → more subset entropy per round → fewer re-pins, but ~23 chain bytes each |
| `t` = 8, 9 | reveals per round | more reveals → more entropy, but each is a preimage push (21 bytes in round 0, 33 in round 1), a 34-byte key push and an index, and one more secret published |
| `m` = 6, 12, 4 | accepted key multiplicity | `m = 6` is all encodings × 2 recovery points; `m = 12` needs a small `r` with four recovery points; `m = 4` is four recovery points at one encoding. **`m` is not a discount**: whatever the script accepts, the attacker may use |
| `K` = 12, 16, 16 | menu width | K signatures sharing one `r` (`r = 1` in the pinning menu: `x = 1` is on the curve and `1 + n` is not, so it keeps two recovery points with a 1-byte integer, 32 scriptSig bytes less than a 32-byte `r`). K puzzle attempts per curve multiplication, at 6 opcodes for the pinning menu check and 7 for each round's, plus 20 bytes per commitment |
| ladder `L` = 0 | hash-ladder levels | `H = 2^L` attempts per key at one hash each, each opened by a Lamport preimage. PQB buys its attempts from the menu instead |
| `depth_guard` | `OP_DEPTH <W> OP_EQUALVERIFY` | 2 opcodes instead of `R·t` `OP_MIN` clamps, and it fails *loudly*: get `W` wrong and the honest spending transaction stops verifying, where a wrong clamp cap fails silently. `W` = 62 |
| HORS secrets | 160 bits | the round-0 preimages are 20 bytes and the round-1 preimages their SHA-256. A preimage of a 160-bit commitment costs about 2⁸⁰ under Grover whatever the secret's length, well above the 64.05-bit bound the puzzles set, and every 20-byte secret saves 12 bytes of scriptSig |
| co-signature | P2PKH, `SIGHASH_ALL` | the ECDSA half of the hybrid signature. 4 opcodes and 25 script bytes. The key is derived from the seed under its own label, and only its HASH160 is in the locking script. The signer pins the hashtype, and `pqb check` enforces it, because no opcode is left to |

---

## Chain fees

Chain fees are quoted at **1 sat/vB**: 6,303 sats for locking transaction plus spending transaction, about $5.36 at
$85,000/BTC. To price them at another rate:

```console
$ pqb cost --feerate 5 --btc-usd 78327
```

For reference, the chain footprint computed from the built script and an assembled spending transaction
(a test spending transaction with the puzzle stages stubbed at identical size, compressed puzzle keys) rather
than modelled, funding transaction plus spending transaction:

| | funding tx | spending tx | total |
|---|---|---|---|
| PQB | 4,898 B / 4,817 vB | 1,510 B / 1,510 vB | 6,327 vB |

The spending transaction is assembled offline (`Spend.assemble`, one P2WPKH output; the co-signature's DER length
moves it by a byte). The funding row is a funding transaction measured on regtest (one segwit
input, a change output). That spending transaction has compressed puzzle keys. The pinning and round-0 stages accept three key
encodings, two of them 65 bytes, so on about two thirds of grind solutions each of
those keys is a 66-byte push instead of 34: the expected `scriptSig` is about 1,469 B rather than
1,426, about 43 vB more on chain.

The spending transaction is legacy script with no witness, so **bytes and vbytes are the same number** and you pay
for every one. The funding transaction is the only place a discount appears, and it is not ours: it
is the wallet's own segwit input being discounted, 81 vB here. These come out 0.2-0.4% above the
cost model's `script + scriptSig + 180`.

## Where the numbers come from

`pqb cost --live` re-runs the research cost model next to the frozen figure:

```
  grind, research model  22.82 GPU-hours = $6.85
  ...
  live model agrees to   -0.015%
```

- **Script geometry** (bytes, opcodes, peak stack, scriptSig, FindAndDelete `nFound`) is Bitcoin
  Core's own measurement of the built script and an assembled spending transaction, frozen by
  `tools/freeze_published.py`; `tests/test_reproduction.py` re-checks every figure against Core.
- **Security** is `rc_model.evaluate()`, the live research cost model.
- **Grind and dollars** are that model times the sighash-position correction, cross-checked
  against the research's published table. A SHA-256 midstate makes every 64-byte block
  *before* the first mutated byte free, and the first deleted signature sits about 9% into the
  script, so roughly 90% of the preimage has to be re-hashed on every attempt. The earlier model
  assumed the change landed at the very end. Grind figures rose by 3% to 15%, averaging 9%. No
  security number moved.
- **Exposure** (what a second witness or an extra preimage costs) is `rc_model.grover_after()`,
  the published exposure law.

All the assumptions: **1 sat/vB**, **$85,000/BTC**, **$0.30 per GPU-hour**, every GPU-hour an
**RTX 4070 SUPER** hour priced at RTX 4090 rates. That unit slip is uniform, so the shape of the
bill stands, but a real 4090 is about 1.97× faster than the unit. The grind is about 11.6 hours on
one by the model. The fleet planner (`fleet.expected_hours`) puts it at **8.0 RTX 4090-hours**:
both search each round's space once and re-pin only when it holds no solution, but the planner
uses the CUDA grinder's measured per-stage rates (2.21 / 2.06 / 2.79 hours per solution) where the
research model extrapolates a CPU kernel (about 2.87 / 2.26 / 4.27 after the position correction
and the 1.97 conversion). [OUTSOURCING.md](OUTSOURCING.md) has the measured rates.
