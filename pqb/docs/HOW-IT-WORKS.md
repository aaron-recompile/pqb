# How it works

The README has the short version. This is the walk-through, with the script in front of you.

```console
$ pqb inspect PQB
$ pqb inspect PQB --disasm --section "round 0"
```

---

## The problem

A large quantum computer breaks ECDSA. Any bitcoin whose public key has been exposed (spent
P2PKH, P2PK, Taproot) becomes stealable by whoever runs one. The long-term answer is a soft fork
adding post-quantum signatures, and that will take years.

A narrower question can be answered today: **with only the rules already live on mainnet, can you
lock bitcoin so that spending it needs hash secrets, which a quantum computer does not break?** Yes.
The spending transaction obeys every consensus rule but breaks several relay policy rules, so ordinary nodes don't
relay it; it goes directly to a miner, and any miner can include it in a block. This is PQB
(Post-Quantum Bitcoin), the one configuration pqb builds. It is a **hybrid signature scheme**: the
hash-based one-time signature below AND an ordinary ECDSA co-signature (the last section), both
checked by one script.

---

## Trick 1: the transaction mints its own key

`OP_CHECKSIG` pops a public key and a signature and checks the signature against the current
transaction's signature hash. Normally: key in the script, signature in the witness. Invert it.
Signature in the script, **key** from the witness.

ECDSA key recovery: given `(r, s)` and message hash `z`,

```
P = r⁻¹ (sR - zG)        where R = lift_x(r), two choices of y parity
```

`r` and `s` are fixed by the script. `z` is the spending transaction's signature hash. So `P` is a
**function of the transaction**: two keys, or four for a small `r` where both `x = r` and
`x = r + n` are on the curve. The spender does not choose it.

```
$ pqb inspect PQB --disasm --section pinning | head -3
--- pinning ---
    29  OP_2DUP                      pin: copy (menu entry, key_nonce)
    30  OP_CHECKSIGVERIFY            pin: key_nonce := Recover(menu entry, z_pin)
```

Note `OP_CHECKSIGVERIFY`, not `OP_CHECKSIG`. That matters; see "Why every stage ends in VERIFY"
below.

## Trick 2: HORS-style commitments

Hash functions survive quantum computers: Grover halves their security bits but doesn't break
them.
The script carries a table of `n` hash commitments, in the style of the HORS one-time signature:
reveal `t` preimages to spend.

`PQB` has `n = 109` and `t = 8, 9`. You know every preimage. An attacker who watches one spending transaction
learns 17 of them, so the only choices they can reveal are the same 8 and 9 entries. Textbook HORS
derives the subset from the message. Script cannot, so the spender picks it, and the puzzles
(tricks 1 and 3) tie the pick to this transaction. The only thing left for an attacker to change is
the transaction, and every change redraws all three puzzles at once.

One table serves both rounds. `OP_HASH160` is `RIPEMD160(SHA256(x))`, so a commitment opens two
ways: `OP_HASH160` plus the secret, or `OP_RIPEMD160` plus `SHA256(secret)`. Round 0 opens at one
rung, round 1 at the next, at zero extra opcodes and zero setup.

## Trick 3: FindAndDelete

The fingerprint is a 32-byte hash; the selection is small integers; **Bitcoin Script cannot take a
byte out of a hash.** No substring, no slice, arithmetic opcodes reject inputs over 4 bytes. That
is why this is hard, and why the grind exists.

Workaround: `FindAndDelete`. In pre-segwit scripts, before Bitcoin hashes the script for a signature
check, it **removes the signature being checked** from the copy it hashes.

- store dummy signatures alongside the commitments;
- to select 7, 41, 88, check (therefore delete) dummy signatures 7, 41, 88;
- `z` changes, so the recovered key changes, and so does everything downstream.

The three `sighash stage N` lines `pqb sign` prints are the same transaction hashed three times,
with different dummies deleted each time.

```
$ pqb inspect PQB --disasm --section "round 0"
  ...
  4015  OP_ROLL                      sel0.0 index
  4016  OP_DUP                       sel0.0 dup index
  4017  OP_PICK                      sel0.0 copy commitment
  4018  PUSH2   0e01                 sel0.0 preimage:depth
  4021  OP_ROLL                      sel0.0 preimage
  4022  OP_HASH160                   sel0.0 rung(1)
  4023  OP_EQUALVERIFY               sel0.0 bind commitment
  4024  OP_ROLL                      sel0.0 fetch dummy signature
  ...
  4174  OP_CHECKMULTISIGVERIFY       r0 CHECKMULTISIGVERIFY
```

Seven opcodes to fetch one entry; it cannot be done in six. Two exhaustive searches, roughly ten
billion script executions, every candidate run through Bitcoin Core rather than simulated, found
nothing below seven. `OP_PICK` and `OP_ROLL` are the only opcodes that turn a stack value into a
*position*, and each consumes exactly one value. Fetching two paired objects with one index needs
two of them plus two copies of the index, then lift, hash, compare. The seventh opcode is the price
of not having a trusted setup.

Each table entry is a dummy signature immediately followed by its commitment. `OP_PICK` copies the
commitment, `OP_EQUALVERIFY` binds that copy to the revealed preimage at once, and the final
`OP_ROLL`, at the same index, reaches one item deeper and consumes the dummy signature directly
under it. A copy is normally the danger: the commitment stays on the stack and could be named again.
Naming it again makes that last `OP_ROLL` hand `OP_CHECKMULTISIG` whatever now sits under it, a
neighbouring 20-byte commitment or the floor marker under the table, as a signature. None of those
parses as a strict-DER signature, so DERSIG fails the spending transaction. The generator refuses any script
where one would, a 2⁻⁴⁰ event, and `pqb check` checks it again. That is what keeps "FindAndDelete removed
exactly t" meaning t *distinct* openings. In exchange the table needs no one-byte spacer per entry
(the old stride-3 layout): 109 script bytes less, and a peak stack of 307 items instead of 417.

## The puzzle

An attacker who saw a spending transaction has 17 preimages and a valid transaction. What stops them re-using
those 17 with a different destination?

The `z` would change and the recovered keys would change, but nothing so far stops that. So each
stage ends with a **puzzle**: the recovered key, hashed, must *itself* be a consensus-valid DER signature.

```
<recovered key> OP_SHA256 OP_0 OP_CHECKSIG OP_DROP
```

`OP_CHECKSIG` with a non-DER signature hard-fails under `DERSIG`, a consensus rule that Core checks
on the signature before it looks at the public key. This enforces "the digest is valid DER", about
2⁻⁴⁶ for a uniform 32-byte digest, and the result is dropped, so the key can be empty (`OP_0`):
nothing ever verifies against it. (A 33-byte key such as the generator G would buy nothing: the
digest's random hashtype byte already fails the `STRICTENC` relay policy rule before the key is
examined.) The honest spender **grinds** until it holds.
An attacker locked to 17 preimages grinds too, with far less freedom. That gap is the security.

Menus and the ladder buy the honest spender that freedom, and they are where most of PQB's grind
saving over QSB comes from. The number of puzzle attempts is fixed; what changes is what each
attempt *costs*. The expensive step is one elliptic-curve multiplication.

| lever | what it gives | how |
|---|---|---|
| **encodings** | up to 3 per key | Bitcoin accepts compressed, uncompressed and two hybrid-encoded forms at consensus. All hash differently. `OP_SIZE <33> OP_EQUALVERIFY` locks it to one for two opcodes if you want the security instead |
| **recovery points** | 2 or 4 | `lift_x(r)` and `lift_x(r + n)`, each parity |
| **the menu** | K per curve multiplication | K signatures sharing one `r`, differing only in `s`. `P_j = (r⁻¹s_j)R + (n - r⁻¹z)G`, so the first term is precomputable and the second is shared: **K candidate keys for one multiplication** |
| **the ladder** | H per key | hash the key once, twice, four times... each option unlocked by a Lamport preimage, at the cost of one hash |

`PQB` gets `m·K·H` = 12·16·1 = 192 attempts per curve operation on round 0, against QSB's 6.

> **Freedom that the revealed secret does not bind is freedom the forger has too.**

The menu opens only with a one-time secret, and the ladder only with Lamport preimages: the honest
diner has the full menu, the eavesdropper overheard one order. A selection that takes part in
FindAndDelete but skips the hash check is one the attacker chooses freely, so every PQB selection
opens a commitment.

## Why every stage ends in VERIFY

**Consensus rules** decide whether a block is valid. **Relay policy rules** decide whether a node
relays a transaction; a miner can ignore them. `NULLFAIL` (a failed signature check must not be
silently ignored) and `CLEANSTACK` (exactly one item left on the stack) are both relay policy rules.

`OP_CHECKSIG` and `OP_CHECKMULTISIG` push true or false; they do not stop the script. If a stage
ends with one of them and nothing reads the result, relay policy catches the leftover `false`, but
under consensus (the only thing a miner needs) execution continues, and that stage enforces
nothing. The fix is the VERIFY form, `OP_CHECKMULTISIGVERIFY`, and it is the first thing
`pqb check` looks for:

```
PASS  Every stage terminates in a VERIFY-form opcode, or in the script's last opcode
```

Relay policy can't save a script from this: `NULLFAIL` explicitly exempts the empty signature, so
the soft failure survives every flag set that exists. The script itself has to get it right.

The puzzles are one deliberate exception: their `OP_CHECKSIG` exists only for its DER check,
which `DERSIG` hard-fails, and its result is meant to be discarded ([CONFIGURATION.md](CONFIGURATION.md),
"NULLFAIL"). The script's last opcode is the other: the final round ends in `OP_CHECKMULTISIG`
with nothing after it, so its result is the final stack item, and under consensus a bare script
succeeds only if that item is true. That accepts exactly the spending transactions `OP_CHECKMULTISIGVERIFY OP_1`
would, one byte shorter (suggested by Robin Linus). QSB's defect is the same opcode with more
script after it, which buries the result where nothing reads it.

## The co-signature: a hybrid signature

Everything above is the hash-based half. The script opens with the other half:

```
$ pqb inspect PQB --disasm --section co-signature
--- co-signature ---
     4  OP_DUP                       co-signature: copy the public key
     5  OP_HASH160                   co-signature: hash the public key
     6  PUSH20  8a855752407010138b3c... co-signature: HASH160 of the owner public key
    27  OP_EQUALVERIFY               co-signature: bind the public key to its hash
    28  OP_CHECKSIGVERIFY            co-signature: the owner ECDSA signature
```

An ordinary pay-to-public-key-hash check, run right after the depth guard. The key is derived
from the vault seed under its own label; only its HASH160 is in the locking script, so the key itself stays
unknown until the first spending transaction. The spender's last two scriptSig items are the signature and the
key, so the check consumes them before anything else runs and no later stack depth moves.

The point is composition. A forger needs a valid ECDSA signature over the whole transaction
(`SIGHASH_ALL`) **and** the hash-based witness:

- **An attacker without a quantum computer** has to break ECDSA, about 2¹²⁸, however many
  hash-based witnesses for this script are public. Several payments to one locking script, a
  refused broadcast that still leaked its secrets, a bug in the hash-based half: none of them
  hands the bitcoin to a classical attacker.
- **An attacker with a quantum computer** gets the co-signing key from the first spending transaction with
  Shor's algorithm and is left with the hash-based half: Grover 64.05 bits.

Two details matter, and `pqb check` enforces both:

- **The `OP_DUP` is load-bearing.** Push the key twice and drop the `OP_DUP`, and the hash check
  and the signature check run on two different copies; a forger supplies the owner's key for one
  and his own for the other. Bitcoin Core accepts that forgery.
- **The signer pins the hashtype.** All 256 hashtype bytes are valid at consensus and no opcode is
  left to restrict them, so pqb signs `SIGHASH_ALL` only, low-S, RFC 6979. A `SIGHASH_SINGLE`
  signature on an input with no matching output signs the constant 1 and would be a valid
  co-signature for every output locked to the same script.

The co-signature signs the same message as the pinning stage (pinning deletes nothing), under an
unrelated key, so it reveals nothing about either. It costs 4 opcodes and about 107 bytes of
scriptSig, and nothing in the grind.

## Price of the missing opcode

The selection gadget stays at seven opcodes because of `OP_PICK` and `OP_ROLL`. The grind exists
because **Bitcoin Script cannot take a byte out of a hash.** If it could, the fingerprint would
select the table entries directly, the 2⁴⁶ grind would disappear, and a post-quantum spending transaction would
cost roughly nothing beyond the on-chain bytes.

The grind is the price of the missing `OP_CAT`.

---

## See also

| | |
|---|---|
| `pqb inspect --disasm` | the script, byte by byte, with the role the generator gave each one |
| `pqb inspect --witness` | the 62 scriptSig items and what each does |
| `docs/CONFIGURATION.md` | what every parameter means, and where each published number came from |
| `docs/OPERATING-RULES.md` | the rules about *using* it, including the two theorems |
| `src/pqb/rules.py` | the correctness rules as executable checks, each with a negative control |
| `src/pqb/_research/l1gen.py` | the generator. Vendored verbatim; this is where the bytes come from |
