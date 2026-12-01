# PQB allow-list matcher for MARA Slipstream

`pqb_match.py` recognises PQB ("Post-Quantum Bitcoin") locking scripts and spending transactions from raw bytes. One
file, Python 3 standard library only, offline. It never executes a script, and malformed input
gives `False` / `None` instead of raising.

## Run

```sh
python3 pqb_match.py <raw tx hex> [<prevout scriptPubKey hex, one per input> ...]
# prints "PQB (relax: ...)" and exits 0, or prints "not PQB" and exits 1
```

```python
import pqb_match
pqb_match.match_tx(raw_tx, prevout_spks)   # True / False; bytes or hex
pqb_match.lock_version(script_pubkey)      # the script's id, or None
pqb_match.spend_version(script_sig, prevout_script_pubkey)   # the script's id, or None
```

## What it matches

- **Locking script:** an output whose scriptPubKey is exactly 4,696 bytes and, after the data of
  every 20-byte push is zeroed, has the sha256 in `VERSIONS`. Every opcode, push length and
  constant is fixed; only the per-vault 20-byte hash commitments differ.
- **Locking transaction:** a transaction with an output that holds such a locking script.
- **Spending transaction:** a transaction with an input whose prevout scriptPubKey (you pass it)
  is such a locking script and whose scriptSig is push-only with exactly 62 items.
- **Match:** a transaction matches if it is a locking transaction or a spending transaction.

## What to relax

The locking script is a bare NONSTANDARD output. The spending transaction fails four relay policy flags:
`SCRIPT_VERIFY_STRICTENC`, `SCRIPT_VERIFY_NULLFAIL`, `SCRIPT_VERIFY_CLEANSTACK` and
`SCRIPT_VERIFY_CONST_SCRIPTCODE`. Keep every other flag. Consensus is unchanged, so always
verify the spending transaction under consensus flags.

## Keeping it in step with pqb

`VERSIONS` maps each script pqb builds to (script length, skeleton sha256, scriptSig items). If
pqb's script ever changes, `python3 gen_pqb_match.py` adds a line and never changes an existing one;
`python3 gen_pqb_match.py --check` and `pqb/tests/test_mara_match.py` fail if the file and the
library disagree.
