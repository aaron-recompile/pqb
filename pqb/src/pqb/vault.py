"""The vault: where a lock lives, and the interlock that enforces broadcast-once.

A second witness reveals a second set of HORS preimages and drops the script below NIST
Category 1. Every irreversible act appends to `journal.jsonl`; `broadcast` also drops
`SPENT-DO-NOT-REUSE`, which survives losing the journal. Either one is enough to refuse, and there
is no `--force`. The journal records fingerprints of revealed preimages, never the preimages.
"""
import hashlib
import json
import os
import stat
import time

from .errors import AlreadyBroadcast, VaultError
from .lock import Lock

JOURNAL = 'journal.jsonl'
MARKER = 'SPENT-DO-NOT-REUSE'
FUNDING = 'funding.json'
SPEND = 'spend.json'
GRIND = 'grind'
ORIGIN = 'origin.json'
RESTORED = 'RESTORED-SPEND-STATE-UNKNOWN'
UNLOCK_PHRASE = 'no withdrawal of this vault was ever sent'
SECOND_WITNESS_PHRASE = 'i accept a second witness and its security loss'


def fingerprint(b):
    return hashlib.sha256(bytes(b)).hexdigest()[:16]


class Vault:
    def __init__(self, path, lock):
        self.path = os.path.abspath(path)
        self.lock = lock

    @classmethod
    def init(cls, path, config, seed=None, seed_owner=None, origin=None, restored=False,
             _elide=False):
        """`seed_owner`: the script prefix a restored seed.key says it belongs to. The same seed
        under another script derives the same HORS preimages, so only a rebuild of the seed's own
        script is allowed. `_elide` is for the test suite only (see `Lock.build`)."""
        path = os.path.abspath(path)
        if os.path.exists(os.path.join(path, 'lock.json')):
            raise VaultError('%s already holds a lock. A vault is one script and one spend; make '
                             'a new directory for a new vault.' % path)
        lock = Lock.new(config, seed=seed, _elide=_elide)
        if seed_owner is not None and lock.sha256[:16] != seed_owner:
            raise VaultError(
                'this seed belongs to script %s..., but %s builds script %s.... Reusing a seed '
                'for a different script reuses every secret: spending either vault publishes the '
                "other's preimages. Rebuild the seed's own vault with the same configuration, "
                'or omit --seed-file to get a fresh seed.'
                % (seed_owner, lock.config.label, lock.sha256[:16]))
        os.makedirs(path, mode=0o700, exist_ok=True)      # it holds seed.key
        if restored:
            # down BEFORE the seed: a crash in between must leave a vault that refuses to sign
            _write_marker(os.path.join(path, RESTORED), _RESTORED_TEXT % lock.sha256)
        lock.save(path)
        v = cls(path, lock)
        if origin is not None:
            v._write(ORIGIN, origin)
        v.record('restored' if restored else 'init', config=lock.config.tag,
                 version=lock.config.version,
                 script_sha256=lock.sha256, script_bytes=len(lock.script),
                 seed_fingerprint=lock.seed_fingerprint, puzzles_elided=lock.puzzles_elided,
                 **({'origin': origin} if origin else {}))
        return v

    @classmethod
    def open(cls, path):
        return cls(path, Lock.load(path))

    @staticmethod
    def exists(path):
        return bool(path) and os.path.isfile(os.path.join(path, 'lock.json'))

    @property
    def journal_path(self):
        return os.path.join(self.path, JOURNAL)

    def record(self, event, **fields):
        rec = dict(event=event, at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), **fields)
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                     stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, 'a') as f:
            f.write(json.dumps(rec, sort_keys=True) + '\n')
            f.flush()
            os.fsync(f.fileno())
        return rec

    def journal(self):
        if not os.path.isfile(self.journal_path):
            return []
        with open(self.journal_path) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    @property
    def marker_path(self):
        return os.path.join(self.path, MARKER)

    def broadcast_record(self):
        """The broadcast that locks this vault, or None. A broadcast the miner explicitly refused
        stops locking it only after a `second-witness-authorized` entry names it (at most once
        per vault, see `authorize_second_witness`)."""
        current, seen = None, False
        for rec in self.journal():
            if rec['event'] == 'broadcast':
                current, seen = rec, True
            elif rec['event'] == 'second-witness-authorized' and current is not None and \
                    rec.get('refused_txid') == current.get('txid'):
                current = None
        if seen:
            return current
        if os.path.isfile(self.marker_path):
            return {'event': 'broadcast', 'at': 'unknown',
                    'note': 'recovered from the %s marker; the journal is missing or truncated'
                            % MARKER}
        return None

    def assert_not_broadcast(self, doing='this'):
        rec = self.broadcast_record()
        if rec is None:
            return
        raise AlreadyBroadcast(
            'a witness for script %s was already published (%s, txid %s).\n'
            'Refusing to %s. A second witness under the same script reveals a second set of HORS '
            'preimages; for %s that is measured at %s Grover bits lost, from %s to %s -- below '
            'NIST Category 1. This is a property of the construction, so pqb has no flag to '
            'override it.\n'
            'If the first spend has not confirmed: wait. Miner-direct submission is what keeps it '
            'out of every default mempool, so there is nothing to be pinned by and nothing to '
            'outbid. If the submission failed or was dropped (or a reorg undid it), `pqb '
            'broadcast --resubmit` sends the identical bytes again, which reveals nothing new.' % (
                self.lock.sha256[:16], rec.get('at'), (rec.get('txid') or 'unknown')[:16], doing,
                self.lock.config.label,
                _fmt(self.lock.config.security.get('grover_bits'),
                     self.lock.config.exposure.get('second_broadcast_grover'), diff=True),
                _fmt(self.lock.config.security.get('grover_bits')),
                _fmt(self.lock.config.exposure.get('second_broadcast_grover'))))

    def authorize_second_witness(self, refused_txid, attested):
        """Allow one more witness after the miner explicitly refused the first. Its secrets were
        still revealed to that miner, so this costs what a second witness costs; the owner
        accepts that in writing, once per vault."""
        if attested != SECOND_WITNESS_PHRASE:
            raise VaultError('not authorized: the phrase is "%s"' % SECOND_WITNESS_PHRASE)
        events = self.journal()
        if any(r['event'] == 'second-witness-authorized' for r in events):
            raise VaultError('a second witness was already authorized for this vault; a third is '
                             'never allowed')
        last = next((r for r in reversed(events) if r['event'] == 'broadcast'), None)
        if last is None or last.get('txid') != refused_txid:
            raise VaultError('%s is not this vault\'s last broadcast' % refused_txid)
        after = events[events.index(last) + 1:]
        refusal = next((r for r in after if r['event'] == 'broadcast-failed'
                        and r.get('txid') == refused_txid), None)
        if refusal is None:
            raise VaultError('no refusal is recorded for %s. Only a witness a miner explicitly '
                             'refused can be replaced; one that may be waiting at a miner cannot.'
                             % refused_txid)
        rec = self.record('second-witness-authorized', refused_txid=refused_txid,
                          refusal=refusal.get('error'), attested=attested,
                          grover_after=self.lock.config.exposure.get('second_broadcast_grover'))
        if os.path.isfile(self.marker_path):
            os.replace(self.marker_path, '%s.refused-%s' % (self.marker_path, refused_txid[:16]))
        return rec

    def arm_broadcast(self, txid, method, network, revealed):
        """Lock the vault BEFORE the transaction leaves the machine.

        Recording afterwards leaves a window where the process dies after the node accepts and
        the next `broadcast` publishes a second witness. A failed submission therefore still
        locks the vault: a refused retry is an inconvenience, a second witness is unrecoverable.
        """
        self.assert_not_broadcast('broadcast again')
        rec = self.record('broadcast', txid=txid, method=method, network=network,
                          script_sha256=self.lock.sha256, confirmed=False,
                          revealed_preimage_fingerprints=sorted(fingerprint(x) for x in revealed),
                          revealed_count=len(revealed))
        _write_marker(self.marker_path,
                      'Script %s was spent by txid %s on %s at %s.\n\n'
                      'Do not produce another witness under this script. A second one reveals a\n'
                      'second set of HORS preimages, which no configuration in this family '
                      'survives\n'
                      '(%s: Grover %s -> %s). Deleting this file does not make that untrue; the\n'
                      'journal records it too.\n'
                      % (self.lock.sha256, txid, network, rec['at'], self.lock.config.label,
                         _fmt(self.lock.config.security.get('grover_bits')),
                         _fmt(self.lock.config.exposure.get('second_broadcast_grover'))))
        return rec

    def confirm_broadcast(self, txid, block, included):
        """Append what the node did with an armed broadcast. Does not change the interlock."""
        return self.record('broadcast-confirmed', txid=txid, block=block, included=bool(included))

    def note_submit_failed(self, txid, error):
        """Append a failed submission. The vault stays locked; see `arm_broadcast`."""
        return self.record('broadcast-failed', txid=txid, error=str(error)[:400])

    def _read(self, name):
        p = os.path.join(self.path, name)
        if not os.path.isfile(p):
            return None
        with open(p) as f:
            return json.load(f)

    def _write(self, name, obj):
        """Written 0600: before broadcast, `spend.json`'s witness is the whole spending
        authority."""
        path = os.path.join(self.path, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)       # O_CREAT's mode skips an existing file
        with os.fdopen(fd, 'w') as f:
            json.dump(obj, f, indent=1, sort_keys=True)
            f.write('\n')
        return obj

    funding = property(lambda self: self._read(FUNDING))
    spend = property(lambda self: self._read(SPEND))

    origin = property(lambda self: self._read(ORIGIN))

    def set_funding(self, obj):
        o = self.origin
        if o and o.get('network') and obj.get('network') and obj['network'] != o['network']:
            raise VaultError(
                'this vault\'s seed is derived for %s (%s), and this funding is on %s. A derived '
                'seed backs one script on one network: make the vault for %s with that network.'
                % (o['network'], o.get('bip85_path'), obj['network'], obj['network']))
        return self._write(FUNDING, obj)

    @property
    def restored_path(self):
        return os.path.join(self.path, RESTORED)

    def assert_spend_state_known(self, doing='this'):
        """A vault rebuilt from its seed cannot know whether its old copy sent a withdrawal that
        is still waiting at a miner, invisible on chain. A new grind would make a different
        witness, so nothing that makes a witness runs until someone attests none was sent."""
        if os.path.isfile(self.restored_path):
            from .seedcli import vault_flag
            raise VaultError(
                'refusing to %s: this vault was restored from its seed, and pqb cannot know '
                'whether the original copy ever sent a withdrawal (one may still be waiting at a '
                'miner, invisible on chain). A second, different withdrawal would reveal a second '
                'set of secrets.\n'
                'If you are certain none was ever sent: `pqb %srestore-unlock`. If '
                'one was, find its bytes (the old folder\'s outbox) and resend those instead.'
                % (doing, vault_flag(self.path)))

    def mark_spent_on_restore(self, why):
        """A restored vault the chain shows paid and emptied: leave the broadcast marker."""
        self.record('restored-spent', note=why)
        _write_marker(self.marker_path, 'Script %s was found already spent when this vault was '
                      'restored from its seed (%s).\n\nDo not produce another witness under '
                      'this script.\n' % (self.lock.sha256, why))

    def unlock_restored(self, evidence):
        self.record('restore-unlocked', attested=UNLOCK_PHRASE, **evidence)
        if os.path.isfile(self.restored_path):
            os.unlink(self.restored_path)

    def set_spend(self, obj):
        return self._write(SPEND, obj)

    def revealed_fingerprints(self):
        """Fingerprints of the secrets the stored witness already publishes, or None."""
        rec = self.spend
        return set(rec['revealed_preimage_fingerprints']) if rec else None

    def assert_witness_replaceable(self, fingerprints):
        """A new witness may replace a stored one only if it publishes the same secrets
        (exposure counts revealed preimages, not transactions). True when it replaces one."""
        previous = self.revealed_fingerprints()
        if previous is None:
            return False
        now = set(fingerprints)
        if now != previous:
            raise VaultError(
                'this witness would publish a different set of secrets from the one already in '
                '%s: %d new, %d dropped. Two witnesses revealing different secrets is exactly '
                'what broadcast-once forbids, so pqb will not write the second over the '
                'first. Start a new vault, or re-run with the selection the first one used.'
                % (os.path.join(self.path, SPEND), len(now - previous), len(previous - now)))
        return True

    @property
    def grind_dir(self):
        d = os.path.join(self.path, GRIND)
        os.makedirs(d, exist_ok=True)
        return d

    def state(self):
        b = self.broadcast_record()
        return {
            'path': self.path,
            'config': self.lock.config.tag,
            'version': self.lock.config.version,
            'script_sha256': self.lock.sha256,
            'seed_fingerprint': self.lock.seed_fingerprint,
            'puzzles_elided': self.lock.puzzles_elided,
            'funded': self.funding is not None,
            'witness_assembled': self.spend is not None,
            'broadcast': b is not None,
            'broadcast_txid': (b or {}).get('txid'),
            'events': len(self.journal()),
            'origin': self.origin,
            'restored_unverified': os.path.isfile(self.restored_path),
        }


_RESTORED_TEXT = ('Script %s was rebuilt from its seed.\n\n'
                  'pqb cannot know whether the original copy of this vault ever sent a\n'
                  'withdrawal. Until someone who knows attests that it did not (`pqb\n'
                  'restore-unlock`), nothing here will sign, grind or broadcast: a second,\n'
                  'different withdrawal reveals a second set of secrets.\n')


def _write_marker(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def _fmt(*vals, diff=False):
    vals = [v for v in vals if v is not None]
    if not vals:
        return '?'
    if diff and len(vals) == 2:
        return '%.1f' % abs(vals[0] - vals[1])
    return '%.2f' % vals[0]
