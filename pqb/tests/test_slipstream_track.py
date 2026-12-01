"""MARA Slipstream approval tracking: the status classifier, the journal events, `pqb watch
--follow` and `pqb slipstream status`, all against a fake urlopen (nothing leaves the machine)."""
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from pqb import broadcast as B
from pqb import cli

TXID = 'ab' * 32
HELD = {'is_success': True, 'submission_type': 'tx_submission',
        'support_email': 'foundation@mara.com'}
QUEUED = {'message': 'Currently to be mined in next block.', 'market_rate': 3.0,
          'functional_rate': 1.5, 'last_24h_odds': '37.99', 'last_7d_odds': '38.93',
          'is_next_block': True, 'submission_type': 'tx_submission',
          'transaction': {'txid': TXID, 'size': 4867, 'weight': 19141, 'fee': 14361,
                          'vsize': 4786, 'firstSeen': 1, 'position': {'block': 0},
                          'status': {'confirmed': False, 'block_height': None}}}
MINED = json.loads(json.dumps(QUEUED))
MINED['transaction']['status'] = {'confirmed': True, 'block_height': 972743}
NOT_FOUND = {'is_success': False, 'message': 'Transaction not found'}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_api(replies, network='main'):
    """A Slipstream whose GETs answer from `replies` in order (the last one repeats)."""
    seen = []

    def urlopen(req, timeout=30):
        seen.append((req.get_method(), req.full_url))
        assert req.get_method() == 'GET', 'a test must never submit'
        body = replies.pop(0) if len(replies) > 1 else replies[0]
        return _Resp(json.dumps(body).encode())
    return B.Slipstream(network, urlopen=urlopen, sleep=lambda s: None, client_code=''), seen


class TestClassifier(unittest.TestCase):
    def test_held(self):
        st = B.slipstream_state(HELD)
        self.assertEqual(st['state'], 'held')
        self.assertEqual(st['support_email'], 'foundation@mara.com')
        self.assertIn('manual review', B.slipstream_summary(st))
        self.assertIn('foundation@mara.com', B.slipstream_summary(st))

    def test_queued(self):
        st = B.slipstream_state(QUEUED)
        self.assertEqual(st['state'], 'queued')
        self.assertEqual((st['fee'], st['vsize'], st['is_next_block']), (14361, 4786, True))
        self.assertEqual(st['last_24h_odds'], '37.99')
        self.assertNotIn('block_height', st)
        self.assertIn('approved', B.slipstream_summary(st))

    def test_mined(self):
        st = B.slipstream_state(MINED)
        self.assertEqual((st['state'], st['block_height']), ('mined', 972743))
        self.assertEqual(B.slipstream_summary(st), 'mined at height 972743')
        # a block height alone is enough
        alt = json.loads(json.dumps(QUEUED))
        alt['transaction']['status'] = {'block_height': 5}
        self.assertEqual(B.slipstream_state(alt)['state'], 'mined')

    def test_not_found_and_unknown(self):
        self.assertEqual(B.slipstream_state(NOT_FOUND)['state'], 'not_found')
        for odd in ({}, {'message': 'Transaction is in the Slipstream mempool'},
                    {'is_success': False, 'message': 'rate limited'}, None, 'x',
                    {'transaction': 'garbage'}):
            self.assertEqual(B.slipstream_state(odd)['state'], 'unknown', odd)
        st = B.slipstream_state({'message': 'Transaction is in the Slipstream mempool'})
        self.assertEqual(B.slipstream_summary(st), 'Transaction is in the Slipstream mempool')

    def test_track_is_a_get(self):
        api, seen = fake_api([HELD])
        st = api.track(TXID)
        self.assertEqual((st['state'], st['txid']), ('held', TXID))
        self.assertEqual(seen, [('GET', 'https://slipstream.mara.com/api/transactions/status'
                                        '?tx_id=' + TXID)])


class _Chain:
    """A chain on which the funding output confirms when `confirm_at` passes are done."""
    kind = 'esplora'

    def __init__(self, txid, confirm_at=None):
        self.txid, self.confirm_at, self.calls = txid, confirm_at, 0

    def network(self):
        return 'main'

    def describe(self):
        return 'fake'

    def utxos(self, spk):
        self.calls += 1
        h = 900_000 if self.confirm_at is not None and self.calls >= self.confirm_at else 0
        return [{'txid': self.txid, 'vout': 0, 'value': 20_000, 'height': h}]

    def outspend(self, txid, vout):
        return {'spent': False, 'txid': None}


class TestFollow(unittest.TestCase):
    def setUp(self):
        from pqb.vault import Vault
        self.tmp = tempfile.TemporaryDirectory()
        self.v = Vault.init(os.path.join(self.tmp.name, 'v'), 'PQB')
        self.v.set_funding({'txid': TXID, 'vout': 0, 'amount': 20_000, 'network': 'main',
                            'via': 'slipstream', 'confirmed': False, 'raw': '00'})

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, argv, replies, chain=None):
        api, seen = fake_api(replies)
        sleeps, clock = [], [1_700_000_000]

        def sleep(s):
            sleeps.append(s)
            clock[0] += s
        out = io.StringIO()
        with mock.patch('pqb.chain.open_chain', lambda a, network=None: chain), \
                mock.patch.object(B, 'Slipstream', lambda network: api), \
                mock.patch.object(cli, '_sleep', sleep), \
                mock.patch.object(cli, '_clock', lambda: clock[0]), \
                mock.patch('sys.stdout', out):
            rc = cli.main(argv)
        return rc, out.getvalue(), sleeps, seen

    def test_watch_follow_prints_only_changes(self):
        replies = [HELD, HELD, HELD, QUEUED, QUEUED, MINED]
        chain = _Chain(TXID, confirm_at=7)
        rc, out, sleeps, seen = self._run(
            ['--vault', self.v.path, 'watch', '--follow', '--interval', '30'], replies, chain)
        self.assertEqual(rc, 0)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        self.assertTrue(all(ln.startswith('2023-11-14 ') for ln in lines), lines)
        body = [ln.split('  ', 1)[1] for ln in lines]
        self.assertTrue(body[0].startswith('watching vault'))
        self.assertIn('held for MARA manual review', body[1])
        self.assertIn('approved', body[2])
        self.assertIn('mined at height 972743', body[3])
        self.assertEqual(body[4], 'the funding confirmed at height 900000')
        self.assertTrue(body[5].startswith('done'))
        self.assertEqual(len(body), 6)                    # nothing repeated
        self.assertEqual(sleeps, [30.0] * 6)
        self.assertEqual(len(seen), 6)                    # no status call once confirmed
        events = [r['event'] for r in self.v.journal()]
        for e in ('slipstream-held', 'slipstream-approved', 'slipstream-mined',
                  'funding-confirmed'):
            self.assertEqual(events.count(e), 1, events)

    def test_watch_follow_json_lines_carry_the_state(self):
        rc, out, _, _ = self._run(['--vault', self.v.path, '--json', 'watch', '--follow'],
                                  [HELD], _Chain(TXID, confirm_at=2))
        self.assertEqual(rc, 0)
        recs = [json.loads(ln) for ln in out.splitlines()]
        held = [r for r in recs if r.get('slipstream')]
        self.assertEqual(held[0]['slipstream']['state'], 'held')
        self.assertEqual(held[0]['role'], 'funding')
        self.assertTrue(recs[-1]['event'].startswith('done'))

    def test_watch_follow_alert_exits_2(self):
        class Spent(_Chain):
            def utxos(self, spk):
                return []

            def outspend(self, txid, vout):
                return {'spent': True, 'txid': 'ee' * 32}
        rc, out, _, _ = self._run(['--vault', self.v.path, 'watch', '--follow'], [QUEUED],
                                  Spent(TXID))
        self.assertEqual(rc, 2)
        self.assertIn('ALERT', out)

    def test_watch_follow_ctrl_c(self):
        def boom(s):
            raise KeyboardInterrupt
        api, _ = fake_api([HELD])
        out = io.StringIO()
        with mock.patch('pqb.chain.open_chain', lambda a, network=None: _Chain(TXID)), \
                mock.patch.object(B, 'Slipstream', lambda network: api), \
                mock.patch.object(cli, '_sleep', boom), mock.patch('sys.stdout', out):
            rc = cli.main(['--vault', self.v.path, 'watch', '--follow'])
        self.assertEqual(rc, 130)
        self.assertTrue(out.getvalue().rstrip().endswith('stopped'))

    def test_watch_once_json_has_the_state_dict(self):
        rc, out, _, _ = self._run(['--vault', self.v.path, '--json', 'watch'], [HELD],
                                  _Chain(TXID))
        info = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(info['slipstream']['funding']['state'], 'held')
        self.assertEqual(info['slipstream']['funding']['support_email'], 'foundation@mara.com')

    def test_slipstream_status_command(self):
        rc, out, _, seen = self._run(['slipstream', 'status', TXID, '--json'], [NOT_FOUND])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)['state'], 'not_found')
        rc, out, sleeps, seen = self._run(
            ['slipstream', 'status', TXID, '--follow', '--interval', '5'],
            [NOT_FOUND, HELD, HELD, QUEUED, MINED])
        self.assertEqual(rc, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn('does not know', lines[0])
        self.assertIn('manual review', lines[1])
        self.assertIn('approved', lines[2])
        self.assertIn('mined', lines[3])
        self.assertEqual(sleeps, [5.0] * 4)
        rc, out, _, _ = self._run(['slipstream', 'status', 'nope'], [HELD])
        self.assertEqual(rc, 1)
        rc, out, _, _ = self._run(['--network', 'regtest', 'slipstream', 'status', TXID], [HELD])
        self.assertEqual(rc, 1)

    def test_after_submission_a_hold_is_explained_and_journaled(self):
        api, _ = fake_api([HELD])
        out = io.StringIO()
        res = {'accepted': True, 'message': TXID, 'url': api.base}
        with mock.patch.object(B, 'Slipstream', lambda network: api), \
                mock.patch('sys.stdout', out):
            cli._say_slipstream(res, self.v, 'main', TXID, 'spend')
        text = out.getvalue()
        self.assertIn('manual review', text)
        self.assertIn('foundation@mara.com', text)
        self.assertIn('--follow', text)
        self.assertIn(TXID, text)
        rec = [r for r in self.v.journal() if r['event'] == 'slipstream-held']
        self.assertEqual(len(rec), 1)
        self.assertEqual((rec[0]['txid'], rec[0]['role']), (TXID, 'spend'))


if __name__ == '__main__':
    unittest.main()
