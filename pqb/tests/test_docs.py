"""Every `$ pqb ...` command in the README and docs/ parses with the real CLI parser, so a
reader copying one never meets `unrecognized arguments`. (A `$E` in a command, which the docs no
longer use, stands for chain-backend options.)"""
import glob
import os
import re
import shlex
import unittest

from pqb.cli import build_parser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(ROOT)       # the monorepo root: js/ sits beside pqb/
E = '--esplora default --network testnet4'


class TestDocumentedCommands(unittest.TestCase):
    def test_every_documented_command_parses(self):
        files = [os.path.join(ROOT, 'README.md'), os.path.join(REPO, 'SECURITY.md')] + \
            sorted(glob.glob(os.path.join(ROOT, 'docs', '*.md'))) + \
            [os.path.join(REPO, 'README.md')] + \
            [os.path.join(REPO, d, 'README.md') for d in ('js',)] + \
            [os.path.join(ROOT, 'relay', 'README.md')]
        seen = 0
        for path in files:
            with open(path) as f:
                text = f.read()
            for line in re.findall(r'^\$ (pqb .*)$', text, re.M):
                line = line.split(' #')[0].replace('$E', E).rstrip()
                if '|' in line or '...' in line or '<' in line:
                    continue                             # a synopsis, not a command
                for cmd in (c.strip() for c in line.split('&&')):
                    if not cmd.startswith('pqb '):
                        continue
                    with self.subTest(file=os.path.relpath(path, ROOT), cmd=cmd):
                        try:
                            build_parser().parse_args(shlex.split(cmd)[1:])
                        except SystemExit:
                            self.fail('does not parse: %s' % cmd)
                    seen += 1
        self.assertGreater(seen, 30)


if __name__ == '__main__':
    unittest.main()
