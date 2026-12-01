"""Nothing in this repository may name a path on the machine that built it.

A path naming somebody's home directory works on the one machine that has it and fails
everywhere else. (This file cannot quote an example: the check reads its own source too.)

Derive paths instead: from `__file__` inside the tree, and from an environment variable with a
derived default for anything outside it (`PQB_RESEARCH_TREE`, `PQB_SXLAB`).
"""
import os
import re
import unittest

#: a home directory with a real account name in it; `/Users/.../x` in prose is fine
HOME = re.compile(r'/(?:Users|home)/(?=[^/\s]*[A-Za-z0-9_-])[^/\s\'"]+/')
#: per-session agent scratch directories, which vanish when the session ends
SCRATCH = re.compile(r'/(?:private/)?tmp/claude-')

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SKIP_DIRS = {'.git', 'node_modules', 'dist', 'build', '__pycache__', '.venv', 'venv',
             '.wrangler', '.pytest_cache', 'figures'}
SKIP_EXT = {'.pdf', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.zip', '.woff', '.woff2',
            '.otf', '.ttf', '.o', '.so', '.dylib', '.bin', '.log', '.blg'}


def _files():
    for root, dirs, names in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            if os.path.splitext(n)[1].lower() in SKIP_EXT:
                continue
            yield os.path.join(root, n)


class TestNoLocalPaths(unittest.TestCase):
    def test_no_build_machine_paths(self):
        bad = []
        for path in _files():
            try:
                with open(path, encoding='utf-8') as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue  # binary or unreadable: nothing to read a path out of
            for rx, what in ((HOME, 'home directory'), (SCRATCH, 'session scratchpad')):
                for m in rx.finditer(text):
                    line = text.count('\n', 0, m.start()) + 1
                    bad.append('%s:%d: %s %s'
                               % (os.path.relpath(path, REPO), line, what, m.group(0)))
        self.assertEqual(bad, [], 'absolute paths from the build machine:\n  '
                                  + '\n  '.join(bad))


if __name__ == '__main__':
    unittest.main()
