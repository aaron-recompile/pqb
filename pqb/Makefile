# pqb
#
#   make test       the test suite (~70s with docker, ~40s without)
#   make test-all   ...including the slow reproduction tests and the node integration tests
#   make regress    re-derive the published artefacts (regress-fast: without Bitcoin Core)
#   make check      lint
#   make js-test    the TypeScript library (../js) against the Python reference vectors
#   make js-test-regtest    ...plus the two regtest integration tests (needs docker + a node)
#   make js-vectors-check   the committed vectors still match what the Python produces
#   make relay-test the optional vast.ai relay (relay/)
#   make grinder-bin   rebuild ../grinder/bin's CUDA grinder binary (needs Docker; optional)
#
# Set PQB_SXLAB / PQB_T03LAB to use the linked consensus oracle; see
# src/pqb/_research/lab/build.sh.  Everything works without it, with less authority.

PY ?= python3
export PYTHONPATH := $(CURDIR)/src

.PHONY: grinder-bin help test test-all regress regress-fast check node-up node-down clean vendor-check freeze-check install js-test js-test-regtest js-vectors-check relay-test

help:
	@sed -n '2,16p' Makefile

install:
	$(PY) -m pip install -e .

# the tests get an empty pqb home of their own: never ~/.pqb, its master seed or its vaults
test:
	cd tests && PQB_HOME=$$(mktemp -d) PQB_VAULT= PYTHONPATH=$(CURDIR)/src $(PY) -W ignore::ResourceWarning -m unittest discover -s . -t . -p 'test_*.py' -v

test-all:
	cd tests && PQB_HOME=$$(mktemp -d) PQB_VAULT= PYTHONPATH=$(CURDIR)/src PQB_SLOW_TESTS=1 $(PY) -W ignore::ResourceWarning -m unittest discover -s . -t . -p 'test_*.py' -v

regress:
	$(PY) -m pqb regress

regress-fast:
	$(PY) -m pqb regress --fast

vendor-check:
	@test -n "$(PQB_RESEARCH_TREE)" || { echo "set PQB_RESEARCH_TREE=/path/to/research/tree"; exit 1; }
	$(PY) tools/vendor.py --from "$(PQB_RESEARCH_TREE)" --check

freeze-check:
	$(PY) tools/freeze_published.py --check

check:
	$(PY) -m flake8 src tools tests

js-test:
	cd ../js && npm ci --no-audit --no-fund && npm test

# the two integration tests: need `make node-up` and pqb importable
js-test-regtest:
	cd ../js && npm run build && PQB_REGTEST=1 node --test --test-concurrency=1 dist/test/regtest.int.test.js dist/test/grind.int.test.js

js-vectors-check:
	$(PY) tools/js_vectors.py | diff -q - ../js/test/vectors.json

relay-test:
	cd relay && node --test test.mjs

node-up:
	$(PY) -m pqb node up

node-down:
	$(PY) -m pqb node down

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf build dist *.egg-info src/*.egg-info

# The grinder binary `pqb cloud` uploads to every rented box (src/pqb/grinderbin.py). Built in the
# nvidia/cuda -devel image for linux/amd64 with no network; the build is reproducible, so the
# sha256 it prints must equal the one pinned in grinderbin.PREBUILT for the same sources.
grinder-bin:
	$(PY) -m pqb.grinderbin build --ship
