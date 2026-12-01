#!/bin/sh
# Build PQB.pdf with tectonic (https://tectonic-typesetting.github.io).
# tectonic runs bibtex and repeats passes itself; the first run downloads its TeX bundle.
set -eu
cd "$(dirname "$0")"
TECTONIC="${TECTONIC:-$(command -v tectonic || echo /opt/homebrew/bin/tectonic)}"
"$TECTONIC" -X compile --keep-logs whitepaper.tex
mv -f whitepaper.pdf PQB.pdf
