#!/bin/sh
# Build the consensus oracle yourself: Bitcoin Core's own VerifyScript / SignatureHash /
# FindAndDelete / GetOp behind a JSON-on-stdin interface. The package already includes binaries
# for macOS and Linux (lab/prebuilt/). This is the override. Needs a CONFIGURED AND BUILT
# Bitcoin Core tree.
#
#   ./build.sh /path/to/bitcoin            # writes ./sxlab and ./t03lab next to this script
#
# Then point pqb at them (they win over the included copy):
#   export PQB_SXLAB=/abs/path/sxlab PQB_T03LAB=/abs/path/t03lab
#
# -O1, not -O2: -O2 has been observed to trip endpoint-security heuristics on some macOS setups
# (the binary is killed and deleted).  The oracle is not on any hot path, so -O1 costs nothing.
set -e
C="${1:?usage: build.sh /path/to/bitcoin-core-tree}"
HERE=$(cd "$(dirname "$0")" && pwd)
[ -d "$C/build/lib" ] || { echo "no $C/build/lib -- configure and build Core first"; exit 1; }
for tool in sxlab t03lab; do
  echo "building $tool..."
  c++ -std=c++20 -O1 -o "$HERE/$tool" "$HERE/$tool.cpp" \
    -I"$C/src" -I"$C/build/src" -I"$C/src/univalue/include" -I"$C/src/secp256k1/include" \
    ${CPPFLAGS:-} \
    "$C/build/lib/libbitcoin_common.a" "$C/build/lib/libbitcoin_consensus.a" \
    "$C/build/lib/libbitcoin_util.a" "$C/build/lib/libbitcoin_crypto.a" \
    "$C/build/lib/libbitcoin_clientversion.a" \
    "$C/build/src/univalue/libunivalue.a" "$C/build/src/secp256k1/lib/libsecp256k1.a" \
    ${LDFLAGS:-} -levent -levent_pthreads
done
echo "ok: $HERE/sxlab $HERE/t03lab"
echo "verify with: pqb doctor"
