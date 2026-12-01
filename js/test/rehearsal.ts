// Test-only: rehearsal locks, with the puzzle stages elided, as pqb/tests/rehearsal.py makes.
// @pqb/core builds only the real script. A real spend needs the 2^46 grind, which no test can
// run, so the regtest and vector tests rehearse on a script of identical size and shape with the
// puzzles stubbed out. Not part of the library.
import { electrumScripthash, esploraScripthash } from '../src/address.js';
import { build } from '../src/l1gen.js';
import { ConfigTag, LATEST_VERSION, Lock, VersionId, buildLock, descriptor, versionParams } from '../src/lock.js';
import { Bytes, hex, sha256 } from '../src/primitives.js';

export function rehearsalLock(config: ConfigTag, seed: Bytes | null,
  version: string = LATEST_VERSION): Lock {
  const kw = versionParams(version);
  const detail = build({ ...kw, seed, real_puzzles: false });
  const script = detail.script;
  return {
    config, version: version as VersionId, realPuzzles: false, script, sha256: hex(sha256(script)),
    descriptor: descriptor(script), electrumScripthash: electrumScripthash(script),
    esploraScripthash: esploraScripthash(script), detail,
  };
}

/** A vector's lock: real or rehearsal, as the Python reference recorded it. */
export function lockOfKind(config: ConfigTag, seed: Bytes | null, real: boolean,
  version: string = LATEST_VERSION): Lock {
  return real ? buildLock(config, seed, { allowPublicSeed: true, version })
    : rehearsalLock(config, seed, version);
}
