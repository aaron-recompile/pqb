"""The CUDA grinder as a binary, built once rather than on every rented box.

A box used to download the 4 GB `nvidia/cuda:*-devel` image and spend 60-100 s compiling
grind.cu before it did any work, and nvcc's parallel compile failed outright on about 1 box in 4.
Now the fleet uploads one fat binary to every box, and the box only needs the ~90 MB `-base`
image, whose only job is to give the container the NVIDIA driver. Where the binary comes from, in
order:

1. **Shipped**: `grinder/bin/grind-cuda<X.Y>-<source digest>.gz`, whose sha256 is pinned in
   `PREBUILT` below. `make grinder-bin` (Docker, optional) rebuilds it from the same recipe.
2. **Cached**: `~/.cache/pqb/grinder/<source digest>-cuda<X.Y>/grind`, written by an earlier
   run that built it (step 3) or by `python3 -m pqb.grinderbin build`.
3. **Built once on the first box of the fleet** (`fleet.Fleet._shared_build`): that box compiles,
   passes the known-answer self-test, and its binary comes back here, is cached, and goes to
   every other box. Boxes that come up meanwhile wait for it rather than build too.
4. **Built on each box**, as before, if the shared build fails.

Every box checks the binary's sha256 before running it, and runs the known-answer self-test
before it is given any work: that test, not where the binary came from, is what lets a box grind.

Static cudart, libstdc++ and libgcc: the binary needs only glibc >= 2.35 (Ubuntu 22.04) and the
driver's libcuda, which the NVIDIA container runtime mounts into any image.
"""
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile

from .errors import PqbError

# Every architecture pqb rents, never -arch=native: nvcc falls back to sm_52 + PTX when it cannot
# see a GPU it knows at build time. sm_90 is the H100 (a JIT from PTX would eat into the
# self-test's time); compute_89 PTX covers anything newer that the driver can JIT. Blackwell
# (sm_120, e.g. RTX 5090) needs CUDA >= 12.8 to build for.
GENCODE_ARCHS = ('75', '80', '86', '89', '90')
BLACKWELL_CUDA = (12, 8)

# What a box runs: the -base image (CUDA runtime libraries only, ~90 MB). A box that has to
# build the grinder itself gets the -devel image of the same CUDA version instead (`devel_image`).
DEFAULT_IMAGE = 'nvidia/cuda:12.6.3-base-ubuntu22.04'

CACHE_ENV = 'PQB_GRINDER_CACHE'
MAX_BINARY = 64 * 1024 * 1024          # a pulled-back binary larger than this is not ours

# source digest -> the shipped binary for it (see `make grinder-bin`), by sha256 of the binary
PREBUILT = {
    '08524f65ccc9d4092144ec6f5db637acea62f9271485d697e0aff9792535f1c1': {
        'cuda': '12.6', 'file': 'grind-cuda12.6-08524f65ccc9d409.gz',
        'sha256': 'c557f7ebb174c0c3a16c4a4acab29b222642bd22b787ed745607a624262b6846'},
}


def image_cuda(image):
    """(major, minor) CUDA version of a `nvidia/cuda:X.Y.Z-...` (or `...:cuda-X.Y.Z-...`, as
    vast.ai's own images name it) image tag, else None."""
    if 'cuda' not in (image or ''):
        return None
    m = re.search(r':(?:cuda-?)?(\d+)\.(\d+)', image or '')
    return (int(m.group(1)), int(m.group(2))) if m else None


def cuda_text(image):
    v = image_cuda(image)
    return '%d.%d' % v if v else None


def devel_image(image):
    """The -devel image of `image`'s CUDA version: what a box needs to build the grinder."""
    return re.sub(r'-(base|runtime)-', '-devel-', image or '')


def can_build(image):
    return '-devel' in (image or '')


def nvcc_command(image=DEFAULT_IMAGE):
    """The build line: one cubin per rented architecture, plus PTX, everything but glibc and the
    driver linked in, so the binary runs in any Ubuntu 22.04+ image."""
    archs = list(GENCODE_ARCHS)
    if (image_cuda(image) or (0, 0)) >= BLACKWELL_CUDA:
        archs.append('120')
    gen = ' '.join('-gencode arch=compute_%s,code=sm_%s' % (a, a) for a in archs)
    # No --threads: nvcc's parallel per-arch compile races on its own temp files
    # ("nvlink fatal: Could not read file ..._dlink.reg.c"): ~1 box in 3 failed (mainnet 2026-11-14)
    return ('nvcc -O3 -std=c++17 %s -gencode arch=compute_89,code=compute_89 '
            '-Xcompiler -static-libgcc -Xcompiler -static-libstdc++ -o grind grind.cu' % gen)


def source_digest(sources):
    """sha256 over the grinder's sources ({name: bytes}): what a binary was built from."""
    h = hashlib.sha256()
    for name in sorted(sources):
        h.update(b'%d:%s\0' % (len(name), name.encode()))
        h.update(b'%d\0' % len(sources[name]))
        h.update(sources[name])
    return h.hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_elf(data):
    """Raises PqbError unless `data` looks like a Linux x86-64 executable of sane size."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 64 or len(data) > MAX_BINARY:
        raise PqbError('not a grinder binary: %d bytes' % len(data or b''))
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1 or data[18:20] != b'\x3e\x00':
        raise PqbError('not a 64-bit x86 ELF executable')


class Binary:
    """A grinder binary: its bytes, sha256, the CUDA version it was built with, where it came
    from (shipped, cache, box N, docker)."""

    def __init__(self, data, cuda, origin):
        check_elf(data)
        self.data, self.cuda, self.origin = bytes(data), cuda, origin
        self.sha256 = sha256(self.data)

    def __repr__(self):
        return 'Binary(%s, cuda %s, %s)' % (self.sha256[:12], self.cuda, self.origin)


def gunzip_capped(blob, cap=MAX_BINARY):
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise PqbError('a grinder binary over %d bytes is not ours' % cap)
    return data


# ---------------------------------------------------------------------------------- shipped
def shipped_name(digest, cuda):
    return 'grind-cuda%s-%s.gz' % (cuda, digest[:16])


def shipped(sources, grinder_dir, cuda):
    """The binary shipped in grinder/bin/ for exactly these sources, sha256-checked, or None."""
    digest = source_digest(sources)
    pin = PREBUILT.get(digest)
    if not pin or pin['cuda'] != cuda or not grinder_dir:
        return None
    path = os.path.join(grinder_dir, 'bin', pin['file'])
    if not os.path.isfile(path):
        return None
    with open(path, 'rb') as f:
        data = gunzip_capped(f.read())
    if sha256(data) != pin['sha256']:
        raise PqbError('%s does not match the sha256 pqb pins for it (%s...): a corrupt or '
                       'altered file. Delete it to build the grinder instead'
                       % (path, pin['sha256'][:16]))
    return Binary(data, cuda, 'shipped %s' % pin['file'])


# ---------------------------------------------------------------------------------- cache
def cache_root():
    return os.environ.get(CACHE_ENV) or os.path.expanduser(os.path.join('~', '.cache', 'pqb',
                                                                        'grinder'))


def _cache_dir(digest, cuda):
    return os.path.join(cache_root(), '%s-cuda%s' % (digest[:32], cuda))


def cached(sources, cuda):
    """The binary an earlier build cached for these sources, if its recorded sha256 holds."""
    d = _cache_dir(source_digest(sources), cuda)
    try:
        with open(os.path.join(d, 'meta.json')) as f:
            meta = json.load(f)
        with open(os.path.join(d, 'grind'), 'rb') as f:
            data = f.read(MAX_BINARY + 1)
    except (OSError, ValueError):
        return None
    if meta.get('sha256') != sha256(data) or meta.get('cuda') != cuda:
        return None
    try:
        return Binary(data, cuda, 'cache (%s)' % meta.get('origin', '?'))
    except PqbError:
        return None


def cache_put(sources, binary):
    """Keep `binary` for later runs from the same sources. Never raises: a cache is a courtesy."""
    d = _cache_dir(source_digest(sources), binary.cuda)
    try:
        os.makedirs(d, exist_ok=True)
        for name, body in (('grind', binary.data),
                           ('meta.json', json.dumps({
                               'sha256': binary.sha256, 'cuda': binary.cuda,
                               'origin': binary.origin,
                               'sources': source_digest(sources)}).encode())):
            tmp = os.path.join(d, name + '.tmp')
            with open(tmp, 'wb') as f:
                f.write(body)
            os.replace(tmp, os.path.join(d, name))
        return d
    except OSError:
        return None


def find(sources, grinder_dir, image):
    """A ready binary for these sources and `image`'s CUDA version (shipped, then cached), or
    None: then the fleet builds it on its first box."""
    cuda = cuda_text(image)
    if cuda is None:
        return None
    return shipped(sources, grinder_dir, cuda) or cached(sources, cuda)


# ---------------------------------------------------------------------------------- docker
def docker_build(sources, image=DEFAULT_IMAGE, docker='docker', log=None):
    """Build the binary locally in the -devel image (linux/amd64; no GPU needed, emulated on an
    ARM Mac, ~2-3 min), with no network inside the container. Optional: nothing in pqb needs
    Docker. Returns a Binary."""
    exe = shutil.which(docker)
    if not exe:
        raise PqbError('no `%s` on PATH' % docker)
    devel = devel_image(image)
    cuda = cuda_text(image)
    with tempfile.TemporaryDirectory() as d:
        for name, body in sources.items():
            with open(os.path.join(d, name), 'wb') as f:
                f.write(body)
        subprocess.run([exe, 'pull', '--platform', 'linux/amd64', devel], check=False,
                       stdout=subprocess.DEVNULL if log is None else None)
        p = subprocess.run([exe, 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none',
                            '-v', '%s:/w' % d, '-w', '/w', devel, 'sh', '-c',
                            nvcc_command(devel) + ' > build.log 2>&1 || '
                            '{ tail -c 3000 build.log >&2; exit 1; }'],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode != 0:
            raise PqbError('docker build failed: %s' % p.stderr.decode('utf-8', 'replace')[-1500:])
        with open(os.path.join(d, 'grind'), 'rb') as f:
            return Binary(f.read(), cuda, 'docker %s' % devel)


def _sources(grinder_dir):
    files = {}
    for name in sorted(os.listdir(grinder_dir)):
        if name.endswith(('.cu', '.cuh')):
            with open(os.path.join(grinder_dir, name), 'rb') as f:
                files[name] = f.read()
    return files


def main(argv=None):
    """python3 -m pqb.grinderbin build [--grinder DIR] [--image IMG] [--ship]

    Builds with Docker into the cache; with --ship also writes grinder/bin/<name>.gz and prints
    the PREBUILT line to pin in this file."""
    import argparse
    ap = argparse.ArgumentParser(prog='python3 -m pqb.grinderbin')
    ap.add_argument('action', choices=['build', 'digest'])
    ap.add_argument('--grinder', default=None)
    ap.add_argument('--image', default=DEFAULT_IMAGE)
    ap.add_argument('--ship', action='store_true')
    a = ap.parse_args(argv)
    gdir = a.grinder or os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..',
                                                     'grinder'))
    sources = _sources(gdir)
    digest = source_digest(sources)
    if a.action == 'digest':
        print(digest)
        return 0
    b = docker_build(sources, a.image, log=True)
    print('built %s: sha256 %s, %d bytes; cached in %s'
          % (b.origin, b.sha256, len(b.data), cache_put(sources, b)))
    if a.ship:
        name = shipped_name(digest, b.cuda)
        os.makedirs(os.path.join(gdir, 'bin'), exist_ok=True)
        with open(os.path.join(gdir, 'bin', name), 'wb') as f:
            # mtime 0 and no file name: the .gz is a function of the binary alone
            with gzip.GzipFile(filename='', mode='wb', fileobj=f, mtime=0, compresslevel=9) as z:
                z.write(b.data)
        print('wrote %s; pin it in pqb/src/pqb/grinderbin.py PREBUILT:' % name)
        print("    '%s': {\n        'cuda': '%s', 'file': '%s',\n        'sha256': '%s'}," % (
            digest, b.cuda, name, b.sha256))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
