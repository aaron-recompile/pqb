"""A small QR code encoder (ISO/IEC 18004), so `pqb deposit address` can show a code a phone
wallet scans, with no third-party dependency.

Byte mode, error-correction level M, versions 1-9 (up to 180 bytes): enough for a BIP21 URI.
The construction follows the standard step by step; tests decode its output with OpenCV.
"""

# level M: (total codewords, EC codewords per block, [(blocks, data codewords per block), ...])
_M = {
    1: (26, 10, [(1, 16)]),
    2: (44, 16, [(1, 28)]),
    3: (70, 26, [(1, 44)]),
    4: (100, 18, [(2, 32)]),
    5: (134, 24, [(2, 43)]),
    6: (172, 16, [(4, 27)]),
    7: (196, 18, [(4, 31)]),
    8: (242, 22, [(2, 38), (2, 39)]),
    9: (292, 22, [(3, 36), (2, 37)]),
}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
          7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46]}
_FORMAT_M = 0  # the two error-correction-level bits for M


def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _codewords(payload):
    for version in range(1, 10):
        total, ec, groups = _M[version]
        capacity = sum(n * k for n, k in groups)
        if len(payload) + 2 <= capacity:  # 4-bit mode + 8-bit count + data, rounded up
            break
    else:
        raise ValueError('QR payload too long: %d bytes (max 180)' % len(payload))
    bits = [0, 1, 0, 0] + [(len(payload) >> i) & 1 for i in range(7, -1, -1)]
    for b in payload:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    cap_bits = capacity * 8
    bits += [0] * min(4, cap_bits - len(bits))
    bits += [0] * (-len(bits) % 8)
    data = [int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(data) < capacity:
        data.append(pad)
        pad ^= 0xEC ^ 0x11
    blocks, k = [], 0
    div = _rs_divisor(ec)
    for n, size in groups:
        for _ in range(n):
            blocks.append((data[k:k + size], _rs_remainder(data[k:k + size], div)))
            k += size
    out = []
    for i in range(max(len(d) for d, _ in blocks)):
        out += [d[i] for d, _ in blocks if i < len(d)]
    for i in range(ec):
        out += [e[i] for _, e in blocks]
    assert len(out) == total
    return version, out


class _Grid:
    def __init__(self, version):
        self.version = version
        self.size = 17 + 4 * version
        self.mod = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def set(self, x, y, dark):
        self.mod[y][x] = bool(dark)
        self.fn[y][x] = True

    def functions(self):
        s = self.size
        for i in range(s):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (s - 4, 3), (3, s - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < s and 0 <= y < s:
                        d = max(abs(dx), abs(dy))
                        self.set(x, y, d not in (2, 4))
        pos = _ALIGN[self.version]
        last = len(pos) - 1
        for i, a in enumerate(pos):
            for j, b in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(a + dx, b + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)
        if self.version >= 7:
            rem = self.version
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.version << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1
                a, b = s - 11 + i % 3, i // 3
                self.set(a, b, bit)
                self.set(b, a, bit)

    def format_bits(self, mask):
        data = _FORMAT_M << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        s = self.size

        def bit(i):
            return (bits >> i) & 1
        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(s - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, s - 15 + i, bit(i))
        self.set(8, s - 8, True)

    def place(self, codewords):
        s, i, n = self.size, 0, len(codewords) * 8
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = s - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < n:
                        self.mod[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, mask):
        f = (lambda y, x: (x + y) % 2 == 0, lambda y, x: y % 2 == 0, lambda y, x: x % 3 == 0,
             lambda y, x: (x + y) % 3 == 0, lambda y, x: (y // 2 + x // 3) % 2 == 0,
             lambda y, x: x * y % 2 + x * y % 3 == 0,
             lambda y, x: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda y, x: ((x + y) % 2 + x * y % 3) % 2 == 0)[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fn[y][x] and f(y, x):
                    self.mod[y][x] = not self.mod[y][x]

    def penalty(self):
        m, s, p = self.mod, self.size, 0
        lines = [row for row in m] + [[m[y][x] for y in range(s)] for x in range(s)]
        for line in lines:
            run = 1
            for a, b in zip(line, line[1:]):
                if a == b:
                    run += 1
                else:
                    p += run - 2 if run >= 5 else 0
                    run = 1
            p += run - 2 if run >= 5 else 0
            text = ''.join('1' if v else '0' for v in line)
            for pat in ('10111010000', '00001011101'):
                p += 40 * text.count(pat)
        for y in range(s - 1):
            for x in range(s - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        dark = sum(sum(row) for row in m)
        p += 10 * (abs(dark * 20 - s * s * 10) // (s * s))
        return p


def encode(text):
    """The QR code for `text` as a square list of rows, True = dark. No quiet zone."""
    version, cw = _codewords(text.encode('utf-8'))
    best = None
    for mask in range(8):
        g = _Grid(version)
        g.functions()
        g.place(cw)
        g.apply_mask(mask)
        g.format_bits(mask)
        score = g.penalty()
        if best is None or score < best[0]:
            best = (score, g)
    return best[1].mod


def terminal(text, quiet=2):
    """The QR code drawn with half-block characters, two module rows per line, in explicit black
    on white so it scans on light and dark terminal themes alike."""
    m = encode(text)
    s = len(m) + 2 * quiet
    grid = [[False] * s for _ in range(s)]
    for y, row in enumerate(m):
        for x, v in enumerate(row):
            grid[y + quiet][x + quiet] = v
    if s % 2:
        grid.append([False] * s)
    chars = {(False, False): ' ', (True, True): '█', (True, False): '▀',
             (False, True): '▄'}
    out = []
    for y in range(0, len(grid), 2):
        line = ''.join(chars[(grid[y][x], grid[y + 1][x])] for x in range(s))
        out.append('\x1b[30;107m' + line + '\x1b[0m')
    return '\n'.join(out)
