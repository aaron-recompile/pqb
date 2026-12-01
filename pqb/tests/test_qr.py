"""The deposit address's QR code and BIP21 payment URI."""
import random
import string
import unittest

from pqb import qr
from pqb.seedcli import bip21

try:
    import cv2
    import numpy as np
except ImportError:  # OpenCV is a test-only cross-check, not a dependency
    cv2 = None


def _image(m, scale=8, quiet=4):
    s = len(m) + 2 * quiet
    a = np.full((s, s), 255, np.uint8)
    for y, row in enumerate(m):
        for x, v in enumerate(row):
            if v:
                a[y + quiet, x + quiet] = 0
    return cv2.resize(a, (s * scale, s * scale), interpolation=cv2.INTER_NEAREST)


class Bip21(unittest.TestCase):
    def test_uri(self):
        self.assertEqual(bip21('bc1qexample'), 'bitcoin:bc1qexample')
        self.assertEqual(bip21('bc1qexample', 40000), 'bitcoin:bc1qexample?amount=0.0004')
        self.assertEqual(bip21('bc1qexample', 100000000), 'bitcoin:bc1qexample?amount=1')
        self.assertEqual(bip21('bc1qexample', 123456789), 'bitcoin:bc1qexample?amount=1.23456789')


class Encoder(unittest.TestCase):
    def test_sizes_and_finders(self):
        for n, size in ((10, 21), (60, 33), (180, 53)):
            m = qr.encode('x' * n)
            self.assertEqual(len(m), size)
            for ox, oy in ((0, 0), (size - 7, 0), (0, size - 7)):
                self.assertTrue(all(m[oy][ox + i] for i in range(7)))
                self.assertTrue(all(m[oy + 3][ox + 2 + i] for i in range(3)))

    def test_too_long(self):
        with self.assertRaises(ValueError):
            qr.encode('x' * 181)

    def test_terminal_has_no_bare_newlines_inside_codes(self):
        out = qr.terminal('bitcoin:bc1qexample?amount=0.0004')
        self.assertTrue(all(line.startswith('\x1b[30;107m') for line in out.split('\n')))

    @unittest.skipIf(cv2 is None, 'OpenCV not installed')
    def test_matches_opencv_encoder(self):
        """Module for module against OpenCV's encoder, for the mask it picked. The one allowed
        difference is remainder bits (at most 7), which the standard leaves light and OpenCV
        does not."""
        rnd = random.Random(3)
        for _ in range(60):
            t = ''.join(rnd.choice(string.ascii_lowercase + string.digits)
                        for _ in range(rnd.randint(1, 175)))
            version, cw = qr._codewords(t.encode())
            p = cv2.QRCodeEncoder_Params()
            p.correction_level = cv2.QRCODE_ENCODER_CORRECT_LEVEL_M
            p.mode = cv2.QRCODE_ENCODER_MODE_BYTE
            p.version = version
            ref = cv2.QRCodeEncoder.create(p).encode(t)
            ys, xs = np.where(ref == 0)
            dark = ref[ys.min():ys.max() + 1, xs.min():xs.max() + 1] == 0
            matched = False
            for mask in range(8):
                g = qr._Grid(version)
                g.functions()
                g.place(cw)
                g.apply_mask(mask)
                g.format_bits(mask)
                diff = np.array(g.mod) != dark
                if diff.sum() <= 7 and not (diff & np.array(g.fn)).any():
                    matched = True
                    break
            self.assertTrue(matched, (version, t))

    @unittest.skipIf(cv2 is None, 'OpenCV not installed')
    def test_deposit_uri_decodes(self):
        uri = bip21('bc1q' + 'q' * 38, 40000)
        got, _, _ = cv2.QRCodeDetector().detectAndDecode(_image(qr.encode(uri)))
        self.assertEqual(got, uri)


if __name__ == '__main__':
    unittest.main()
