"""Social preview images: the backdrop from tools/render-og.ts with the site's own type on it.

    node tools/render-og.ts && python3 tools/og.py        (or: npm run og)

Writes web/og/<name>.jpg, 1200x630, which is what Open Graph and Twitter's large card want.
The Worker picks one per route and fills in the title and description (worker/index.ts).

The type is San Francisco, the face the site actually renders in, at the weights and the tracking
theme.css asks for: .kicker is uppercase at +.16em, .display is 800 at -.045em. Pillow has no
letter-spacing, so every line is drawn a character at a time with the tracking added to each
advance; that also lets one line carry two colours, which is how the accent words work.
"""
import pathlib
import subprocess

from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 630
ROOT = pathlib.Path(__file__).resolve().parent.parent
FRAMES = ROOT / 'tools' / '.og-frames'
OUT = ROOT / 'web' / 'og'
SF = '/System/Library/Fonts/SFNS.ttf'

# web/theme.css
FG = (243, 245, 255)
ACCENT = (126, 150, 255)      # --brand-2 lifted a little, the way the shine gradient reads
KICKER = (196, 204, 254)      # --brand-1
LEDE = (195, 193, 230)
FOOT = (167, 175, 219)

MARGIN = 80
# how wide a headline may run before it is shrunk: the art needs room on the right
COLUMN = 880

# Each card: the eyebrow, the headline as (text, accent?) spans per line, and one line under it.
# The words are the pages' own -- a preview that promises something the page does not say is a
# worse preview than a plain one.
CARDS = {
    'home': dict(
        kicker='POST-QUANTUM BITCOIN EXPLORER',
        title=[[('Bitcoin a ', 0), ('quantum', 1)], [('computer', 1), (' can’t steal', 0)]],
        lede='UTXOs secured by a hash-based signature scheme',
    ),
    'learn': dict(
        kicker='HOW IT WORKS',
        title=[[('A Bitcoin locking script that a', 0)], [('quantum computer', 1), (' can’t break', 0)]],
        lede='The threat, the locking script, the grind, the spending transaction, and the hybrid signature.',
    ),
    'compare': dict(
        kicker='COMPARE THE SCHEMES',
        title=[[('PQB', 1), (' and ', 0), ('QSB', 1)], [('side by side', 0)]],
        lede='Two post-quantum constructions, both under today’s consensus rules.',
    ),
    'decode': dict(
        kicker='DECODE',
        title=[[('Paste a script.', 0)], [('See what it ', 0), ('does', 1), ('.', 0)]],
        lede='Any locking script or raw transaction, read in this browser.',
    ),
    'tx': dict(
        kicker='TRANSACTION',
        title=[[('Watch a spending transaction', 0)], [('run, ', 0), ('opcode by opcode', 1)]],
        lede='Re-executed in your browser, with every secret it made public.',
    ),
    'lock': dict(
        kicker='LOCKING SCRIPT',
        title=[[('A UTXO with no', 0)], [('public key', 1)]],
        lede='109 hash commitments and the hash of an owner key: a hybrid signature.',
    ),
    'block': dict(
        kicker='BLOCK',
        title=[[('Post-quantum activity,', 0)], [('block by block', 1)]],
        lede='Every transaction checked: what funds a locking script, and what spends one.',
    ),
}


def font(weight, size):
    f = ImageFont.truetype(SF, size)
    f.set_variation_by_name(weight)
    return f


def tracked(draw, x, y, spans, f, tracking, colours):
    """One line, character by character, so it can carry tracking and more than one colour."""
    for text, kind in spans:
        for ch in text:
            draw.text((x, y), ch, font=f, fill=colours[kind])
            x += f.getlength(ch) + tracking
    return x


def width(spans, f, tracking):
    return sum(f.getlength(ch) + tracking for text, _ in spans for ch in text)


def scrim(img):
    """Darken the column the type sits in, and the strip the footer sits on.

    The backdrop is dark but its bright cubes drift anywhere, and white text over one of them is
    unreadable -- so is a grey domain name over a lit edge. The gradient keeps the art visible on
    the right, where nothing is written, and the bottom band runs the full width because the
    footer does.
    """
    base = Image.new('RGB', (W, H), (9, 11, 26))
    mask = Image.new('L', (W, H))
    px = mask.load()
    for x in range(W):
        # 0.86 at the left edge, gone by four fifths across
        a = max(0.0, 0.86 * (1 - (x / (W * 0.80)) ** 1.6))
        for y in range(H):
            b = max(a, 0.78 * max(0.0, (y - H * 0.70) / (H * 0.30)) ** 0.8)
            px[x, y] = int(255 * min(0.93, b))
    return Image.composite(base, img, mask)


def card(name, spec):
    img = scrim(Image.open(FRAMES / f'{name}.png').convert('RGB'))
    d = ImageDraw.Draw(img)
    colours = {0: FG, 1: ACCENT}

    lines = spec['title']
    size = 86
    f_title = font('Heavy', size)
    # two long lines would run into the art: shrink until both fit the text column
    while max(width(l, f_title, -size * 0.045) for l in lines) > COLUMN and size > 56:
        size -= 2
        f_title = font('Heavy', size)

    f_kicker, f_lede = font('Bold', 21), font('Regular', 27)
    block = len(lines) * int(size * 1.06) + 40 + 34 + 52
    y = (H - block) // 2 - 10

    tracked(d, MARGIN, y, [(spec['kicker'], 0)], f_kicker, 21 * 0.16, {0: KICKER})
    y += 40 + 18
    for line in lines:
        tracked(d, MARGIN, y, line, f_title, -size * 0.045, colours)
        y += int(size * 1.06)
    y += 18
    d.text((MARGIN, y), spec['lede'], font=f_lede, fill=LEDE)

    footer(d, img)
    OUT.mkdir(parents=True, exist_ok=True)
    img.save(OUT / f'{name}.jpg', quality=88, optimize=True, progressive=True)
    return OUT / f'{name}.jpg'


def mark(size):
    """The site's own logo (icon.logo in src/app/fx/icons.ts): a cube in outline, a fainter one
    inside it, and a keyhole. Drawn at 4x and shrunk, because Pillow does not antialias shapes,
    and filled through the same diagonal gradient the SVG uses."""
    s4 = size * 4
    k = s4 / 32          # the SVG's 32x32 viewBox
    hexagon = [(16, 2.5), (27.7, 9.25), (27.7, 22.75), (16, 29.5), (4.3, 22.75), (4.3, 9.25)]
    inner = [(16, 8.5), (22.5, 12.25), (22.5, 19.75), (16, 23.5), (9.5, 19.75), (9.5, 12.25)]
    sc = lambda pts: [(x * k, y * k) for x, y in pts]

    solid, faint = Image.new('L', (s4, s4)), Image.new('L', (s4, s4))
    ds, df = ImageDraw.Draw(solid), ImageDraw.Draw(faint)
    ds.polygon(sc(hexagon), outline=255, width=max(1, round(2 * k)))
    ds.ellipse([(16 - 2.4) * k, (14.6 - 2.4) * k, (16 + 2.4) * k, (14.6 + 2.4) * k], fill=255)
    ds.line([(16 * k, 16.6 * k), (16 * k, 20.2 * k)], fill=255, width=max(1, round(2.2 * k)))
    df.polygon(sc(inner), fill=56)
    alpha = Image.composite(Image.new('L', (s4, s4), 255), faint, solid).resize((size, size), Image.LANCZOS)

    grad = Image.new('RGB', (size, size))
    gp = grad.load()
    stops = [(0.0, (228, 233, 242)), (0.55, (103, 139, 255)), (1.0, (69, 104, 243))]
    for x in range(size):
        for y in range(size):
            t = (x + y) / (2 * size - 2)
            for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
                if t <= t1 or t1 == 1.0:
                    u = 0 if t1 == t0 else min(1, max(0, (t - t0) / (t1 - t0)))
                    gp[x, y] = tuple(round(a + (b - a) * u) for a, b in zip(c0, c1))
                    break
    grad.putalpha(alpha)
    return grad


def footer(d, img):
    """The mark and the domain, so a card that gets re-posted still says where it came from."""
    y = H - 72
    m = 28
    img.paste(logo := mark(m), (MARGIN, y - 1), logo)
    f = font('Semibold', 21)
    tracked(d, MARGIN + m + 14, y + 2, [('PQB Explorer', 0)], f, 0.2, {0: (222, 227, 255)})
    f2 = font('Regular', 20)
    w = width([('pqbexplorer.com', 0)], f2, 0.6)
    tracked(d, W - MARGIN - w, y + 3, [('pqbexplorer.com', 0)], f2, 0.6, {0: FOOT})


if __name__ == '__main__':
    if not FRAMES.exists():
        subprocess.run(['node', '--disable-warning=ExperimentalWarning', 'tools/render-og.ts'], cwd=ROOT, check=True)
    for name, spec in CARDS.items():
        p = card(name, spec)
        print(f'{p.relative_to(ROOT)}  {p.stat().st_size // 1024} KiB')
