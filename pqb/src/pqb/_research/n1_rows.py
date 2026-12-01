"""R6/N1 -- every row currently published in notes/SCOREBOARD.md, as one machine-readable table.

Each entry:  tag, generator, section, description, build kwargs, and the numbers the SCOREBOARD
publishes today (ops / bytes / stack / sha256 prefix), so a re-emission can be diffed against them.

`gen` is the sibling generator the row was originally built by and must keep being built by:
  l1  exp/r4l1/l1gen.py     R=2, DER-only, sha1_chain
  m3  exp/r5m3/m3gen.py     l1 + the ungated5 / sound9r / power selector levels
  m1  exp/r5m1/m1gen.py     l1 + sharing='merged' / 'merged32'   (R=3)
"""
S2 = lambda m, K, l: ('sha256', m, K, l)
SD = lambda m, K, l: ('sha256_der', m, K, l)
RD = lambda m, K, l: ('ripemd160', m, K, l)
S1 = lambda m, K, l: ('sha1', m, K, l)
S1D = lambda m, K, l: ('sha1_der', m, K, l)
N = ('none', 0)
SO = lambda L: ('sound10', L)
U5 = lambda L: ('ungated5', L)
C = lambda t, n, P, dg=True, g='stride3', R=2: dict(R=R, gadget=g, dg=dg, t=list(t), n=n, P=P)

# tag, gen, section, description, cfg, der_pk33, published (ops, bytes, stack, sha256-prefix)
ROWS = [
 # ---------------- SCOREBOARD "ROUND 4" table ------------------------------------------
 ('R4a', 'l1', 'R4', 'min GRIND at Cat 1 (DER-only, OP_0 pubkey)',
  C((6, 6), 228, [SD(6, 32, SO(1)), SD(6, 32, SO(2)), SD(6, 32, SO(2))]), False,
  (201, 9982, 798, 'f2ae3db1dc55098e')),
 ('R4b', 'l1', 'R4', 'min GRIND, no new consensus dep (= R3a)',
  C((6, 6), 226, [S2(6, 32, SO(1)), S2(12, 32, SO(2)), S2(12, 32, SO(2))]), False,
  (201, 9921, 794, 'a04c6fc874545412')),
 ('R4c', 'l1', 'R4', 'min TOTAL at Cat 1 (DER-only)',
  C((8, 9), 109, [SD(6, 12, N), SD(12, 16, N), SD(4, 16, N)]), False,
  (198, 4788, 416, '77e26d357e09d5c8')),
 ('R4d', 'l1', 'R4', 'min TOTAL, no new consensus dep',
  C((8, 9), 109, [S2(6, 12, N), S2(12, 24, N), S2(12, 12, N)]), False,
  (196, 4871, 426, '963062a7e220b49d')),
 ('R4e', 'l1', 'R4', 'min TOTAL surviving e=1 (DER-only pinning)',
  C((8, 8), 147, [SD(2, 16, N), S2(2, 24, N), S2(2, 32, N)]), False,
  (193, 6590, 541, '6a392fadd8c2ead6')),
 ('R4f', 'l1', 'R4', 'min TOTAL surviving e=1, no new dep',
  C((8, 8), 148, [S2(2, 24, N), S2(2, 24, N), S2(2, 32, N)]), False,
  (193, 6790, 552, '9eccd36f52bd8579')),
 ('R4g', 'l1', 'R4', 'min GRIND surviving e=1',
  C((7, 7), 192, [SD(2, 32, SO(1)), S2(2, 64, N), S2(2, 64, SO(1))]), False,
  (195, 9996, 752, 'fbf434e1b4d741d2')),
 ('R4h', 'l1', 'R4', 'min TOTAL at the R=2 family ceiling',
  C((8, 8), 155, [RD(2, 24, N), RD(2, 32, N), RD(2, 48, N)]), False,
  (193, 7518, 585, '80721be122e5d327')),
 ('R4i', 'l1', 'R4', 'min GRIND at the R=2 family ceiling',
  C((7, 7), 202, [RD(2, 32, SO(1)), RD(2, 64, N), RD(2, 48, SO(1))]), False,
  (195, 9979, 766, '7bee11d4293af3b0')),
 ('R4s', 'l1', 'R4', 'S=2 tier, ONE round, sub-Cat-1',
  C((9,), 87, [S1(2, 32, SO(3)), S1D(2, 32, SO(3))], R=1), False,
  (182, 4807, 362, '26f5b6e0113dbbaa')),
 # ---------------- SCOREBOARD "ROUND 5" table ------------------------------------------
 ('R5a', 'l1', 'R5', 'min GRIND at Cat 1 = R4a + PK33 + INDEP',
  C((6, 6), 225, [SD(6, 32, SO(1)), SD(6, 32, SO(2)), SD(6, 32, SO(2))]), True,
  (201, 9985, 789, '67f7b5322e71df7a')),
 ('R5g', 'l1', 'R5', 'min GRIND at Cat 1 with NO depth guard',
  C((7, 7), 195, [SD(6, 32, SO(1)), SD(6, 64, SO(0)), SD(6, 48, SO(1))], dg=False), True,
  (201, 9891, 744, '09e222d1c41b2505')),
 ('R5b+', 'l1', 'R5', 'min GRIND, no new consensus dep (n=228)',
  C((6, 6), 228, [S2(6, 32, SO(1)), S2(12, 32, SO(2)), S2(12, 32, SO(2))]), False,
  (201, 9987, 800, 'ebb8600ad3c17475')),
 ('R5b', 'l1', 'R5', 'the same at R3a/R4b\'s own n=226 -- R4b made spendable',
  C((6, 6), 226, [S2(6, 32, SO(1)), S2(12, 32, SO(2)), S2(12, 32, SO(2))]), False,
  (201, 9923, 794, 'f0bfd78c0ca5dfb0')),
 ('R5c', 'l1', 'R5', 'min TOTAL at Cat 1 = R4c + PK33 + INDEP',
  C((8, 9), 109, [SD(6, 12, N), SD(12, 16, N), SD(4, 16, N)]), True,
  (198, 4887, 416, 'fb29e728dd42f355')),
 ('R5d', 'm3', 'R5', 'min TOTAL, no new consensus dep (ungated5 on round 0)',
  C((8, 9), 109, [S2(6, 12, N), S2(12, 16, U5(1)), S2(6, 16, N)]), False,
  (201, 4796, 419, '04c0b1ff0c948ae3')),
 ('R5e', 'l1', 'R5', 'min TOTAL surviving e=1 = R4e + PK33 + PIN + INDEP',
  C((8, 8), 147, [SD(2, 16, N), S2(2, 24, N), S2(2, 32, N)]), True,
  (193, 6623, 541, 'be1f8fbb81ff07c8')),
 ('R5h', 'l1', 'R5', 'min TOTAL at the R=2 family ceiling = R4h + PIN + INDEP',
  C((8, 8), 155, [RD(2, 24, N), RD(2, 32, N), RD(2, 48, N)]), False,
  (193, 7520, 585, '05d9c874b23033ff')),
]

# ---------------- SCOREBOARD "ROUND 5" R=3 merged table (m1gen) ---------------------------
# tag, sharing, t_list, n, [(pred, m, K) x4], published (ops, bytes, stack, sha)
M1ROWS = [
 ('M1a', 'merged', [6, 6, 6], 351,
  [('ripemd160', 2, 1), ('ripemd160', 6, 32), ('ripemd160', 6, 32), ('ripemd160', 6, 32)],
  (201, 9846, 461, '3ab56e9a2b98d3ec')),
 ('M1b', 'merged', [6, 6, 6], 256,
  [('sha256', 12, 1), ('sha256', 12, 64), ('sha256', 12, 64), ('sha256', 12, 64)],
  (199, 9863, 462, '9e698c0ea1d0a08b')),
 ('M1c', 'merged', [6, 6, 6], 300,
  [('sha256', 12, 1), ('sha256', 12, 24), ('sha256', 12, 24), ('sha256', 12, 24)],
  (199, 8267, 394, 'bc6e70b79226849f')),
 ('M1d', 'merged', [6, 6, 6], 355,
  [('sha256', 12, 1), ('sha256', 12, 32), ('sha256', 12, 32), ('sha256', 12, 32)],
  (199, 9926, 465, 'a3bdfcfbcb17cb2b')),
 ('M1e', 'merged32', [6, 6, 6], 243,
  [('sha256', 12, 1), ('sha256', 12, 24), ('sha256', 12, 24), ('sha256', 12, 24)],
  (199, 9986, 337, 'e309f84374b03011')),
 ('M1f', 'merged32', [6, 6, 6], 258,
  [('sha256', 12, 1), ('sha256', 12, 16), ('sha256', 12, 16), ('sha256', 12, 16)],
  (199, 9977, 344, '811a484615aecc2e')),
]


def kwargs(cfg, der_pk33=None):
    """rc_final-style cfg dict -> l1gen/m3gen build kwargs."""
    P = cfg['P']
    preds = [p[0] for p in P]; ms = [p[1] for p in P]
    Ks = [p[2] for p in P]; Hs = [p[3] for p in P]
    rg = 0
    for r in range(cfg['R']):
        if Ks[r + 1] > 1: rg = r + 1
    kw = dict(R=cfg['R'], t_list=list(cfg['t']), t=cfg['t'][0], n=cfg['n'], m_list=ms, m=ms[0],
              sharing='shared_chained', gadget=cfg['gadget'], depth_guard=cfg['dg'],
              gates=1 if Ks[0] > 1 else 0, round_gates=rg, K=Ks,
              predicate=[p.replace('_der', '') for p in preds], hsel=Hs,
              der_only=[p.endswith('_der') for p in preds],
              sha1_chain=any('sha1' in p for p in preds))
    if der_pk33 is not None:
        kw['der_pk33'] = der_pk33
    return kw


def m1kwargs(sharing, tl, n, P):
    preds = [p[0] for p in P]; ms = [p[1] for p in P]; Ks = [p[2] for p in P]
    return dict(R=3, t_list=tl, n=n, gadget='merged', sharing=sharing, depth_guard=True,
                predicate=preds, m_list=ms, K=Ks, gates=1 if Ks[0] > 1 else 0,
                round_gates=sum(1 for k in Ks[1:] if k > 1), hsel=[('none', 0)] * 4,
                merged_arm='der')
