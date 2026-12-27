#!/usr/bin/env python3
"""Generate docs/assets/readme/architecture-{light,dark}.svg from one layout.

Single source of truth for the architecture diagram (rebuild after any edit;
do not hand-edit the SVGs). Every text element is width-estimated and the
build FAILS if any element would cross the content bounds, so clipping cannot
ship. Edge labels sit in their own band above the line, the legend is a
labeled panel, and the viewBox is computed from the content extents.

Usage: python3 gen-architecture.py
"""
import html
import pathlib
import sys

MONO = "ui-monospace, 'SF Mono', Menlo, monospace"
SANS = "ui-sans-serif, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"

W_SANS = 0.80          # conservative px-per-char factor of font size
W_MONO = 0.62
W = 960
MARGIN = 24
RIGHT_LIMIT = W - MARGIN

def esc(s):
    return html.escape(s, quote=True)

def tw(text, size, mono=False):
    return len(text) * size * (W_MONO if mono else W_SANS)

class Palette:
    # Ink-block design: primary boxes are solid ink with inverted text,
    # secondary boxes are quiet fills with strong strokes, edges are full
    # ink at 2px. Two grays only, everything opaque (no alpha anywhere:
    # translucent fills are what make gray palettes read muddy).
    def __init__(self, dark):
        if dark:
            self.bg="#09090b"
            self.block="#fafafa"      # solid ink block (primary boxes)
            self.block_text="#09090b" # inverted text on the ink block
            self.panel="#1f1f23"      # quiet fill (legend panel)
            self.pstroke="#52525b"    # secondary stroke
            self.ink="#fafafa"        # primary text
            self.body="#fafafa"       # body text (single gray)
            self.faint="#a1a1aa"      # secondary gray (headers/captions)
            self.arrow="#fafafa"
            self.cell=["#fafafa","#a1a1aa","#52525b"]
            self.ctext=["#09090b","#09090b","#fafafa"]
        else:
            self.bg="#ffffff"
            self.block="#111111"
            self.block_text="#ffffff"
            self.panel="#f4f4f5"
            self.pstroke="#111111"
            self.ink="#111111"
            self.body="#111111"
            self.faint="#71717a"
            self.arrow="#111111"
            self.cell=["#111111","#71717a","#d4d4d8"]
            self.ctext=["#ffffff","#ffffff","#111111"]

class Build:
    def __init__(self, pal):
        self.pal = pal
        self.parts = []
        self.checks = []   # (label, left, right) extent assertions

    def text(self, x, y, s, size, fill, anchor="start", mono=False, weight=None, tag=""):
        w = tw(s, size, mono)
        if anchor == "middle":
            left, right = x - w/2, x + w/2
        elif anchor == "end":
            left, right = x - w, x
        else:
            left, right = x, x + w
        self.checks.append((tag or s[:26], left, right))
        wt = f' font-weight="{weight}"' if weight else ""
        fam = MONO if mono else SANS
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" '
            f'fill="{fill}" text-anchor="{anchor}"{wt}>{esc(s)}</text>')

    def box(self, x, y, w, h, fill, stroke, rx=8, sw=1.4):
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')

    def line(self, x1, y1, x2, y2, stroke, sw=2.0):
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{stroke}" '
            f'stroke-width="{sw}" marker-end="url(#ah)"/>')

def build(dark):
    p = Palette(dark)
    b = Build(p)
    P = MARGIN

    # ---- band 1 headers ----
    hy = P + 16
    b.text(P, hy, "ENTROPY SOURCES", 12, p.ink, weight="600")
    b.text(330, hy, "KDC FEDERATION", 12, p.ink, weight="600")
    b.text(650, hy, "SAME TAPES, MORE SHAPES", 12, p.ink, weight="600")

    # ---- sources ----
    sy = hy + 14
    bh, bw = 44, 150
    for i, n in enumerate(["QKD", "SKG", "RNG"]):
        y = sy + i * (bh + 12)
        b.box(P, y, bw, bh, p.block, p.block)
        b.text(P + bw/2, y + bh/2 + 5, n, 15, p.block_text, anchor="middle", weight="600")

    # ---- KDCs ----
    kx = 330
    for i in range(3):
        y = sy + i * (bh + 12)
        b.box(kx, y, bw, bh, p.block, p.block)
        b.text(kx + bw/2, y + bh/2 + 5, f"KDC {i}", 15, p.block_text, anchor="middle", weight="600")
    kdc_bot = sy + 2 * (bh + 12) + bh

    for i in range(3):
        y = sy + i * (bh + 12) + bh/2
        b.line(P + bw, y, kx - 6, y, p.arrow)

    # ---- right column (groups + dispersal) ----
    gx, gw = 650, W - MARGIN - 650          # 650..936
    gh = 68
    g1 = sy
    b.box(gx, g1, gw, gh, p.block, p.block)
    b.text(gx + 14, g1 + 24, "GROUPS", 15, p.block_text, weight="700")
    b.text(gx + 14, g1 + 42, "delivery + membership epochs", 12, p.block_text)
    b.text(gx + 14, g1 + 58, "1k delivery-open: 203-214 µs", 12, p.block_text)
    g2 = g1 + gh + 12
    b.box(gx, g2, gw, gh, p.block, p.block)
    b.text(gx + 14, g2 + 24, "DISPERSAL", 15, p.block_text, weight="700")
    b.text(gx + 14, g2 + 42, "Yamamoto ramp + IDA", 12, p.block_text)
    b.text(gx + 14, g2 + 58, "proactive re-sharing", 12, p.block_text)

    # arrows KDC -> groups / dispersal, label in the clear gap
    kr = kx + bw
    b.line(kr, sy + bh/2, gx - 6, g1 + gh/2, p.arrow)
    b.line(kr, sy + bh + 12 + bh/2, gx - 6, g2 + gh/2, p.arrow)
    b.text((kr + gx)/2, sy + bh/2 - 12, "s_i ⊕ tape_i", 12, p.ink,
           anchor="middle", weight="600", tag="split-label")

    # ---- band 2: endpoints ----
    band2 = kdc_bot + 34
    b.text(P, band2, "ENDPOINTS: CARVE & DATA PATH", 12, p.ink, weight="600")
    ey = band2 + 12
    eh, ew = 92, 400
    ax, bx = P, W - MARGIN - ew
    for label, x in (("ENDPOINT A", ax), ("ENDPOINT B", bx)):
        b.box(x, ey, ew, eh, p.block, p.block, rx=10)
        b.text(x + 16, ey + 24, label, 15, p.block_text, weight="700")
        b.text(x + 16, ey + 52, "K = [ tagpad_send | tagpad_recv |", 12.5,
               p.block_text, mono=True)
        b.text(x + 16, ey + 70, "      otp_allowance | prep_slice? | audit_pad ]",
               12.5, p.block_text, mono=True)

    wy = ey + eh/2
    b.line(ax + ew, wy, bx - 6, wy, p.arrow)
    gcx = (ax + ew + bx) / 2
    b.text(gcx, wy - 20, "one-time WC-MAC", 12, p.ink, anchor="middle", weight="600",
           tag="wire-label-1")
    b.text(gcx, wy - 6, "+54 B/frame", 12, p.body, anchor="middle", tag="wire-label-2")

    # KDC column down into the endpoints band
    b.line(kx + bw/2, kdc_bot, kx + bw/2, ey - 6, p.arrow)

    # ---- captions (two lines, measured) ----
    cy = ey + eh + 30
    b.text(W/2, cy,
           "Wire: punctual slots, one-time WC-MAC tags (+54 B/frame), resync; erasure ledger-checked",
           12, p.body, anchor="middle", tag="caption-1")
    b.text(W/2, cy + 18,
           "No KDC ever holds K: IT secrecy against n-1 corrupted KDCs (ProVerif 1/3, 2/3)",
           12, p.body, anchor="middle", tag="caption-2")

    # ---- legend panel, centered ----
    ly = cy + 18 + 26
    rows = [
        ("tape material (commissioned once, delivered split)", p.cell[0], p.ctext[0]),
        ("guards + one-time MAC (the wire)", p.cell[1], p.ctext[1]),
        ("endpoint-held carve slices", p.cell[2], p.ctext[2]),
    ]
    lw, rh = 480, 22
    lh = 16 + len(rows) * rh + 8
    lx = (W - lw) / 2
    b.box(lx, ly, lw, lh, p.panel, p.pstroke)
    b.text(lx + 12, ly + 20, "LEGEND", 11, p.faint)
    yy = ly + 38
    for label, fill, tc in rows:
        b.parts.append(
            f'<rect x="{lx + 12}" y="{yy - 11}" width="14" height="14" rx="2" fill="{fill}"/>')
        b.text(lx + 34, yy, label, 12, p.body)
        yy += rh

    h = ly + lh + MARGIN

    # ---- extent assertions: nothing may cross the content bounds ----
    bad = [(t, l, r) for (t, l, r) in b.checks if l < P - 1 or r > RIGHT_LIMIT + 1]
    if bad:
        for t, l, r in bad:
            print(f"OVERFLOW [{ 'dark' if dark else 'light' }] {t}: {l:.0f}..{r:.0f}", file=sys.stderr)
        sys.exit(1)

    body = "".join(b.parts)
    marker = ('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" '
              'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
              f'<path d="M 0 0 L 10 5 L 0 10 z" fill="{p.arrow}"/></marker></defs>')
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" '
            f'viewBox="0 0 {W} {h}" role="img" aria-label="nodus-loom architecture: '
            f'entropy sources, KDC federation with split delivery, endpoint carve '
            f'and one-time WC-MAC wire; groups and dispersal reuse the same tapes.">')
    return head + marker + f'<rect width="{W}" height="{h}" fill="{p.bg}"/>' + body + "</svg>"

def main():
    root = pathlib.Path(__file__).resolve().parent
    (root / "architecture-light.svg").write_text(build(False))
    (root / "architecture-dark.svg").write_text(build(True))
    print("wrote architecture-light.svg + architecture-dark.svg (extent checks passed)")

if __name__ == "__main__":
    main()
