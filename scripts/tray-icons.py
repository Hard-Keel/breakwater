# SPDX-License-Identifier: PolyForm-Shield-1.0.0
# Copyright 2026 Hard Keel (https://hardkeel.com)
# Draws the tray icons: the Hard Keel mark in its teal on a dark tile, so it reads as ours on a light or a
# dark taskbar, with the light as a badge in the corner. The badge has a shape as well as a color, so it
# reads for people who can't tell red from green: green circle with a check, yellow triangle with "!",
# red circle with "!". Small sizes keep only the mark's outer rings and center, which stay sharp.
# Usage: python3 scripts/tray-icons.py assets/tray
import sys
from PIL import Image, ImageDraw

TEAL = (90, 169, 157)       # #5aa99d, the Hard Keel teal
TILE = (10, 14, 18)         # #0a0e12
EDGE = (58, 74, 86)         # lets the tile stand off a dark taskbar
COLORS = {"green": (63, 174, 106), "yellow": (232, 176, 38), "red": (217, 83, 79)}
SIZES = {"": 16, "@1.5x": 24, "@2x": 32}
SS = 8  # draw large, then shrink, for smooth edges

# The mark's rings, from build/icon.svg (a 64-unit box centered at 32,32): radius, start and end angle.
RINGS = [(23, 24, 250), (15.5, 200, 415), (8.5, 108, 300)]

def mark(d, cx, cy, scale, px, stroke):
    rings = RINGS[:1] if px <= 16 else RINGS[:2]
    for r, a0, a1 in rings:
        R = r * scale
        d.arc([cx - R, cy - R, cx + R, cy + R], a0, a1, fill=TEAL, width=stroke)
    dot = 3.4 * scale if px <= 16 else 3.4 * scale
    d.ellipse([cx - dot, cy - dot, cx + dot, cy + dot], fill=TEAL)

def badge(d, state, x0, y0, s, outline):
    c = COLORS[state]
    ink = (24, 24, 24) if state == "yellow" else (255, 255, 255)
    if state == "yellow":
        o = outline
        d.polygon([(x0 + s / 2, y0 - o), (x0 + s + o, y0 + s * 0.92 + o * 0.6), (x0 - o, y0 + s * 0.92 + o * 0.6)], fill=TILE)
        d.polygon([(x0 + s / 2, y0), (x0 + s, y0 + s * 0.92), (x0, y0 + s * 0.92)], fill=c)
        w = s * 0.15
        d.rounded_rectangle([x0 + s / 2 - w / 2, y0 + s * 0.3, x0 + s / 2 + w / 2, y0 + s * 0.6], radius=w / 2, fill=ink)
        d.ellipse([x0 + s / 2 - w * 0.6, y0 + s * 0.66, x0 + s / 2 + w * 0.6, y0 + s * 0.66 + w * 1.2], fill=ink)
    else:
        d.ellipse([x0, y0, x0 + s, y0 + s], fill=c, outline=TILE, width=outline)
        if state == "green":
            d.line([(x0 + s * 0.27, y0 + s * 0.52), (x0 + s * 0.44, y0 + s * 0.69), (x0 + s * 0.74, y0 + s * 0.34)], fill=ink, width=int(s * 0.15), joint="curve")
        else:
            w = s * 0.16
            d.rounded_rectangle([x0 + s / 2 - w / 2, y0 + s * 0.2, x0 + s / 2 + w / 2, y0 + s * 0.56], radius=w / 2, fill=ink)
            d.ellipse([x0 + s / 2 - w * 0.62, y0 + s * 0.64, x0 + s / 2 + w * 0.62, y0 + s * 0.64 + w * 1.24], fill=ink)

def draw(state, px):
    n = px * SS
    im = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, n - 1, n - 1], radius=n * 0.22, fill=TILE, outline=EDGE, width=max(SS, int(n * 0.045)))
    # The mark sits up and to the left, leaving the corner for the badge.
    cx = cy = n * 0.42
    scale = n * 0.33 / 23
    mark(d, cx, cy, scale, px, stroke=max(int(n * (0.1 if px <= 16 else 0.075)), SS))
    s = n * (0.62 if px <= 16 else 0.56)
    badge(d, state, n - s, n - s, s, outline=int(n * 0.07))
    return im.resize((px, px), Image.LANCZOS)

out = sys.argv[1]
for state in COLORS:
    for suffix, px in SIZES.items():
        draw(state, px).save(f"{out}/tray-{state}{suffix}.png")
