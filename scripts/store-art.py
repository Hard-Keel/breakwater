# SPDX-License-Identifier: PolyForm-Shield-1.0.0
# Copyright 2026 Hard Keel (https://hardkeel.com)
# Development only: the tile and logo pictures the Microsoft Store package needs, drawn from build/icon.png.
from PIL import Image
logo = Image.open("build/icon.png").convert("RGBA")
bbox = logo.getbbox()
logo = logo.crop(bbox)

def place(size, scale, bg):
    w, h = size
    canvas = Image.new("RGBA", size, bg)
    side = int(min(w, h) * scale)
    mark = logo.resize((side, side), Image.LANCZOS)
    canvas.alpha_composite(mark, ((w - side) // 2, (h - side) // 2))
    return canvas

DARK = (10, 14, 18, 255)
CLEAR = (0, 0, 0, 0)
for name, size, scale, bg in (
    ("StoreLogo", (50, 50), 0.92, CLEAR),
    ("Square44x44Logo", (44, 44), 0.92, CLEAR),
    ("Square150x150Logo", (150, 150), 0.56, DARK),
    ("Wide310x150Logo", (310, 150), 0.56, DARK),
    ("LargeTile", (310, 310), 0.5, DARK),
    ("SmallTile", (71, 71), 0.6, DARK),
):
    place(size, scale, bg).save(f"build/appx/{name}.png")
