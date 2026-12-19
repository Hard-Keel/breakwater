# SPDX-License-Identifier: PolyForm-Shield-1.0.0
# Copyright 2026 Hard Keel (https://hardkeel.com)
# Development only: turns the drawn PNGs into the 24-bit BMPs the Windows installer needs.
# Each BMP is exactly the size the installer's picture box has at that screen scale, so Windows never stretches it.
from PIL import Image
import os
BASE = {"sidebar": (164, 314), "header": (150, 57)}
SCALES = (100, 125, 150, 175, 200, 225, 250, 300)
for name, (w, h) in BASE.items():
    for pct in SCALES:
        src = f"build/installer/{name}-{pct}.png"
        size = (round(w * pct / 100), round(h * pct / 100))
        im = Image.open(src).convert("RGB")
        if im.size != size:
            im = im.resize(size, Image.LANCZOS)
        im.save(f"build/installer/{name}-{pct}.bmp")
        os.remove(src)
    # The default the installer starts with, before it knows the screen scale.
    Image.open(f"build/installer/{name}-200.bmp").save(f"build/installer-{name}.bmp")
