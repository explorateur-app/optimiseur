"""Dessine le logo (un cadran dont l'aiguille est dans le vert) à chaque taille, puis l'assemble en logo.ico."""
from math import cos, pi, sin
from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageFilter

HERE = Path(__file__).parent
SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
TOP, BOTTOM = 0x12B886, 0x0E6FC4


def draw(size):
    small = size <= 32
    n = max(size * 8, 512)
    u = n / 256
    out = Image.new("RGBA", (n, n))

    def shape(paint):
        m = Image.new("L", (n, n))
        paint(ImageDraw.Draw(m))
        return m

    def lay(mask, color, alpha=1.0):
        layer = color if isinstance(color, Image.Image) else Image.new("RGB", (n, n), color)
        layer = layer.convert("RGBA")
        layer.putalpha(mask.point(lambda v: int(v * alpha)))
        out.alpha_composite(layer)

    # Petites tailles : le carré remplit toute la place et les traits s'épaississent.
    edge = 4 if small else 14
    box = shape(lambda d: d.rounded_rectangle([edge * u, edge * u, (256 - edge) * u, (256 - edge) * u], 62 * u, fill=255))
    t = np.linspace(0, 1, n)[:, None].repeat(n, 1)
    ramp = np.dstack([(TOP >> k & 255) * (1 - t) + (BOTTOM >> k & 255) * t for k in (16, 8, 0)])
    if not small:
        shade = Image.new("L", (n, n))
        shade.paste(box.filter(ImageFilter.GaussianBlur(7 * u)), (0, int(5 * u)))
        lay(shade, "#04263c", 0.35)
    lay(box, Image.fromarray(ramp.astype("uint8"), "RGB"))
    if not small:
        # Un reflet sur le haut, coupé en courbe.
        gloss = shape(lambda d: d.ellipse([-60 * u, -190 * u, 316 * u, 112 * u], fill=255))
        lay(ImageChops.multiply(gloss, box), "white", 0.10)

    cx, cy, r = 128, 146, 74 if small else 72
    w = 30 if small else 24

    def arc(a, b):
        """Trait courbe aux bouts ronds. Angles en tours, 0 en haut, sens des aiguilles."""
        def paint(d):
            steps = 220
            for i in range(steps + 1):
                q = 2 * pi * (a + (b - a) * i / steps)
                x, y = cx + r * sin(q), cy - r * cos(q)
                d.ellipse([(x - w / 2) * u, (y - w / 2) * u, (x + w / 2) * u, (y + w / 2) * u], fill=255)
        return shape(paint)

    lay(arc(-0.31, 0.31), "white", 0.42)
    lay(arc(0.10, 0.31), "white")

    def needle(d):
        q = 2 * pi * 0.118
        x, y = cx + 53 * sin(q), cy - 53 * cos(q)
        d.line([cx * u, cy * u, x * u, y * u], fill=255, width=int((24 if small else 20) * u))
        for px, py, k in [(cx, cy, 21 if small else 19), (x, y, 12 if small else 10)]:
            d.ellipse([(px - k) * u, (py - k) * u, (px + k) * u, (py + k) * u], fill=255)

    lay(shape(needle), "white")
    return out.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    images = {s: draw(s) for s in SIZES}
    images[256].save(HERE / "logo.ico", sizes=[(s, s) for s in SIZES], append_images=[images[s] for s in SIZES[:-1]])
    draw(512).save(HERE / "logo.png")
