"""Drawing helpers for the AliasZero workflow figures.

The style follows the workflow figures of WhatAreYouSaying and OpenCarMind (docs/images/src/fig.js
there): a white page, a title over a thin rule, a grey intro, a "Lanes:" legend of coloured pills,
flat panels with thin borders and a numbered disc, elbow connectors with filled arrowheads, and a grey
file reference at the bottom of each panel. A red dashed outline or line marks a path off the line.

Those figures are drawn in a browser. This file draws the same shapes with Pillow, so the figures
build with Python alone. Coordinates are in figure units. The image is drawn SCALE times larger.
"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

SCALE = 3
TEXT = 0.86  # the browser figures set text at 0.86 of the nominal size
HERE = os.path.dirname(os.path.abspath(__file__))
FONT = os.path.join(HERE, "..", "fonts", "IBMPlexSans[wdth,wght].ttf")

C = {
    "page": "#FFFFFF", "panel": "#F6F8FB", "ink": "#15202D", "soft": "#57616F", "line": "#C3CCD8",
    "blue": "#2F5FD0", "purple": "#24467F", "orange": "#A8530A", "green": "#1E7A4C",
    "red": "#B42318", "rule": "#DCE2EA", "black": "#15202D",
}
TINT = {
    "blue": "#EEF3FD", "purple": "#EDF1F8", "orange": "#FBF2E9", "green": "#EAF5EF",
    "red": "#FDF1F0", "black": "#F1F3F6",
}

_fonts = {}


def font(size, weight=400):
    key = (round(size * TEXT * SCALE), weight)
    if key not in _fonts:
        f = ImageFont.truetype(FONT, key[0])
        f.set_variation_by_axes([weight, 100])
        _fonts[key] = f
    return _fonts[key]


class Figure:
    def __init__(self, w, h):
        self.W, self.H = w, h
        self.img = Image.new("RGB", (w * SCALE, h * SCALE), C["page"])
        self.d = ImageDraw.Draw(self.img)
        self.over = []

    # -- primitives -------------------------------------------------------------------------
    def s(self, v):
        return round(v * SCALE)

    def width(self, s, size=20, weight=400):
        return self.d.textlength(s, font=font(size, weight)) / SCALE

    def text(self, x, y, s, size=20, color="ink", weight=400, anchor="ls"):
        f = font(size, weight)
        if anchor == "ms":
            x -= self.width(s, size, weight) / 2
        elif anchor == "rs":
            x -= self.width(s, size, weight)
        self.d.text((self.s(x), self.s(y)), s, font=f, fill=C.get(color, color), anchor="ls")
        right = x + self.width(s, size, weight)
        if x < 4 or right > self.W - 8 or y + 6 > self.H:
            self.over.append(s)
        return right

    def runs(self, x, y, parts, size=20):
        """One line of [text, color, weight] runs."""
        for s, color, weight in parts:
            x = self.text(x, y, s, size, color, weight)
        return x

    def wrap(self, x, y, s, max_w, lh, size=20, color="ink", weight=400):
        """Word-wrap s into lines no wider than max_w. Returns the baseline of the last line."""
        line = ""
        for word in s.split(" "):
            trial = (line + " " + word).strip()
            if line and self.width(trial, size, weight) > max_w:
                self.text(x, y, line, size, color, weight)
                y += lh
                line = word
            else:
                line = trial
        self.text(x, y, line, size, color, weight)
        return y

    def rect(self, x, y, w, h, color="line", fill=None, dash=False, r=10, sw=1.5):
        col = C.get(color, color)
        fl = C.get(fill, fill) if fill else None
        box = [self.s(x), self.s(y), self.s(x + w), self.s(y + h)]
        if not dash:
            self.d.rounded_rectangle(box, radius=self.s(r), fill=fl, outline=col, width=self.s(sw))
            return
        if fl:
            self.d.rounded_rectangle(box, radius=self.s(r), fill=fl)
        pts = [(x + r, y), (x + w - r, y), (x + w, y + r), (x + w, y + h - r),
               (x + w - r, y + h), (x + r, y + h), (x, y + h - r), (x, y + r)]
        for a, b in [(0, 1), (2, 3), (4, 5), (6, 7)]:
            self._dashed([pts[a], pts[b]], col, sw)
        for cx, cy, start in [(x + r, y + r, 180), (x + w - r, y + r, 270),
                              (x + w - r, y + h - r, 0), (x + r, y + h - r, 90)]:
            self.d.arc([self.s(cx - r), self.s(cy - r), self.s(cx + r), self.s(cy + r)],
                       start, start + 90, fill=col, width=self.s(sw))

    def _dashed(self, way, col, sw, on=6, off=4):
        for (x0, y0), (x1, y1) in zip(way, way[1:]):
            n = math.hypot(x1 - x0, y1 - y0)
            if n == 0:
                continue
            ux, uy, t = (x1 - x0) / n, (y1 - y0) / n, 0.0
            while t < n:
                e = min(t + on, n)
                self.d.line([self.s(x0 + ux * t), self.s(y0 + uy * t), self.s(x0 + ux * e), self.s(y0 + uy * e)],
                            fill=col, width=self.s(sw))
                t = e + off

    def line(self, way, color="ink", dash=False, arrow=True, both=False, sw=1.6):
        """A connector through waypoints, with a filled arrowhead at the end (and the start if both)."""
        col = C.get(color, color)
        if dash:
            self._dashed(way, col, sw)
        else:
            self.d.line([(self.s(a), self.s(b)) for a, b in way], fill=col, width=self.s(sw), joint="curve")
        if arrow:
            self._head(way[-2], way[-1], col)
        if both:
            self._head(way[1], way[0], col)

    def _head(self, p, t, col):
        (px, py), (tx, ty) = p, t
        a, L, wd = math.atan2(ty - py, tx - px), 10, 4.2
        bx, by = tx - math.cos(a) * L, ty - math.sin(a) * L
        pts = [(tx, ty), (bx - math.sin(a) * wd, by + math.cos(a) * wd), (bx + math.sin(a) * wd, by - math.cos(a) * wd)]
        self.d.polygon([(self.s(u), self.s(v)) for u, v in pts], fill=col)

    # -- parts ------------------------------------------------------------------------------
    def heading(self, title, intro):
        self.text(60, 72, title, 38, weight=600)
        self.d.rectangle([self.s(60), self.s(90), self.s(self.W - 60), self.s(91)], fill=C["rule"])
        return self.wrap(60, 134, intro, self.W - 120, 27, 21, "soft")

    def pill(self, x, y, label, color, dash=False):
        w = self.width(label, 19) + 26
        self.rect(x, y, w, 30, color, fill="page", dash=dash, r=6)
        self.text(x + 13, y + 21, label, 19, color)
        return x + w

    def lanes(self, y, items):
        x = self.text(60, y + 22, "Lanes:", 21) + 22
        for label, color in items:
            x = self.pill(x, y, label, color) + 18
        return y + 30

    def off_line(self, y, label):
        self.text(60, y, "Paths off the line:", 21)
        self._dashed([(220, y - 7), (262, y - 7)], C["red"], 1.6)
        self.text(282, y, label, 19, "red")

    def optional(self, y, label):
        """The legend for grey dashed panels: parts that are off until the owner turns them on."""
        self._dashed([(220, y - 7), (262, y - 7)], C["soft"], 1.6)
        self.text(282, y, label, 19, "soft")

    def number(self, cx, cy, n, color):
        r = 15
        self.d.ellipse([self.s(cx - r), self.s(cy - r), self.s(cx + r), self.s(cy + r)], fill=C.get(color, color))
        self.text(cx, cy + 6, str(n), 18, "#FFFFFF", 600, anchor="ms")

    def card(self, n, x, y, w, h, color, title, lane=None, ref=None, dash=False):
        """A numbered panel. Returns (left, top of body, inner width) for the body text."""
        edge = (color if color == "red" else "soft") if dash else "line"
        self.rect(x, y, w, h, edge, fill="panel", dash=dash)
        if n:
            self.number(x + 6, y + 6, n, edge if dash else color)
        ty = self.wrap(x + 36, y + 40, title, w - 56, 28, 23, "ink", 600)
        if lane:
            ty += 24
            self.text(x + 36, ty, lane, 18, "soft")
        if ref:
            self.text(x + 24, y + h - 20, ref, 18, "soft")
        self._card = (x, y, w, h)
        return x + 24, ty + 34, w - 48

    def body(self, x, y, s, w, size=20, color="ink", weight=400, lh=26, gap=10):
        """A paragraph inside the last card. Returns the baseline for the next paragraph."""
        last = self.wrap(x, y, s, w, lh, size, color, weight)
        cx, cy, cw, ch = self._card
        if last > cy + ch - 34:
            self.over.append("card overflow: " + s[:40])
        return last + lh + gap

    def bullets(self, x, y, items, w, color="orange", size=20, lh=26, gap=6):
        for s in items:
            self.text(x + 2, y, "-", size, color)
            y = self.body(x + 18, y, s, w - 18, size, lh=lh, gap=gap)
        return y

    def box(self, x, y, w, h, color, title, lines, dash=False, size=19, lh=25):
        """A coloured box inside a card, like the WAYS 'Local weights' and 'A server' boxes."""
        self.rect(x, y, w, h, color, fill="page" if dash else TINT.get(color), dash=dash, r=8)
        ty = self.wrap(x + 20, y + 32, title, w - 40, 27, 22, color, 600)
        ty += 30
        for s in lines:
            ty = self.wrap(x + 20, ty, s, w - 40, lh, size) + lh + 2
        if ty - lh - 2 > y + h - 8:
            self.over.append("box overflow: " + title)
        cx, cy, cw, ch = self._card
        if y + h > cy + ch - 38:
            self.over.append("box past its card: " + title)

    def label(self, x, y, s, color="soft", size=19, anchor="ls"):
        self.text(x, y, s, size, color, anchor=anchor)

    def save(self, path):
        if self.over:
            raise SystemExit(f"{os.path.basename(path)}: text past the edge: {self.over}")
        self.img.save(path, optimize=True)
        print("wrote", os.path.relpath(path), self.img.size)
