#!/usr/bin/env python3
"""Draws the README workflow diagrams. Run: python3 docs/images/workflow/make_diagrams.py

Needs Pillow and the Inter font. Layout is in 1800-wide units and rendered at 2x.
"""
import os
from PIL import Image, ImageDraw, ImageFont

S = 2  # render scale
W = 1800
BG = "#F5F2EB"
INK = "#1B2330"
MUTED = "#4B5563"
EDGE = "#D3C8BA"
CARD = "#FFFFFF"
HI_FILL = "#E7EEFB"
HI_EDGE = "#2F5BD3"
ZONE_FILL = "#EFEAE1"
ZONE_EDGE = "#B9AC9B"
OK = "#2F7D4F"

FONT_DIRS = ["/usr/share/fonts/opentype/inter", "/usr/share/fonts/truetype/inter",
             "/usr/local/share/fonts", os.path.expanduser("~/.fonts")]


def font(weight, size):
    name = {"bold": "Inter-Bold.otf", "semi": "Inter-SemiBold.otf",
            "reg": "Inter-Regular.otf"}[weight]
    for d in FONT_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return ImageFont.truetype(p, size * S)
    raise SystemExit("Inter font not found: install fonts-inter")


class Canvas:
    def __init__(self, h, title, subtitle):
        self.img = Image.new("RGB", (W * S, h * S), BG)
        self.d = ImageDraw.Draw(self.img)
        self.d.text((60 * S, 48 * S), title, font=font("bold", 40), fill=INK)
        self.d.text((60 * S, 112 * S), subtitle, font=font("reg", 19), fill=MUTED)

    def _xy(self, *v):
        return [a * S for a in v]

    def zone(self, x, y, w, h, label, note=None):
        self.d.rounded_rectangle(self._xy(x, y, x + w, y + h), radius=22 * S,
                                 fill=ZONE_FILL)
        dash, gap = 10, 7
        for (x0, y0, x1, y1) in [(x, y, x + w, y), (x, y + h, x + w, y + h),
                                 (x, y, x, y + h), (x + w, y, x + w, y + h)]:
            length = max(x1 - x0, y1 - y0)
            t = 24
            while t < length - 24:
                e = min(t + dash, length - 24)
                if y0 == y1:
                    self.d.line(self._xy(x0 + t, y0, x0 + e, y0), fill=ZONE_EDGE, width=2 * S)
                else:
                    self.d.line(self._xy(x0, y0 + t, x0, y0 + e), fill=ZONE_EDGE, width=2 * S)
                t += dash + gap
        self.d.text(((x + 20) * S, (y + 16) * S), label.upper(), font=font("semi", 14),
                    fill=MUTED)
        if note:
            self.d.text(((x + 20) * S, (y + 38) * S), note, font=font("reg", 14), fill=MUTED)

    def box(self, x, y, w, h, title, lines=(), hi=False):
        self.d.rounded_rectangle(self._xy(x, y, x + w, y + h), radius=16 * S,
                                 fill=HI_FILL if hi else CARD,
                                 outline=HI_EDGE if hi else EDGE, width=2 * S)
        tf, lf = font("bold", 22), font("reg", 18)
        tl = title.split("\n")
        heights = [30] * len(tl) + [26] * len(lines)
        cy = y + (h - sum(heights)) / 2
        for t in tl:
            self._center(x + w / 2, cy, t, tf, INK)
            cy += 30
        for t in lines:
            self._center(x + w / 2, cy + 2, t, lf, MUTED)
            cy += 26

    def _center(self, cx, y, text, f, fill):
        tw = self.d.textlength(text, font=f) / S
        self.d.text(((cx - tw / 2) * S, y * S), text, font=f, fill=fill)

    def label(self, cx, y, lines, fill=MUTED, size=16, align="center"):
        f = font("reg", size)
        for i, t in enumerate(lines.split("\n")):
            if align == "center":
                self._center(cx, y + i * 22, t, f, fill)
            else:
                self.d.text((cx * S, (y + i * 22) * S), t, font=f, fill=fill)

    def arrow(self, pts, dashed=False, color=MUTED):
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            if dashed:
                length = abs(x1 - x0) + abs(y1 - y0)
                t = 0
                while t < length:
                    e = min(t + 10, length)
                    fx = lambda k: x0 + (x1 - x0) * k / length
                    fy = lambda k: y0 + (y1 - y0) * k / length
                    self.d.line(self._xy(fx(t), fy(t), fx(e), fy(e)), fill=color, width=2 * S)
                    t += 17
            else:
                self.d.line(self._xy(x0, y0, x1, y1), fill=color, width=2 * S)
        (x0, y0), (x1, y1) = pts[-2], pts[-1]
        a = 11
        if x1 > x0:
            tri = [(x1, y1), (x1 - a, y1 - a / 2), (x1 - a, y1 + a / 2)]
        elif x1 < x0:
            tri = [(x1, y1), (x1 + a, y1 - a / 2), (x1 + a, y1 + a / 2)]
        elif y1 > y0:
            tri = [(x1, y1), (x1 - a / 2, y1 - a), (x1 + a / 2, y1 - a)]
        else:
            tri = [(x1, y1), (x1 - a / 2, y1 + a), (x1 + a / 2, y1 + a)]
        self.d.polygon([(px * S, py * S) for px, py in tri], fill=color)

    def lane(self, y, text):
        self.d.text((60 * S, y * S), text, font=font("semi", 17), fill=INK)

    def save(self, path):
        self.img.save(path, optimize=True)


def reply_flow(out):
    c = Canvas(900, "How a reply moves",
               "A customer writes to support@. You answer from your own mailbox. "
               "They only ever see support@.")
    bw, bh, gap = 300, 160, 167
    xs = [60 + i * (bw + gap) for i in range(4)]

    def row(y, boxes, labels, hi_index):
        for i, (t, ls) in enumerate(boxes):
            c.box(xs[i], y, bw, bh, t, ls, hi=(i == hi_index))
        for i, lab in enumerate(labels):
            x0, x1 = xs[i] + bw, xs[i + 1]
            c.label((x0 + x1) / 2, y + bh / 2 - 12 - 22 * lab.count("\n") - 10, lab)
            c.arrow([(x0, y + bh / 2), (x1 - 2, y + bh / 2)])

    c.lane(190, "1   A customer writes in")
    row(225,
        [("Customer", ["any mail app"]),
         ("Cloudflare", ["Email Routing", "and the Email Worker"]),
         ("AliasZero", ["opens a conversation,", "seals the customer"]),
         ("Your mailbox", ["From: Jane via Support", "Reply-To: reply+token"])],
        ["to support@", "HTTPS,\nHMAC-signed post", "your SMTP provider,\nTLS"], 2)

    c.lane(520, "2   You press Reply")
    row(555,
        [("Your mailbox", ["signs the reply", "with DKIM"]),
         ("Cloudflare", ["Email Routing", "and the Email Worker"]),
         ("AliasZero", ["one From, aligned DKIM,", "right conversation"]),
         ("Customer", ["From: support@", "same thread"])],
        ["to reply+token", "HTTPS,\nHMAC-signed post", "SMTP provider,\nyou are scrubbed out"], 2)

    c.label(60, 800, "Your mailbox is the only place that can write as support. "
            "Anything that fails a check is refused, and outside lookups only warn.",
            align="left", size=16)
    c.save(out)


def security_model(out):
    c = Canvas(960, "Trust boundaries",
               "Each shaded area is a separate trust zone. Green labels are the checks "
               "made when mail crosses into the next zone.")
    zy, zh = 190, 650
    for x, w, name, note in [(60, 280, "The internet", "untrusted"),
                             (380, 340, "Cloudflare", "your account"),
                             (860, 500, "Your server", "runs AliasZero"),
                             (1400, 340, "Your mail accounts", "you protect these")]:
        c.zone(x, zy, w, zh, name, note)

    ra, rb, rc = 320, 540, 740
    c.box(85, ra, 230, 140, "Customer", ["or anyone at all"])
    c.box(405, ra, 290, 140, "Email Routing", ["spam checks,", "DMARC result"])
    c.box(405, rb, 290, 160, "Email Worker", ["posts to https only,", "never follows redirects"])
    c.box(885, rb, 450, 160, "AliasZero relay",
          ["header and size checks, address", "scrubbing, per-customer limits"], hi=True)
    c.box(885, rc, 450, 80, "Sealed database", ["AES-256-GCM"])
    c.box(1425, ra, 290, 140, "Your mailbox", ["two-step sign-in,", "DKIM on every reply"])
    c.box(1425, rb, 290, 160, "SMTP provider", ["signs for your domain,", "forwards and replies"])

    mid_b = rb + 80
    c.arrow([(315, ra + 70), (403, ra + 70)])
    c.label(359, ra + 38, "SMTP")
    c.arrow([(550, ra + 140), (550, rb - 2)])
    c.arrow([(695, mid_b), (883, mid_b)])
    c.label(789, mid_b - 84, "HMAC-signed,\nrecent, and only\nfrom Cloudflare", fill=OK, size=15)
    c.arrow([(1110, rb + 160), (1110, rc - 2)])
    c.arrow([(1335, mid_b), (1423, mid_b)])
    c.label(1379, mid_b - 34, "TLS 1.2+", fill=OK, size=15)
    c.arrow([(1570, rb), (1570, ra + 142)])
    c.label(1610, rb - 52, "forward", size=15, align="left")
    c.arrow([(1570, ra), (1570, 282), (600, 282), (600, ra - 2)], dashed=True)
    c.label(1110, 360, "Your reply comes back through Cloudflare.\n"
            "It must have one From, aligned DKIM,\nthe right conversation and a recent date.",
            fill=OK, size=16)

    c.label(60, 870, "Out of scope for the relay: someone who takes over your mailbox, "
            "your Cloudflare account, the SMTP provider or the server itself.",
            align="left", size=16)
    c.label(60, 896, "docs/SECURITY_MODEL.md maps each check to MITRE ATT&CK and D3FEND.",
            align="left", size=16)
    c.save(out)


def install_deploy(out):
    c = Canvas(880, "Install and deploy",
               "One command on the server, then the settings that live in your own "
               "Cloudflare account. The installer never changes them for you.")
    bw, bh = 300, 170
    gap = (W - 120 - 4 * bw) / 3
    xs = [60 + i * (bw + gap) for i in range(4)]
    top = [("1  Get the code", ["clone, or a release", "with SHA256SUMS", "and provenance"]),
           ("2  Run install.sh", ["builds it, makes its", "own user and secret,", "starts the service"]),
           ("3  Run the doctor", ["settings, key and", "database: FAIL", "DNS records: WARN"]),
           ("4  Web server", ["add the printed", "block, Cloudflare", "addresses only"])]
    bottom = [("5  Email Worker", ["deploy it, paste", "the shared secret"]),
              ("6  Test address", ["one Routing rule", "to the Worker"]),
              ("7  Send a test", ["reply from your", "mailbox, same thread"]),
              ("8  Switch support@", ["point the real rule", "at the Worker"])]
    y1, y2 = 200, 520
    for i, (t, ls) in enumerate(top):
        c.box(xs[i], y1, bw, bh, t, ls, hi=(i == 1))
    for i, (t, ls) in enumerate(bottom):
        c.box(xs[i], y2, bw, bh, t, ls, hi=(i == 3))
    for i in range(3):
        c.arrow([(xs[i] + bw, y1 + bh / 2), (xs[i + 1] - 2, y1 + bh / 2)])
        c.arrow([(xs[i] + bw, y2 + bh / 2), (xs[i + 1] - 2, y2 + bh / 2)])
    c.arrow([(xs[3] + bw / 2, y1 + bh), (xs[3] + bw / 2, y1 + bh + 40),
             (xs[0] + bw / 2, y1 + bh + 40), (xs[0] + bw / 2, y2 - 2)])
    c.label(W / 2, y1 + bh + 52, "on the server above, in your Cloudflare dashboard below")
    c.label(60, 735, "Run install.sh again to update. It keeps your settings and database. "
            "docs/SETUP.md has every step by hand,", align="left", size=16)
    c.label(60, 761, "and docs/DEPLOY_CHECKLIST.md has each Cloudflare setting with a safe "
            "default, a check and an undo.", align="left", size=16)
    c.save(out)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    reply_flow(os.path.join(here, "reply-flow.png"))
    security_model(os.path.join(here, "trust-boundaries.png"))
    install_deploy(os.path.join(here, "install-deploy.png"))
