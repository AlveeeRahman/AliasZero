#!/usr/bin/env python3
"""Draws the workflow diagrams. Run: python3 docs/images/workflow/make_diagrams.py

Needs Pillow and the Inter font. Layout is in 1000-wide units, rendered at 3x.
At the README's width of about 830 px, 21 units of text show at about 17 px.
"""
import os
from PIL import Image, ImageDraw, ImageFont

S = 3
W = 1000
BG = "#F5F2EB"
INK = "#1B2330"
MUTED = "#4B5563"
EDGE = "#C9BEAF"
CARD = "#FFFFFF"
HI_FILL = "#E7EEFB"
HI_EDGE = "#2F5BD3"
ZONE_FILL = "#ECE6DB"
ZONE_EDGE = "#B1A491"
OK = "#2B7148"

FONT_DIRS = ["/usr/share/fonts/opentype/inter", "/usr/share/fonts/truetype/inter",
             "/usr/local/share/fonts", os.path.expanduser("~/.fonts")]


def font(weight, size):
    name = {"bold": "Inter-Bold.otf", "semi": "Inter-SemiBold.otf",
            "reg": "Inter-Regular.otf"}[weight]
    for d in FONT_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return ImageFont.truetype(p, int(size * S))
    raise SystemExit("Inter font not found: install fonts-inter")


class Canvas:
    def __init__(self, h, title, subtitle):
        self.img = Image.new("RGB", (W * S, h * S), BG)
        self.d = ImageDraw.Draw(self.img)
        self.d.text((40 * S, 34 * S), title, font=font("bold", 44), fill=INK)
        y = 96
        for line in subtitle.split("\n"):
            self.d.text((40 * S, y * S), line, font=font("reg", 22), fill=MUTED)
            y += 30

    def _p(self, *v):
        return [a * S for a in v]

    def text_w(self, text, f):
        return self.d.textlength(text, font=f) / S

    def center(self, cx, y, text, f, fill):
        self.d.text(((cx - self.text_w(text, f) / 2) * S, y * S), text, font=f, fill=fill)

    def zone(self, x, y, w, h, label):
        self.d.rounded_rectangle(self._p(x, y, x + w, y + h), radius=18 * S, fill=ZONE_FILL)
        for x0, y0, x1, y1 in [(x, y, x + w, y), (x, y + h, x + w, y + h),
                               (x, y, x, y + h), (x + w, y, x + w, y + h)]:
            self.dashed(x0, y0, x1, y1, ZONE_EDGE, inset=20)
        self.d.text(((x + 18) * S, (y + 12) * S), label.upper(), font=font("semi", 19),
                    fill=MUTED)

    def dashed(self, x0, y0, x1, y1, color, inset=0, dash=10, gap=7):
        length = abs(x1 - x0) + abs(y1 - y0)
        t = inset
        while t < length - inset:
            e = min(t + dash, length - inset)
            ax, ay = x0 + (x1 - x0) * t / length, y0 + (y1 - y0) * t / length
            bx, by = x0 + (x1 - x0) * e / length, y0 + (y1 - y0) * e / length
            self.d.line(self._p(ax, ay, bx, by), fill=color, width=int(2.5 * S))
            t += dash + gap

    def box(self, x, y, w, h, title, lines=(), hi=False):
        self.d.rounded_rectangle(self._p(x, y, x + w, y + h), radius=14 * S,
                                 fill=HI_FILL if hi else CARD,
                                 outline=HI_EDGE if hi else EDGE, width=int(2.5 * S))
        tf, lf = font("bold", 26), font("reg", 21)
        total = 34 + 29 * len(lines)
        cy = y + (h - total) / 2
        self.center(x + w / 2, cy, title, tf, INK)
        cy += 36
        for t in lines:
            self.center(x + w / 2, cy, t, lf, MUTED)
            cy += 29

    def label(self, x, y, text, fill=MUTED, size=21, align="left", weight="reg"):
        f = font(weight, size)
        for i, t in enumerate(text.split("\n")):
            if align == "center":
                self.center(x, y + i * (size + 8), t, f, fill)
            else:
                self.d.text((x * S, (y + i * (size + 8)) * S), t, font=f, fill=fill)

    def arrow(self, pts, dashed=False, color=MUTED):
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            if dashed:
                self.dashed(x0, y0, x1, y1, color)
            else:
                self.d.line(self._p(x0, y0, x1, y1), fill=color, width=int(2.5 * S))
        (x0, y0), (x1, y1) = pts[-2], pts[-1]
        a, b = 14, 8
        if x1 > x0:
            tri = [(x1, y1), (x1 - a, y1 - b), (x1 - a, y1 + b)]
        elif x1 < x0:
            tri = [(x1, y1), (x1 + a, y1 - b), (x1 + a, y1 + b)]
        elif y1 > y0:
            tri = [(x1, y1), (x1 - b, y1 - a), (x1 + b, y1 - a)]
        else:
            tri = [(x1, y1), (x1 - b, y1 + a), (x1 + b, y1 + a)]
        self.d.polygon([(px * S, py * S) for px, py in tri], fill=color)

    def save(self, path):
        self.img.save(path, optimize=True)


def column(c, x, w, y0, boxes, labels, hi_index, box_h=112, gap=66):
    """A top-to-bottom flow: stacked boxes, each arrow labelled on its right."""
    ys = []
    for i, (t, ls) in enumerate(boxes):
        y = y0 + i * (box_h + gap)
        ys.append(y)
        c.box(x, y, w, box_h, t, ls, hi=(i == hi_index))
    cx = x + w / 2
    for i, lab in enumerate(labels):
        top, bottom = ys[i] + box_h, ys[i + 1]
        c.arrow([(cx, top), (cx, bottom - 2)])
        if lab:
            n = lab.count("\n") + 1
            c.label(cx + 16, (top + bottom) / 2 - n * 14.5, lab, size=20)
    return ys[-1] + box_h


def reply_flow(out):
    c = Canvas(950, "How a reply moves",
               "Customers write to support@. You answer from your own mailbox.")
    w = 440
    lx, rx = 40, 520
    c.label(lx, 168, "1  A customer writes in", fill=INK, size=23, weight="semi")
    c.label(rx, 168, "2  You press Reply", fill=INK, size=23, weight="semi")
    column(c, lx, w, 212,
           [("Customer", ["writes to support@"]),
            ("Cloudflare", ["Email Routing and Worker"]),
            ("AliasZero", ["opens a conversation"]),
            ("Your mailbox", ["from \"Jane via Support\""])],
           ["", "signed HTTPS post", "SMTP over TLS"], 2)
    column(c, rx, w, 212,
           [("Your mailbox", ["signs the reply (DKIM)"]),
            ("Cloudflare", ["Email Routing and Worker"]),
            ("AliasZero", ["checks DKIM, removes you"]),
            ("Customer", ["sees only support@"])],
           ["", "signed HTTPS post", "SMTP over TLS"], 2)
    c.label(40, 892, "Only your own mailbox can write as support@.", size=21)
    c.save(out)


def security_model(out):
    c = Canvas(1160, "Trust boundaries",
               "Each band is a trust zone. Green text is the check\n"
               "made when mail crosses into the next zone.")
    bx, bw = 40, 920
    for y, h, name in [(200, 150, "The internet"), (380, 150, "Cloudflare"),
                       (560, 260, "Your server"), (850, 150, "Your mail accounts")]:
        c.zone(bx, y, bw, h, name)
    bh = 92
    c.box(300, 236, 400, bh, "Customer", ["or anyone at all"])
    c.box(80, 416, 380, bh, "Email Routing", ["spam checks, DMARC"])
    c.box(540, 416, 380, bh, "Email Worker", ["https only"])
    c.box(80, 600, 840, 100, "AliasZero relay",
          ["header checks, your address removed"], hi=True)
    c.box(360, 724, 360, 80, "Sealed database", [])
    c.box(80, 898, 380, 86, "SMTP provider", ["signs for your domain"])
    c.box(540, 898, 380, 86, "Your mailbox", ["two-step sign-in"])

    c.arrow([(500, 328), (500, 360), (270, 360), (270, 414)])
    c.arrow([(460, 462), (538, 462)])
    c.arrow([(730, 508), (730, 598)])
    c.label(746, 532, "HMAC, recent,\nCloudflare only", fill=OK, size=20)
    c.arrow([(540, 700), (540, 722)])
    c.arrow([(310, 700), (310, 896)])
    c.label(206, 744, "TLS 1.2+", fill=OK, size=20)
    c.arrow([(460, 941), (538, 941)])
    c.arrow([(920, 941), (944, 941), (944, 480), (922, 480)], dashed=True)
    c.label(40, 1012, "Your reply goes back through Cloudflare. It needs\n"
            "aligned DKIM and the right conversation.", fill=OK, size=20)
    c.label(40, 1090, "Out of scope: a taken-over mailbox, Cloudflare account,\n"
            "SMTP provider or server.", size=20)
    c.save(out)


def install_deploy(out):
    c = Canvas(930, "Install and deploy",
               "One command on the server, then four settings in Cloudflare.\n"
               "The installer never changes Cloudflare for you.")
    w = 400
    lx, rx = 40, 560
    c.label(lx, 196, "On your server", fill=INK, size=23, weight="semi")
    c.label(rx, 196, "In your Cloudflare dashboard", fill=INK, size=23, weight="semi")
    column(c, lx, w, 240,
           [("1  Get the code", ["clone or download a release"]),
            ("2  Run install.sh", ["user, secret and service"]),
            ("3  Run the doctor", ["FAIL stops, WARN warns"]),
            ("4  Web server", ["add the printed block"])],
           ["", "", ""], 1, box_h=108, gap=50)
    column(c, rx, w, 240,
           [("5  Email Worker", ["deploy, paste the secret"]),
            ("6  Test address", ["one rule to the Worker"]),
            ("7  Send a test", ["reply from your mailbox"]),
            ("8  Switch support@", ["point it at the Worker"])],
           ["", "", ""], 3, box_h=108, gap=50)
    y4 = 240 + 3 * 158 + 54
    c.arrow([(lx + w, y4), (500, y4), (500, 294), (rx - 2, 294)])
    c.label(40, 866, "Run install.sh again to update. It keeps your settings.", size=21)
    c.save(out)


def contact_forms(out):
    c = Canvas(1060, "Your website, any language",
               "A contact form reaches you like any other support mail.\n"
               "The secret stays on your server, never in the page.")
    lx, lw = 40, 440
    c.label(lx, 196, "What happens to one message", fill=INK, size=23, weight="semi")
    column(c, lx, lw, 240,
           [("Visitor's browser", ["fills in your form"]),
            ("Your backend", ["Go, Node, Python or Django"]),
            ("AliasZero client", ["checks fields, builds the mail"]),
            ("AliasZero relay", ["POST /inbound, HMAC checked"]),
            ("Your mailbox", ["from \"Jane via Support\""])],
           ["JSON or form post", "called in your code", "signed HTTPS post", "SMTP over TLS"],
           2, box_h=100, gap=58)
    rx, rw = 520, 440
    c.zone(rx, 196, rw, 744, "One signed call")
    y = 252
    for title, line in [("Go", "clients/go, a net/http handler"),
                        ("JavaScript", "TypeScript for Node, Bun, Deno"),
                        ("React", "a form on Meta's Astryx"),
                        ("Python and Django", "a client and a Django app"),
                        ("Any other language", "sign it per api/openapi.yaml")]:
        c.box(rx + 20, y, rw - 40, 116, title, [line])
        y += 136
    c.label(40, 1000, "Every client signs the same way and gets the same JSON answers.", size=21)
    c.save(out)


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    reply_flow(os.path.join(here, "reply-flow.png"))
    security_model(os.path.join(here, "trust-boundaries.png"))
    install_deploy(os.path.join(here, "install-deploy.png"))
    contact_forms(os.path.join(here, "contact-forms.png"))
