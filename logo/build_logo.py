"""Build the final AliasZero logo files (masked envelope).

python3 logo/build_logo.py            writes into logo/
Needs: fonttools, uharfbuzz, cairosvg, Pillow, and the Inter / Inter Display fonts
(set INTER_DIR if they are not in /usr/share/fonts/opentype/inter).
"""
import os
import io
import cairosvg
import uharfbuzz as hb
from PIL import Image
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen

HERE = os.path.dirname(os.path.abspath(__file__))
FONT_DIR = os.environ.get("INTER_DIR", "/usr/share/fonts/opentype/inter")
DISPLAY = os.path.join(FONT_DIR, "InterDisplay-SemiBold.otf")
TEXT = os.path.join(FONT_DIR, "Inter-Regular.otf")

C = {
    "light": dict(tile="#F4F3EF", edge="#E1DFD8", env="#1A1A19", cut="#F4F3EF", ink="#1A1A19",
                  sub="#5E5C56", page="#FFFFFF"),
    "dark": dict(tile="#1A1A19", edge=None, env="#F2ECE1", cut="#1A1A19", ink="#F2ECE1",
                 sub="#A9A59B", page="#1A1A19"),
}
MASK = "#3987E5"


def text_path(text, size, font_file, tracking=0.0):
    face = hb.Face(hb.Blob.from_file_path(font_file))
    font = hb.Font(face)
    buf = hb.Buffer()
    buf.add_str(text)
    buf.guess_segment_properties()
    hb.shape(font, buf, {"kern": True, "liga": True})
    tt = TTFont(font_file)
    gs, order = tt.getGlyphSet(), tt.getGlyphOrder()
    s = size / face.upem
    x, parts = 0.0, []
    for info, pos in zip(buf.glyph_infos, buf.glyph_positions):
        pen = SVGPathPen(gs)
        gs[order[info.codepoint]].draw(TransformPen(pen, (s, 0, 0, -s, x + pos.x_offset * s, 0)))
        parts.append(pen.getCommands())
        x += pos.x_advance * s + tracking * size
    x -= tracking * size
    return " ".join(parts), x, tt["OS/2"].sCapHeight * s


# Draft 3 geometry, moved up 11.34 units so the mask's bounding box is centred on the
# envelope (both centred on 256, 256). Shape unchanged.
MASK_PATH = "M64 226.66 C120 202.66 196 196.66 256 210.66 C316 196.66 392 202.66 448 226.66 C452 270.66 430 306.66 392 308.66 C344 310.66 300 288.66 256 264.66 C212 288.66 168 310.66 120 308.66 C82 306.66 60 270.66 64 226.66 Z"
EYE_R = "M394 248.66 C372 234.66 334 234.66 308 250.66 C322 274.66 366 280.66 394 248.66 Z"
EYE_L = "M118 248.66 C140 234.66 178 234.66 204 250.66 C190 274.66 146 280.66 118 248.66 Z"
EYE_CY = 254.66


def glyph(mode, small=False):
    """The masked envelope on a 512 x 512 grid, as picked from draft 3.

    small=True is the hinted 16 px version: bigger eye holes and thicker flap lines,
    so both survive at favicon size.
    """
    c = C[mode]
    flap_w = 30 if small else 22
    eye = 1.4 if small else 1.0

    def eyes(path, cx, cy=EYE_CY):
        if eye == 1.0:
            return f'<path d="{path}" fill="{c["cut"]}"/>'
        return (f'<path transform="translate({cx} {cy}) scale({eye}) translate({-cx} {-cy})" '
                f'd="{path}" fill="{c["cut"]}"/>')
    return (
        f'<rect x="96" y="136" width="320" height="240" rx="40" fill="{c["env"]}"/>'
        # Flap lines stop under the mask, so no tip shows below the bridge.
        f'<g fill="none" stroke="{c["cut"]}" stroke-width="{flap_w}" stroke-linecap="round">'
        f'<path d="M120 164 L216 236"/><path d="M392 164 L296 236"/></g>'
        f'<path d="{MASK_PATH}" fill="{MASK}"/>'
        + eyes(EYE_R, 351) + eyes(EYE_L, 161)
    )


def tile(mode):
    c = C[mode]
    out = f'<rect x="16" y="16" width="480" height="480" rx="112" fill="{c["tile"]}"/>'
    if c["edge"]:
        out += (f'<rect x="17.5" y="17.5" width="477" height="477" rx="110.5" fill="none" '
                f'stroke="{c["edge"]}" stroke-width="3"/>')
    return out


def svg(w, h, body, label):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            f'role="img" aria-label="{label}">{body}</svg>\n')


def mark(mode, small=False):
    return svg(512, 512, tile(mode) + glyph(mode, small), "AliasZero: an envelope wearing a mask")


def glyph_only(mode):
    return svg(512, 512, glyph(mode), "AliasZero: an envelope wearing a mask")


def lockup(mode):
    d, w, cap = text_path("AliasZero", 300, DISPLAY, tracking=-0.012)
    tx, H = 512 + 64, 512
    W = int(tx + w + 40)
    body = (f'<g>{tile(mode)}{glyph(mode)}</g>'
            f'<path transform="translate({tx} {256 + cap / 2:.1f})" d="{d}" fill="{C[mode]["ink"]}"/>')
    return svg(W, H, body, "AliasZero")


def wordmark(mode):
    d, w, cap = text_path("AliasZero", 200, DISPLAY, tracking=-0.012)
    W, H = int(w + 40), int(cap + 40)
    return svg(W, H, f'<path transform="translate(20 {cap + 20:.1f})" d="{d}" fill="{C[mode]["ink"]}"/>',
               "AliasZero")


def social(mode):
    c = C[mode]
    W, H = 1280, 640
    x0, max_w = 440, 1280 - 440 - 72

    def fit(text, size, font_file):
        d, w, _ = text_path(text, size, font_file)
        if w > max_w:
            d, w, _ = text_path(text, size * max_w / w, font_file)
        return d

    name, _, _ = text_path("AliasZero", 132, DISPLAY, tracking=-0.012)
    _, w2, _ = text_path("Your customers see support@yourdomain.", 42, TEXT)
    body_size = min(42, 42 * max_w / w2)
    l1 = fit("Reply from your own mailbox.", body_size, TEXT)
    l2 = fit("Your customers see support@yourdomain.", body_size, TEXT)
    l3 = fit("Open source. Go server, Cloudflare Email Worker, any SMTP provider.", 26, TEXT)
    page = c["page"] if mode == "light" else "#242421"
    m = 288 / 512
    body = (f'<rect width="{W}" height="{H}" fill="{page}"/>'
            f'<rect width="{W}" height="10" fill="{MASK}"/>'
            f'<g transform="translate(96 176) scale({m:.4f})">{tile(mode)}{glyph(mode)}</g>'
            f'<path transform="translate({x0} 288)" d="{name}" fill="{c["ink"]}"/>'
            f'<path transform="translate({x0 + 4} 368)" d="{l1}" fill="{c["ink"]}"/>'
            f'<path transform="translate({x0 + 4} 424)" d="{l2}" fill="{c["ink"]}"/>'
            f'<path transform="translate({x0 + 4} 490)" d="{l3}" fill="{c["sub"]}"/>')
    return svg(W, H, body, "AliasZero: reply from your own mailbox, your customers see support@yourdomain")


def png(svg_text, path, w, h):
    cairosvg.svg2png(bytestring=svg_text.encode(), write_to=path, output_width=w, output_height=h)


def main():
    out = HERE
    png_dir = os.path.join(out, "png")
    os.makedirs(png_dir, exist_ok=True)
    for mode in ("light", "dark"):
        files = {
            f"aliaszero-mark-{mode}.svg": mark(mode),
            f"aliaszero-mark-{mode}-16.svg": mark(mode, small=True),
            f"aliaszero-glyph-{mode}.svg": glyph_only(mode),
            f"aliaszero-logo-{mode}.svg": lockup(mode),
            f"aliaszero-wordmark-{mode}.svg": wordmark(mode),
            f"social-preview-{mode}.svg": social(mode),
        }
        for name, text in files.items():
            open(os.path.join(out, name), "w").write(text)
        for px in (16, 32, 180, 512):
            png(mark(mode, small=px == 16), os.path.join(png_dir, f"aliaszero-mark-{mode}-{px}.png"), px, px)
        lk = lockup(mode)
        vb_w = int(lk.split('viewBox="0 0 ')[1].split()[0])
        png(lk, os.path.join(png_dir, f"aliaszero-logo-{mode}.png"), round(vb_w * 256 / 512), 256)
        png(social(mode), os.path.join(png_dir, f"social-preview-{mode}.png"), 1280, 640)
    # favicon.ico from the light mark (16, 32, 48)
    imgs = []
    for px in (16, 32, 48):
        imgs.append(Image.open(io.BytesIO(cairosvg.svg2png(bytestring=mark("light", small=px == 16).encode(),
                                                            output_width=px, output_height=px))))
    imgs[-1].save(os.path.join(out, "favicon.ico"), sizes=[(16, 16), (32, 32), (48, 48)], append_images=imgs[:-1])
    print("built")


if __name__ == "__main__":
    main()
