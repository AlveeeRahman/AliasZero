# AliasZero logo

The mark is an envelope wearing a mask: your mail goes out under an alias.

| File | Use |
|---|---|
| `aliaszero-mark-light.svg`, `aliaszero-mark-dark.svg` | App icon on its rounded tile |
| `aliaszero-mark-light-16.svg`, `aliaszero-mark-dark-16.svg` | 16 px version with bigger eye holes and thicker flap lines |
| `aliaszero-glyph-light.svg`, `aliaszero-glyph-dark.svg` | The envelope and mask with no tile |
| `aliaszero-logo-light.svg`, `aliaszero-logo-dark.svg` | Mark plus wordmark, for README headers and site headers |
| `aliaszero-wordmark-light.svg`, `aliaszero-wordmark-dark.svg` | The name alone |
| `social-preview-light.svg`, `social-preview-dark.svg` | GitHub social preview, 1280 x 640 |
| `favicon.ico` | 16, 32 and 48 px, from the light mark |
| `png/` | PNG renders: marks at 16, 32, 180 and 512 px, logos at 256 px tall, social previews at 1280 x 640 |

Light files are for light backgrounds, dark files for dark backgrounds.

Colors: mask blue `#3987E5`, ink `#1A1A19`, cream `#F2ECE1`, light tile `#F4F3EF`.

The name is always written "AliasZero", with a capital A and a capital Z. The wordmark is Inter Display SemiBold turned into outlines, so it looks the same without the font installed. Inter is under the SIL Open Font License.

`build_logo.py` rebuilds every file here: `python3 logo/build_logo.py` (needs fonttools, uharfbuzz, cairosvg and Pillow, plus the Inter fonts; set `INTER_DIR` if they live elsewhere).

The five earlier drafts are in `drafts/`.
