#!/bin/sh
# Build the AliasZero docs into docs/docs/ and check every internal link.
# Run from anywhere:  sh docs-src/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
out="$root/docs/docs"

rm -rf "$out" "$here/_build"
python3 -m sphinx -W --keep-going -q -b html -d "$here/_build/doctrees" "$here" "$out"
rm -rf "$here/_build" "$out/.buildinfo" "$out/.doctrees" "$out/_sources"

python3 - "$out" <<'PY'
import html.parser, os, sys, urllib.parse

out = sys.argv[1]
bad = []

class Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.ids = [], set()
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        for key in ("href", "src"):
            v = a.get(key)
            if v and not v.startswith(("http:", "https:", "mailto:", "data:", "javascript:", "#")) or (v or "").startswith("#") and len(v) > 1:
                self.links.append(v)

pages = {}
for d, dirs, files in os.walk(out):
    dirs[:] = [x for x in dirs if x != "_static"]
    for f in files:
        if f.endswith(".html"):
            p = os.path.join(d, f)
            parser = Links()
            parser.feed(open(p, encoding="utf-8").read())
            pages[p] = parser

for p, parser in pages.items():
    for link in parser.links:
        path, _, frag = link.partition("#")
        path = urllib.parse.unquote(path.split("?")[0])
        target = os.path.normpath(os.path.join(os.path.dirname(p), path)) if path else p
        if os.path.isdir(target):
            target = os.path.join(target, "index.html")
        if not os.path.exists(target):
            bad.append(f"{os.path.relpath(p, out)}: missing {link}")
        elif frag and target in pages and frag not in pages[target].ids:
            bad.append(f"{os.path.relpath(p, out)}: no anchor {link}")

if bad:
    print("\n".join(sorted(set(bad))))
    sys.exit(1)
print(f"{len(pages)} pages, every internal link and anchor found")
PY
