# Docs source

These files build the AliasZero docs site at https://alveeerahman.github.io/AliasZero/docs/.

It uses Sphinx with MyST Markdown and the PyData theme. Each page is one `.md` file in this folder. A build writes HTML to `docs/docs/`, which GitHub Pages serves from `main`.

To build it, run this from the top of the checkout:

```sh
python3 -m venv /tmp/aliaszero-docs
/tmp/aliaszero-docs/bin/pip install --require-hashes -r docs-src/requirements.txt
PATH=/tmp/aliaszero-docs/bin:$PATH sh docs-src/build.sh
```

The build fails on any Sphinx warning. When it ends, it checks every internal link and anchor and prints how many pages it found.

Commit the source and the built `docs/docs/` folder together.
