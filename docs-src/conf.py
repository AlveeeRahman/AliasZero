# Sphinx configuration for the AliasZero documentation.
#
#   python3 -m venv .venv && .venv/bin/pip install --require-hashes -r docs-src/requirements.txt
#   PATH=.venv/bin:$PATH sh docs-src/build.sh     build into docs/docs/ and check every link
#
# GitHub Pages serves docs/ from the main branch, so the built site is at
# https://alveeerahman.github.io/AliasZero/docs/. The look (astryx.css, glow.js,
# Figtree) is the Astryx Neutral style shared with the WhatAreYouSaying,
# OpenCarMind and TigerOCR docs.
import os
from datetime import datetime, timezone

project = "AliasZero"
author = "Mr Pirate"
copyright = f"{datetime.now(timezone.utc).year} Mr Pirate, MIT licence"
release = "1.7.0"

REPO = "https://github.com/AlveeeRahman/AliasZero"

extensions = ["myst_parser", "sphinx_design", "sphinx_copybutton", "sphinx.ext.mathjax"]
myst_enable_extensions = ["colon_fence", "attrs_block", "attrs_inline", "dollarmath"]
myst_heading_anchors = 3

exclude_patterns = ["_build", "README.md", "Thumbs.db", ".DS_Store"]
templates_path = ["_templates"]
html_sidebars = {"**": ["docs-nav.html"]}

html_baseurl = os.environ.get("DOCS_BASE_URL", "https://alveeerahman.github.io/AliasZero/docs/")

html_theme = "pydata_sphinx_theme"
html_title = "AliasZero documentation"
html_short_title = "AliasZero"
html_favicon = "../docs/assets/favicon.ico"
html_static_path = ["_static"]
html_css_files = ["astryx.css"]
html_js_files = [("glow.js", {"defer": "defer"})]
html_copy_source = False
html_show_sourcelink = False
html_last_updated_fmt = None

html_theme_options = {
    "logo": {
        "text": "AliasZero",
        "alt_text": "AliasZero documentation, home",
        "image_light": "../docs/assets/aliaszero-mark-light.svg",
        "image_dark": "../docs/assets/aliaszero-mark-dark.svg",
    },
    "navbar_align": "left",
    "navbar_center": ["navbar-nav"],
    "navbar_end": ["theme-switcher", "navbar-icon-links"],
    "navbar_persistent": ["search-button-field"],
    "header_links_before_dropdown": 6,
    "icon_links": [{"name": "GitHub", "url": REPO, "icon": "fa-brands fa-github"}],
    "use_edit_page_button": True,
    "show_toc_level": 2,
    "show_prev_next": True,
    "secondary_sidebar_items": ["page-toc", "edit-this-page"],
    "footer_start": ["copyright"],
    "footer_end": [],
    "pygments_light_style": "default",
    "pygments_dark_style": "github-dark",
}
html_context = {
    "github_user": "AlveeeRahman",
    "github_repo": "AliasZero",
    "github_version": "main",
    "doc_path": "docs-src",
    "default_mode": "auto",
}
