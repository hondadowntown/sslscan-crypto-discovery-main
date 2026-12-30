# ZENO Knowledge & User Guide | v0.1

Open index.html in a modern browser. No runtime, network, server, build or installation required.
Keep assets/ and content/ alongside index.html.

## Content updates
Each content script calls ZENO.add(chapterId, title, articles). Articles have a stable id,
title, lede, status (concept/implemented/reference/direction/mixed), optional version,
HTML body, source and related array. Use G.table, G.flow, G.call, G.detail, G.code,
G.tiles and G.term for consistent elements. Link to #article-id or #glossary/term-id.

Do not add client data, sensitive screenshots, credentials, unrelated dependencies or
network calls. Distinguish implemented features from proposed direction. Update release
history and documentation version.

The original ZENO v0.4 logo is copied into assets/images. The colour tokens match ZEI.
The metric catalogue was extracted from the current evaluated pilot metric register (definitions only).

## Self-contained copy
ZENO-Guide.html includes all CSS, JavaScript, chapter content and images inline.
Use this file if Chrome opens index.html without loading its relative assets.
It is a distributable snapshot; regenerate it from the modular sources following changes.
