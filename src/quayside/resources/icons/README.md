# `resources/icons/`

The application mark, in the sizes the Windows shell asks for.

TAGS: gui, branding, icon, windows, package-map
LINKS:
- [../../ui/branding.py](../../ui/branding.py) — loads these and declares the taskbar identity
- [../../ui/theme.py](../../ui/theme.py) — the palette the mark is drawn from
- [../../../../tools/build_exe.py](../../../../tools/build_exe.py) — the executable that embeds `quayside.ico`

---

## What lives here

| File | Purpose |
| --- | --- |
| `quayside.svg` | The source. Edit this, then regenerate everything else. |
| `quayside.ico` | Seven resolutions in one file — what Windows reads for the taskbar, the window, and the executable. |
| `quayside-{16,24,32,48,64,128,256}.png` | The rendered sizes, kept because the `.ico` is opaque in a diff and a fallback matters if it is ever missing. |

## The mark

A mooring bollard on a deck edge, water below. A quay is where something arrives and is tied to a
fixed, known point — which is the whole argument of the tool, so the icon says it rather than
reaching for a gear or a cloud.

## Regenerating

The `.ico` is assembled from the PNGs, which are rendered from the SVG by Qt. Both steps run
without a third-party imaging library, because adding one to a deployment tool's dependency tree
to draw an icon is a poor trade.

Two constraints on any edit to the SVG:

**Nothing thinner than 12px on the 256 grid.** At 16×16 — a taskbar, which is where an icon
actually lives — a 4px stroke is a quarter of a pixel and disappears. Every shape here is chunky
on purpose.

**Colours come from `DARK` in `ui/theme.py`.** They are duplicated as literals because an SVG
cannot import Python, so a palette change means editing them here too. That is noted in the SVG
itself.

## Why the sizes are committed

They are generated, and generated files are normally left out. These stay because they are small,
because the build embeds the `.ico` rather than producing it, and because a checkout that renders
its own icon at first launch would need Qt available before the application starts — which is
exactly backwards.
