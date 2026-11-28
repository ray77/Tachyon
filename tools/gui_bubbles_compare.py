#!/usr/bin/env python3
"""Stacks the bubble variants rendered by tests/gui_bubbles.c into one comparison picture: for every
build/gui-bubbles-<name>.ppm the conversation pane (incoming and own bubbles) is cropped, scaled to the PAL aspect
(rows doubled) and labelled. gui_bubbles_compare.py out.png in1.ppm [in2.ppm ...]. Needs Pillow."""
import os
import sys

from PIL import Image, ImageDraw

CROP = (176, 116, 640, 216)          # incoming + own bubbles of the test chat: x 176..639, y 116..215
ZOOM = (2, 4)                        # x2 horizontally, x4 vertically (= PAL aspect at double size)


def main():
    out, inputs = sys.argv[1], sys.argv[2:]
    tiles = []
    for path in inputs:
        img = Image.open(path).convert("RGB").crop(CROP)
        img = img.resize((img.width * ZOOM[0], img.height * ZOOM[1]), Image.NEAREST)
        tiles.append((os.path.basename(path).replace("gui-bubbles-", "").replace(".ppm", ""), img))
    tw = max(t.width for _, t in tiles)
    th = max(t.height for _, t in tiles) + 24
    cols = 2 if len(tiles) > 2 else 1
    rows = (len(tiles) + cols - 1) // cols
    canvas = Image.new("RGB", (cols * (tw + 8), rows * (th + 8)), (0, 17, 17))
    d = ImageDraw.Draw(canvas)
    for i, (name, tile) in enumerate(tiles):
        x, y = (i % cols) * (tw + 8), (i // cols) * (th + 8)
        d.rectangle((x, y, x + tw, y + 23), fill=(32, 44, 51))
        d.text((x + 8, y + 5), "Variante " + name, fill=(230, 230, 230))
        canvas.paste(tile, (x, y + 24))
    canvas.save(out)
    print(out)


if __name__ == "__main__":
    main()
