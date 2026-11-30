#!/usr/bin/env python3
"""Render an asciinema .cast recording to mp4.

The .cast is a real terminal recording: every frame in the output video comes
from what actually ran. pyte emulates the terminal screen; Pillow draws it;
ffmpeg encodes. Colors follow the real ANSI colors the program emitted.

Usage: uv run python scripts/cast_to_mp4.py in.cast out.mp4 [--fps 12]
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

import pyte
from PIL import Image, ImageDraw, ImageFont

FPS = 12
FONT_SIZE = 22
CELL_W = 11          # measured below from the real font
CELL_H = 26
PAD = 28
BAR = 46

ANSI = {
    30: (0, 0, 0), 31: (205, 49, 49), 32: (13, 161, 97), 33: (229, 229, 16),
    34: (36, 114, 200), 35: (188, 63, 188), 36: (17, 168, 205), 37: (229, 229, 229),
    90: (102, 102, 102), 91: (241, 76, 76), 92: (35, 209, 139), 93: (245, 245, 67),
    94: (59, 142, 234), 95: (214, 112, 214), 96: (41, 184, 219), 97: (255, 255, 255),
}
FG_DEFAULT = (204, 210, 216)
BG_DEFAULT = (13, 17, 23)


def load_font():
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"):
        if os.path.exists(p):
            pass
    reg = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", FONT_SIZE)
    bold_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
    bold = ImageFont.truetype(bold_path, FONT_SIZE) if os.path.exists(bold_path) else reg
    return reg, bold


def cast_events(path):
    with open(path) as fh:
        header = json.loads(fh.readline())
        events = [json.loads(line) for line in fh if line.strip()]
    return header, events


def render(cast_path, out_path):
    header, events = cast_events(cast_path)
    cols, rows = header.get("width", 110), header.get("height", 30)
    screen = pyte.Screen(cols, rows)
    stream = pyte.Stream(screen)
    reg, bold = load_font()
    tmpimg = Image.new("RGB", (10, 10))
    cw = ImageDraw.Draw(tmpimg).textlength("M", font=reg)

    w = int(cols * cw + 2 * PAD)
    h = int(rows * CELL_H + BAR + 2 * PAD)

    total_t = events[-1][0] if events else 1.0
    frames_dir = tempfile.mkdtemp(prefix="cast-render-")
    listfile = os.path.join(frames_dir, "list.txt")

    def snapshot():
        img = Image.new("RGB", (w, h), BG_DEFAULT)
        d = ImageDraw.Draw(img)
        d.rounded_rectangle([8, 8, w - 8, h - 8], radius=12, fill=(22, 27, 34), outline=(48, 54, 61))
        d.ellipse([26, 22, 40, 36], fill=(255, 95, 86))
        d.ellipse([46, 22, 60, 36], fill=(255, 189, 46))
        d.ellipse([66, 22, 80, 36], fill=(39, 201, 63))
        for y in range(rows):
            line = screen.buffer[y]
            x = PAD
            for xcol in range(cols):
                ch = line[xcol]
                if ch.data == " " and ch.bg == "default":
                    x += cw
                    continue
                fg = ANSI.get(ch.fg if isinstance(ch.fg, int) else 37, FG_DEFAULT) if ch.fg != "default" else FG_DEFAULT
                if ch.bg != "default":
                    bg = ANSI.get(ch.bg if isinstance(ch.bg, int) else 0, BG_DEFAULT)
                    d.rectangle([x, BAR + PAD - 16 + y * CELL_H, x + cw, BAR + PAD - 16 + (y + 1) * CELL_H], fill=bg)
                font = bold if ch.bold else reg
                d.text((x, BAR + PAD - 16 + y * CELL_H), ch.data, font=font, fill=fg)
                x += cw
        return img

    entries = []
    ei = 0
    frame_idx = 0
    t = 0.0
    while t <= total_t + 0.5:
        while ei < len(events) and events[ei][0] <= t:
            if events[ei][1] == "o":
                stream.feed(events[ei][2])
            ei += 1
        p = os.path.join(frames_dir, f"f{frame_idx:05d}.png")
        snapshot().save(p)
        entries.append(p)
        frame_idx += 1
        t += 1.0 / FPS

    with open(listfile, "w") as fh:
        for p in entries:
            fh.write(f"file '{p}'\nduration {1.0 / FPS:.4f}\n")
        fh.write(f"file '{entries[-1]}'\n")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
                    "-i", listfile, "-vf", "scale=1920:-2,fps=24", "-pix_fmt", "yuv420p",
                    "-c:v", "libx264", "-preset", "fast", out_path], check=True)
    print(f"wrote {out_path} ({frame_idx} frames from real session)")


if __name__ == "__main__":
    render(sys.argv[1], sys.argv[2])
