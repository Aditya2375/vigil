#!/usr/bin/env python3
"""Render the Vigil demo video from a storyboard.

Deterministic terminal-style rendering: Pillow draws 1080p frames from real
captured broker output, ffmpeg assembles scenes and muxes the narration.

Storyboard JSON:
  {"scenes": [{"name": "intro",
               "title": "scene title bar text",
               "audio": "voice/01-intro.mp3",        # optional
               "min_s": 6.0,                          # hold time if no audio
               "lines": [{"text": "$ vigil demo", "cls": "cmd", "type_ms": 40},
                          {"text": "BLOCK ...", "cls": "block"}]}]}

cls colors: cmd (prompt), out, dim, allow, monitor, stepup, block, head

Usage: uv run python scripts/render_video.py storyboard.json out.mp4
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
FPS = 12
BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
FG = (230, 237, 243)
COLORS = {
    "cmd": (125, 211, 168),
    "out": (201, 209, 217),
    "dim": (139, 148, 158),
    "allow": (63, 185, 128),
    "monitor": (217, 168, 60),
    "stepup": (77, 163, 209),
    "block": (240, 100, 90),
    "head": (240, 246, 252),
}
FONT_PATHS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
]
FONT_SIZE = 26
LINE_H = 38
PAD_X = 56
TOP = 96


def fonts():
    reg = ImageFont.truetype(FONT_PATHS[0], FONT_SIZE)
    bold = ImageFont.truetype(FONT_PATHS[1], FONT_SIZE) if os.path.exists(FONT_PATHS[1]) else reg
    return reg, bold


def wrap(draw, text, font, max_w):
    words = text.split(" ")
    lines, cur = [], ""
    for w_ in words:
        trial = (cur + " " + w_).strip()
        if draw.textlength(trial, font=font) <= max_w:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w_
    if cur:
        lines.append(cur)
    return lines or [""]


def draw_scene(reg, bold, title, visible):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([24, 24, W - 24, H - 24], radius=14, fill=PANEL, outline=BORDER)
    d.ellipse([48, 44, 64, 60], fill=(255, 95, 86))
    d.ellipse([72, 44, 88, 60], fill=(255, 189, 46))
    d.ellipse([96, 44, 112, 60], fill=(39, 201, 63))
    d.text((W / 2, 40), title, font=reg, fill=(139, 148, 158), anchor="ma")
    y = TOP
    for cls, text in visible:
        font = bold if cls in ("cmd", "head") else reg
        color = COLORS.get(cls, FG)
        for ln in wrap(d, text, font, W - 2 * PAD_X - 40):
            if y > H - 60:
                break
            d.text((PAD_X, y), ln, font=font, fill=color)
            y += LINE_H
    return img


def scene_frames(scene, reg, bold):
    """Yield (frame_image, duration_s) as lines reveal progressively."""
    typed = []
    frames = []
    for line in scene.get("lines", []):
        typed.append((line.get("cls", "out"), line.get("text", "")))
        hold = line.get("hold_ms", 350) / 1000.0
        frames.append((draw_scene(reg, bold, scene.get("title", "vigil"), typed), hold))
    if not frames:
        frames.append((draw_scene(reg, bold, scene.get("title", "vigil"), []), 1.0))
    return frames


def audio_duration(path):
    try:
        out = subprocess.run(
            ["ffprobe", "-v", "quiet", "-show_entries", "format=duration",
             "-of", "csv=p=0", path],
            capture_output=True, text=True, check=True).stdout.strip()
        return float(out)
    except Exception:
        return 0.0


def render(storyboard_path, out_path):
    sb = json.load(open(storyboard_path))
    reg, bold = fonts()
    tmp = tempfile.mkdtemp(prefix="vigil-video-")
    segments = []
    # The concat demuxer needs uniform streams: if any scene has narration,
    # every scene must carry an audio track (silent ones included).
    any_audio = any(
        sc.get("audio") and os.path.exists(sc["audio"]) for sc in sb["scenes"])
    for si, scene in enumerate(sb["scenes"]):
        audio = scene.get("audio")
        adur = audio_duration(audio) if audio and os.path.exists(audio) else 0.0
        target = max(scene.get("min_s", 4.0), adur + 0.6 if adur else 0.0)
        frames = scene_frames(scene, reg, bold)
        total_hold = sum(d for _, d in frames)
        # Fit the scene into `target` in BOTH directions: stretching when the
        # holds are short, compressing when they would overrun the narration
        # (an overrun used to be silently cut by -shortest in the audio mux).
        scale = target / max(total_hold, 0.1)
        seg_dir = os.path.join(tmp, f"scene{si:02d}")
        os.makedirs(seg_dir)
        concat = []
        for fi, (img, dur) in enumerate(frames):
            p = os.path.join(seg_dir, f"f{fi:04d}.png")
            img.save(p)
            concat.append((p, max(dur * scale, 0.12)))
        listfile = os.path.join(seg_dir, "list.txt")
        with open(listfile, "w") as fh:
            for p, dur in concat:
                fh.write(f"file '{p}'\nduration {dur:.3f}\n")
            fh.write(f"file '{concat[-1][0]}'\n")
        vseg = os.path.join(tmp, f"seg{si:02d}.mp4")
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0",
                        "-i", listfile, "-vf", f"fps={FPS}", "-pix_fmt", "yuv420p",
                        "-c:v", "libx264", "-preset", "fast", vseg], check=True)
        if adur:
            aseg = os.path.join(tmp, f"sega{si:02d}.mp4")
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", vseg, "-i", audio,
                            "-c:v", "copy", "-c:a", "aac", "-shortest", aseg], check=True)
            vseg = aseg
        elif any_audio:
            aseg = os.path.join(tmp, f"sega{si:02d}.mp4")
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", vseg,
                            "-f", "lavfi", "-i", "anullsrc=r=44100:cl=stereo",
                            "-c:v", "copy", "-c:a", "aac", "-shortest", aseg], check=True)
            vseg = aseg
        segments.append(vseg)
    concat_all = os.path.join(tmp, "all.txt")
    with open(concat_all, "w") as fh:
        for s in segments:
            fh.write(f"file '{s}'\n")
    has_audio = any(s.split("/")[-1].startswith("sega") for s in segments)
    cmd = ["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", concat_all]
    if has_audio:
        cmd += ["-c:v", "copy", "-c:a", "aac"]
    else:
        cmd += ["-c", "copy"]
    cmd.append(out_path)
    subprocess.run(cmd, check=True)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    render(sys.argv[1], sys.argv[2])
