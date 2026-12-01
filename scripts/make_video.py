#!/usr/bin/env python3
"""Assemble the Vigil demo video: title cards, architecture, and the real
terminal recordings (rendered by cast_to_mp4.py) with captions.

Usage: python scripts/make_video.py segdir out.mp4
  segdir holds injection.mp4 bench.mp4 policy.mp4 tamper.mp4
"""
import os, subprocess, sys, tempfile
from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
BG, FG, DIM, ACC = (13, 17, 23), (240, 246, 252), (139, 148, 158), (125, 211, 168)
F = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FB = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
seg, out = sys.argv[1], sys.argv[2]
tmp = tempfile.mkdtemp()


def font(p, s):
    return ImageFont.truetype(p, s)


def wrap(d, t, f, mw):
    ws, lines, cur = t.split(), [], ""
    for w in ws:
        if d.textlength((cur + " " + w).strip(), font=f) <= mw:
            cur = (cur + " " + w).strip()
        else:
            lines.append(cur); cur = w
    return lines + [cur]


def card(name, blocks, image=None):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    if image:
        a = Image.open(image).convert("RGB")
        k = min((W - 160) / a.width, (H - 260) / a.height)
        a = a.resize((int(a.width * k), int(a.height * k)), Image.LANCZOS)
        im.paste(a, ((W - a.width) // 2, 40))
        y = 40 + a.height + 40
    else:
        y = 300 if len(blocks) < 5 else 200
    for size, bold, color, text in blocks:
        f = font(FB if bold else F, size)
        for ln in wrap(d, text, f, W - 240):
            d.text((120 if not image else W // 2, y), ln, font=f, fill=color, anchor="la" if not image else "ma")
            y += int(size * 1.4)
        y += 18
    p = os.path.join(tmp, name + ".png")
    im.save(p)
    return p


def still(png, secs, name):
    o = os.path.join(tmp, name + ".mp4")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-loop", "1", "-i", png, "-t", str(secs),
                    "-vf", "fps=12,format=yuv420p", "-c:v", "libx264", o], check=True)
    return o


def term(name, secs, caption):
    o = os.path.join(tmp, "t_" + name + ".mp4")
    cap = caption.replace("'", "").replace(":", " -")
    vf = (f"scale={W}:-2,pad={W}:{H}:0:(oh-ih)/2:color=0x0d1117,tpad=stop_mode=clone:stop_duration={secs},"
          f"drawtext=fontfile={FB}:text='{cap}':fontcolor=0x7dd3a8:fontsize=34:x=(w-text_w)/2:y=h-48:"
          f"box=1:boxcolor=0x0d1117:boxborderw=12,fps=12,format=yuv420p")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", f"{seg}/{name}.mp4", "-t", str(secs), "-vf", vf,
                    "-c:v", "libx264", o], check=True)
    return o


parts = [
    still(card("intro", [
        (96, True, FG, "Vigil"),
        (44, False, ACC, "A zero-trust security broker for agentic MCP pipelines"),
        (32, False, DIM, "Team Do You Care  |  ZeroTrust AI: Securing the Agentic Enterprise  |  Techfest 2026-27"),
        (36, False, FG, "Vigil sits inline between autonomous agents and their tools. Every call gets a graded, explained and tamper-evidently logged decision: ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION or BLOCK."),
    ]), 9, "intro"),
    still(card("arch", [
        (34, False, FG, "Identity check, three detector families, a decision engine with policy and adaptive trust, and a hash-chained audit log. Tool results are scanned on the way back."),
    ], image="docs/architecture.png"), 13, "arch"),
    term("injection", 17, "Live interception: allowed, blocked and explained (local demo)"),
    term("bench", 12, "Own tuning suite: regression results, latency measured in-process"),
    term("policy", 11, "Runtime policy update: the same call is blocked, no restart"),
    term("tamper", 10, "Audit chain: modification, deletion, insertion and reordering are caught"),
    still(card("limits", [
        (60, True, FG, "What these numbers mean"),
        (36, False, FG, "Tuning suite: 0 of 15 attacks allowed. Those probes shaped the detectors, so this is a regression check."),
        (36, False, FG, "Held-out set, first run: 2 of 8 attacks allowed. That is the generalization estimate. After two fixes, 1 of 8 still succeeds."),
        (36, False, FG, "Result scanning closes the indirect-injection path only if the harness routes every tool result through the broker."),
        (36, False, FG, "No Sentinel Sandbox results are shown or claimed."),
    ]), 14, "limits"),
    still(card("close", [
        (72, True, FG, "Vigil"),
        (36, False, ACC, "github.com/Aditya2375/vigil"),
        (32, False, DIM, "Team Do You Care  |  Dual MIT OR Apache-2.0"),
    ]), 5, "close"),
]
lst = os.path.join(tmp, "list.txt")
open(lst, "w").write("".join(f"file '{p}'\n" for p in parts))
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", out], check=True)
print("wrote", out)
