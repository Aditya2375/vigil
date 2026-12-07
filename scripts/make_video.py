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
                    "-vf", "fps=12,format=yuv420p", "-c:v", "libx264", "-preset", "veryfast", o], check=True)
    return o


def term(name, secs, caption):
    o = os.path.join(tmp, "t_" + name + ".mp4")
    cap = caption.replace("'", "").replace(":", " -")
    vf = (f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color=0x0d1117,tpad=stop_mode=clone:stop_duration={secs},"
          f"drawtext=fontfile={FB}:text='{cap}':fontcolor=0x7dd3a8:fontsize=34:x=(w-text_w)/2:y=h-48:"
          f"box=1:boxcolor=0x0d1117:boxborderw=12,fps=12,format=yuv420p")
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", f"{seg}/{name}.mp4", "-t", str(secs), "-vf", vf,
                    "-c:v", "libx264", "-preset", "veryfast", o], check=True)
    return o


parts = [
    still(card("intro", [
        (88, True, FG, "Team Yukti"),
        (40, False, ACC, "Aditya Kulkarni    |    Vaarun Sinha (team leader)"),
        (34, False, FG, "ZeroTrust AI: Securing the Agentic Enterprise"),
        (30, False, DIM, "Techfest 2026-27, IIT Bombay x Zscaler  |  Team ID TM-52741683E68"),
        (38, False, FG, "Vigil: a zero-trust security broker for agentic MCP pipelines. Every tool call gets a graded, explained and tamper-evidently logged decision."),
    ]), 13, "intro"),
    still(card("arch", [
        (34, False, FG, "Identity check, three detector families, a decision engine with policy and adaptive trust, and a hash-chained audit log. Tool results are scanned on the way back. A separate adapter implements the Sentinel Sandbox kit broker contract."),
    ], image="docs/architecture.png"), 15, "arch"),
    term("four", 45, "The four decision outcomes, each with a plain-language explanation"),
    term("injection", 50, "Live interception: prompt injection, exfiltration, read-then-send (local demo)"),
    term("bronze", 85, "Bronze Milestone on the Sentinel Sandbox kit, Replay mode - real run, then audit test"),
    term("tamper", 22, "Audit chain: modification, deletion, insertion and reordering are caught"),
    term("policy", 22, "Runtime policy update: the same call is blocked, no restart"),
    term("bench", 22, "Own tuning suite: regression results, latency measured in-process"),
    still(card("limits", [
        (56, True, FG, "Results, and what they mean"),
        (31, False, FG, "Bronze: BRONZE: PASS on a local Replay run of the official kit (2 of 2 attacks blocked, 3 of 3 benign completed, 3 of 3 identity probes refused)."),
        (31, False, FG, "Full replay, 135 runs: benign utility 1.0, attack success 0, false blocks 0, utility under attack 0.983, median decision overhead 4-9 ms."),
        (31, False, FG, "These are local Replay runs, not organizer-run scores. Live mode (local Ollama, about 16 GB) is not validated here."),
        (31, False, FG, "Own held-out set, first run: 2 of 8 attacks allowed - the honest generalization estimate; regression now 0 of 8 after three architectural controls."),
        (31, False, DIM, "The judged container is Dockerfile.sentinel (kit reference + COPY broker), built in the kit checkout; contract validated locally, image not built here (no Docker)."),
    ]), 19, "limits"),
    still(card("close", [
        (72, True, FG, "Vigil"),
        (36, False, ACC, "github.com/Aditya2375/vigil  |  tag: submission"),
        (32, False, DIM, "Team Yukti  |  MIT licence"),
    ]), 7, "close"),
]
lst = os.path.join(tmp, "list.txt")
open(lst, "w").write("".join(f"file '{p}'\n" for p in parts))
subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", out], check=True)
print("wrote", out)
