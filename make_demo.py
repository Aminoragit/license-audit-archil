"""Render a terminal-style demo video (1280x720 mp4) from real command output."""
from PIL import Image, ImageDraw, ImageFont
import subprocess, os, textwrap

W, H = 1280, 720
BG = (13, 17, 23)
FG = (230, 237, 243)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (210, 153, 34)
CYAN = (88, 166, 255)
GRAY = (139, 148, 158)
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 25)
FONT_B = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 25)
TITLE = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 54)
SUB = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 30)
LH = 36
X0, Y0 = 48, 40
MAXCOLS = 76

frames_dir = "/tmp/demo_frames"
os.makedirs(frames_dir, exist_ok=True)
frame_no = 0

def save(img, seconds, fps=10):
    global frame_no
    n = max(1, int(seconds * fps))
    for _ in range(n):
        img.save(f"{frames_dir}/f{frame_no:05d}.png")
        frame_no += 1

def wrap(line):
    return textwrap.wrap(line, MAXCOLS, subsequent_indent="    ",
                         break_long_words=True, break_on_hyphens=False) or [""]

def color_of(line):
    if line.startswith("[OK"): return GREEN
    if line.startswith("[FLAG"): return RED
    if line.startswith("       ->"): return YELLOW
    if line.startswith("$"): return CYAN
    if line.startswith("#"): return GRAY
    return FG

def terminal(lines, cursor=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # window chrome
    d.rounded_rectangle([24, 16, W - 24, H - 16], 14, outline=(48, 54, 61), width=2)
    for i, c in enumerate([(248, 81, 73), (210, 153, 34), (63, 185, 80)]):
        d.ellipse([48 + i * 34, 34, 66 + i * 34, 52], fill=c)
    d.text((W // 2 - 130, 30), "license-audit-archil", font=FONT, fill=GRAY)
    y = Y0 + 44
    shown = []
    for line in lines:
        shown.extend(wrap(line))
    for line in shown[-16:]:
        d.text((X0, y), line, font=FONT_B if line.startswith("$") else FONT,
               fill=color_of(line))
        y += LH
    if cursor:
        d.rectangle([X0, y + 4, X0 + 15, y + 30], fill=FG)
    return img

def title_card(big, small_lines, seconds=3.0):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((W // 2, 250), big, font=TITLE, fill=FG, anchor="mm")
    y = 340
    for s in small_lines:
        d.text((W // 2, y), s, font=SUB, fill=GRAY, anchor="mm")
        y += 48
    save(img, seconds)

# --- script (outputs are from the real Archil run on 2026-12-14) ---
title_card("License Audit Log on Archil",
           ["Scan for license risk. Keep the audit log on a persistent Archil disk.",
            "Archil Holiday Hackathon  #ArchilHolidayHack"], 3.5)

lines = ["# API key from the Archil console; disk license-audit-log (aws-us-east-1)",
         "$ export ARCHIL_API_KEY=... ARCHIL_DISK_ID=dsk-00000000002b0906"]
save(terminal(lines), 2.5)

cmd = "$ python main.py scan sample-project"
typed = lines + [""]
for i in range(0, len(cmd) + 1, 3):
    save(terminal(lines + [cmd[:i]]), 0.12)
lines.append(cmd)
save(terminal(lines), 1.2)
out = ["[OK  ] LICENSE: MIT (permissive)",
       "[OK  ] package.json: APACHE-2.0 (permissive)",
       "[FLAG] vendor/gpl-lib/LICENSE: GPL-3.0 (copyleft)",
       "       -> Review obligations before commercial use; consider a",
       "          permissive alternative (MIT / Apache-2.0 / BSD-3-Clause).",
       "",
       "3 license(s), 1 flagged. Audit entry appended to the archil store."]
for i in range(1, len(out) + 1):
    save(terminal(lines + out[:i]), 0.45)
lines += out + [""]
save(terminal(lines), 2.0)

cmd = "$ python main.py history"
for i in range(0, len(cmd) + 1, 3):
    save(terminal(lines + [cmd[:i]]), 0.12)
lines.append(cmd)
save(terminal(lines), 1.0)
out = ["2026-12-14T03:04:52+00:00  sample-project  findings=3 risky=1",
       "2026-12-14T03:05:22+00:00  sample-project  findings=3 risky=1"]
for i in range(1, len(out) + 1):
    save(terminal(lines + out[:i]), 0.5)
lines += out + [""]
save(terminal(lines), 2.0)

lines.append("# verify = serverless tool call: disk.exec inside a microVM")
save(terminal(lines), 2.0)
cmd = "$ python main.py verify"
for i in range(0, len(cmd) + 1, 3):
    save(terminal(lines + [cmd[:i]]), 0.12)
lines.append(cmd)
save(terminal(lines), 1.4)
out = ["disk.exec on Archil disk dsk-00000000002b0906:",
       "2",
       '{"ts": "2026-12-14T03:05:22+00:00", "project": "sample-project",',
       ' "findings": [MIT, APACHE-2.0, GPL-3.0], "risky": 1}']
for i in range(1, len(out) + 1):
    save(terminal(lines + out[:i]), 0.55)
lines += out
save(terminal(lines), 3.0)

title_card("The log lives on Archil.",
           ["Disk object API for the append-only audit log.",
            "disk.exec tool calls to query it where it lives.",
            "github.com/Aminoragit/license-audit-archil"], 4.0)

out_path = os.path.expanduser("~/workspace/archil-holiday-hackathon/demo.mp4")
subprocess.run(["ffmpeg", "-y", "-framerate", "10", "-i", f"{frames_dir}/f%05d.png",
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30", out_path],
               check=True, capture_output=True)
print("frames:", frame_no, "->", out_path)
