#!/usr/bin/env python3
"""Minimal asciicast v2 recorder (used where asciinema is not installed).

Runs a command in a real pseudo-terminal and writes its actual output with
real timing. Usage: record_pty.py out.cast "shell command" [cols rows]
"""
import json, os, pty, select, sys, time, struct, fcntl, termios

out, cmd = sys.argv[1], sys.argv[2]
cols = int(sys.argv[3]) if len(sys.argv) > 3 else 132
rows = int(sys.argv[4]) if len(sys.argv) > 4 else 34
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execvp("bash", ["bash", "-c", cmd])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
t0 = time.time()
with open(out, "w") as fh:
    fh.write(json.dumps({"version": 2, "width": cols, "height": rows,
                         "timestamp": int(t0), "env": {"TERM": "xterm-256color"}}) + "\n")
    while True:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            fh.write(json.dumps([round(time.time() - t0, 6), "o", data.decode("utf-8", "replace")]) + "\n")
        else:
            try:
                done, _ = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
            except ChildProcessError:
                break
