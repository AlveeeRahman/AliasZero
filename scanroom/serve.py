#!/usr/bin/python3 -I
"""Runs on the scan machine, over the SSH pipe from the mail server. Every
document gets a container of its own that is thrown away afterwards: no
network, no secrets, nothing it can write to but its own memory.

Request:  kind length (1 byte), kind, size (4 bytes), the document.
Answer:   1 byte, 0 for done and 1 for failed, then the pages from convert.py.
"""
import os
import struct
import subprocess
import sys

IMAGE = os.environ.get("SCANROOM_IMAGE", "aliaszero-scanroom")
KINDS = {"doc", "xls", "ppt", "rtf", "docx", "xlsx", "pptx", "pdf", "image"}
MOST_IN = 26 << 20
MOST_OUT = 400 << 20
CMD = ["docker", "run", "--rm", "-i", "--runtime=runsc", "--network=none", "--read-only", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1500m", "--cap-drop=ALL",
       "--security-opt=no-new-privileges", "--user=65534:65534", "--memory=4g", "--memory-swap=4g", "--cpus=3", "--pids-limit=200", "--log-driver=none", IMAGE]
if os.environ.get("SCANROOM_TEST_CMD"):  # for the tests, never set on a real machine
    CMD = os.environ["SCANROOM_TEST_CMD"].split()


def exactly(f, n):
    b = f.read(n)
    if len(b) != n:
        sys.exit(0)
    return b


def whole(b):
    """True when b is exactly the pages it says it is."""
    if len(b) < 2:
        return False
    n, at = struct.unpack_from(">H", b)[0], 2
    if not 1 <= n <= 60:
        return False
    for _ in range(n):
        if at + 4 > len(b):
            return False
        w, h = struct.unpack_from(">HH", b, at)
        if not (1 <= w <= 2600 and 1 <= h <= 2600):
            return False
        at += 4 + w * h * 3
    return at == len(b)


def main():
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    while True:
        k = inp.read(1)
        if not k:
            return
        kind = exactly(inp, k[0]).decode("ascii", "replace")
        size = struct.unpack(">I", exactly(inp, 4))[0]
        if kind not in KINDS or size > MOST_IN:
            sys.exit(1)
        doc = exactly(inp, size)
        try:
            b = subprocess.run(CMD + [kind], input=doc, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=200, check=True).stdout
        except (subprocess.SubprocessError, OSError):
            b = b""
        if len(b) <= MOST_OUT and whole(b):
            out.write(b"\0" + b)
        else:
            out.write(b"\1")
        out.flush()


if __name__ == "__main__":
    main()
