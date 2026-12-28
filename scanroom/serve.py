#!/usr/bin/python3 -I
"""Runs on the scan machine, over the SSH pipe from the mail server. Every
document gets a container of its own that is thrown away afterwards: no
network, no secrets, nothing it can write to but its own memory.

Request:  kind length (1 byte), kind, size (4 bytes), the document.
Answer:   1 byte: 0 for done, then the pages from convert.py, 1 when the
document can't be opened, 2 when it crashed or jammed the room.
"""
import os
import secrets
import struct
import subprocess
import sys

IMAGE = os.environ.get("SCANROOM_IMAGE", "aliaszero-scanroom")
KINDS = {"doc", "xls", "ppt", "rtf", "docx", "xlsx", "pptx", "pdf", "image"}
MOST_IN = 26 << 20
MOST_OUT = 400 << 20
CMD = ["docker", "run", "--rm", "-i", "--runtime=runsc", "--network=none", "--read-only", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1500m", "--cap-drop=ALL",
       "--security-opt=no-new-privileges", "--user=65534:65534", "--memory=4g", "--memory-swap=4g", "--cpus=3", "--pids-limit=200", "--log-driver=none"]
TEST = os.environ.get("SCANROOM_TEST_CMD")  # for the tests, never set on a real machine


def command(name, kind):
    if TEST:
        return TEST.split() + [kind]
    return CMD + ["--name=" + name, IMAGE, kind]


def remove(name):
    """Stops a container that ran out of time. Killing the docker client
    alone leaves it running."""
    if TEST:
        return
    try:
        subprocess.run(["docker", "rm", "-f", name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        pass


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
        name = "az-" + secrets.token_hex(8)
        try:
            r = subprocess.run(command(name, kind), input=doc, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=200)
            b, code = r.stdout, r.returncode
        except subprocess.TimeoutExpired:
            remove(name)
            b, code = b"", 4
        except OSError:
            b, code = b"", 125
        if code == 0 and len(b) <= MOST_OUT and whole(b):
            out.write(b"\0" + b)
        elif code in (3, 125, 126, 127):  # can't be opened, or Docker itself has a problem
            out.write(b"\1")
        else:  # killed, hung, or an answer that is not pages
            out.write(b"\2")
        out.flush()


if __name__ == "__main__":
    main()
