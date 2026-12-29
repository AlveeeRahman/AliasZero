#!/usr/bin/python3 -I
"""Runs on the scan machine, over the SSH pipe from the mail server. Every
document gets a container of its own that is thrown away afterwards: no
network, no secrets, nothing it can write to but its own memory.

Request:  id (8 bytes), kind length (1 byte), kind, size (4 bytes), the
document.
Answer:   the id of the request, then 1 byte: 0 for done, then the pages from
convert.py, 1 when the document can't be opened, 2 when it crashed or jammed
the room, 3 when the time for the whole batch ran out while it was read.
After 3 the session ends. The mail server takes an answer that does not
start with the id of the document it sent as a room taken over.
"""
import os
import secrets
import signal
import struct
import subprocess
import sys
import time

IMAGE = os.environ.get("SCANROOM_IMAGE", "aliaszero-scanroom")
KINDS = {"doc", "xls", "ppt", "rtf", "docx", "xlsx", "pptx", "pdf", "image"}
MOST_IN = 26 << 20
MOST_OUT = 400 << 20
EACH = 200  # seconds for one document
BATCH = 19 * 60  # seconds for all of them. The mail server gives up after 20 minutes
CMD = ["docker", "run", "--rm", "-i", "--runtime=runsc", "--network=none", "--read-only", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1500m", "--cap-drop=ALL",
       "--security-opt=no-new-privileges", "--user=65534:65534", "--memory=4g", "--memory-swap=4g", "--cpus=3", "--pids-limit=200", "--log-driver=none"]
TEST = os.environ.get("SCANROOM_TEST_CMD")  # for the tests, never set on a real machine
if os.environ.get("SCANROOM_TEST_BATCH"):
    BATCH = float(os.environ["SCANROOM_TEST_BATCH"])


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


def stopped(*_):
    raise SystemExit(1)


def main():
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, stopped)
    end = time.monotonic() + BATCH
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    while True:
        rid = inp.read(8)
        if not rid:
            return
        if len(rid) != 8:
            sys.exit(0)
        k = exactly(inp, 1)
        kind = exactly(inp, k[0]).decode("ascii", "replace")
        size = struct.unpack(">I", exactly(inp, 4))[0]
        if kind not in KINDS or size > MOST_IN:
            sys.exit(1)
        doc = exactly(inp, size)
        name = "az-" + secrets.token_hex(8)
        left = end - time.monotonic()
        try:
            if left <= 0:
                raise subprocess.TimeoutExpired("the batch", 0)
            r = subprocess.run(command(name, kind), input=doc, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=min(EACH, left))
            b, code = r.stdout, r.returncode
        except subprocess.TimeoutExpired:
            remove(name)
            if left < EACH:
                out.write(rid + b"\3")
                out.flush()
                return
            b, code = b"", 4
        except SystemExit:  # told to stop: leave no container behind
            remove(name)
            raise
        except OSError:
            b, code = b"", 125
        out.write(rid)
        if code == 0 and len(b) <= MOST_OUT and whole(b):
            out.write(b"\0" + b)
        elif code in (3, 125, 126, 127):  # can't be opened, or Docker itself has a problem
            out.write(b"\1")
        else:  # killed, hung, or an answer that is not pages
            out.write(b"\2")
        out.flush()


if __name__ == "__main__":
    main()
