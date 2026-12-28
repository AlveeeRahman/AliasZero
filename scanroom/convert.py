"""Runs inside the locked container. Reads one document on stdin and writes
its pages as raw pixels on stdout. It knows no file name and no sender.

Output: pages (2 bytes), then for each page its width and height (2 bytes
each) and width * height * 3 bytes of red, green and blue.

It ends with 3 when the document can't be opened, and with 4 when a document
reader crashed or hung on it, which ordinary documents do not cause.
"""
import os
import signal
import struct
import subprocess
import sys
import tempfile

PAGES = 60
DPI = 110
SIDE = 2600
ENDINGS = {"doc": "doc", "xls": "xls", "ppt": "ppt", "rtf": "rtf", "docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "pdf": "pdf", "image": "img"}


def run(*cmd, seconds):
    subprocess.run(cmd, check=True, timeout=seconds, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def pictures(path):
    from PIL import Image, ImageSequence

    Image.MAX_IMAGE_PIXELS = 120_000_000
    with Image.open(path) as im:
        for i, frame in enumerate(ImageSequence.Iterator(im)):
            if i == PAGES:
                return
            frame = frame.convert("RGBA")
            page = Image.new("RGB", frame.size, "white")
            page.paste(frame, mask=frame.getchannel("A"))
            page.thumbnail((SIDE, SIDE))
            yield page.size, page.tobytes()


def too_long(*_):
    raise subprocess.TimeoutExpired("pictures", 90)


def ppm(path):
    """Reads a P6 picture as pdftoppm writes it."""
    with open(path, "rb") as f:
        head = []
        while len(head) < 4:
            head += f.readline().split()
        w, h = int(head[1]), int(head[2])
        return (w, h), f.read(w * h * 3)


def main():
    kind = sys.argv[1]
    work = tempfile.mkdtemp(dir="/tmp")
    os.environ["HOME"] = work
    path = os.path.join(work, "in." + ENDINGS[kind])
    with open(path, "wb") as f:
        f.write(sys.stdin.buffer.read())
    if kind == "image":
        # Pictures are read in this process, so a clock of its own stops one
        # that never ends.
        signal.signal(signal.SIGALRM, too_long)
        signal.alarm(90)
        pages = list(pictures(path))
        signal.alarm(0)
    else:
        if kind != "pdf":
            run("soffice", "--headless", "--norestore", "--nolockcheck", "-env:UserInstallation=file://" + work + "/lo",
                "--convert-to", "pdf", "--outdir", work, path, seconds=90)
            path = os.path.join(work, "in.pdf")
        run("pdftoppm", "-r", str(DPI), "-l", str(PAGES), "-scale-to", str(DPI * 13), path, os.path.join(work, "p"), seconds=90)
        names = sorted((n for n in os.listdir(work) if n.endswith(".ppm")), key=lambda n: int(n[2:-4]))
        pages = [ppm(os.path.join(work, n)) for n in names]
    out = sys.stdout.buffer
    out.write(struct.pack(">H", len(pages)))
    for (w, h), px in pages:
        out.write(struct.pack(">HH", w, h) + px)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.TimeoutExpired, MemoryError):
        sys.exit(4)
    except subprocess.CalledProcessError as e:
        sys.exit(4 if e.returncode < 0 else 3)
    except Exception:
        sys.exit(3)
