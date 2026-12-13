"""Draws the Line lab results. Usage: chart.py results.csv OUTDIR
Writes loss.png (median and p99 delivery time per loss level, steady
arrivals), delay.png (the same per one-way delay) and summary.csv."""
import csv, collections, math, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

SURFACE, INK, MUTED, GRID = "#faf7f1", "#17140d", "#6d6454", "#e7ded0"
# BuildForPeople amber for Line, teal and brick for the TCP baselines.
# Checked with the dataviz skill's validate_palette.js on #faf7f1: all pass.
COLOR = {"line": "#b07408", "tcp-cubic": "#00887a", "tcp-bbr": "#c0492c"}
NAME = {"line": "Line (QUIC, stream per message)", "tcp-cubic": "one TCP connection, CUBIC",
        "tcp-bbr": "one TCP connection, BBR"}
MARK = {"line": "o", "tcp-cubic": "s", "tcp-bbr": "^"}

def q(v, p):
    v = sorted(v)
    return v[max(0, math.ceil(p * len(v)) - 1)]

g = collections.defaultdict(list)
for r in csv.reader(open(sys.argv[1])):
    proto, pat, loss, delay, rate, i, tag, size, ms = r
    g[(pat, float(loss), float(delay), float(rate), tag, proto)].append(float(ms))
out = sys.argv[2]
with open(f"{out}/summary.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["pattern", "loss_pct", "one_way_delay_ms", "rate_mbit", "tag", "proto", "n", "median_ms", "p99_ms", "max_ms"])
    for k in sorted(g):
        v = g[k]
        w.writerow([*k, len(v), round(q(v, .5), 1), round(q(v, .99), 1), round(max(v), 1)])

def chart(pattern, xi, fixed, xlabel, fname, title, log=False):
    fig, axes = plt.subplots(1, 2, figsize=(10, 4), facecolor=SURFACE)
    for ax, (stat, sname) in zip(axes, [(.5, "median"), (.99, "p99")]):
        ax.set_facecolor(SURFACE)
        for proto in COLOR:
            pts = sorted((k[xi], q(v, stat)) for k, v in g.items()
                         if k[0] == pattern and k[5] == proto and fixed(k))
            if len(pts) < 2:
                continue
            xs, ys = zip(*pts)
            ax.plot(xs, ys, color=COLOR[proto], lw=2, marker=MARK[proto], ms=7,
                    markeredgecolor=SURFACE, markeredgewidth=2, label=NAME[proto])
        ax.set_title(f"{sname} delivery time", color=INK, fontsize=11, loc="left")
        ax.set_xlabel(xlabel, color=MUTED)
        ax.set_ylabel("ms", color=MUTED)
        ax.grid(axis="y", color=GRID, lw=1)
        if log:
            ax.set_yscale("log")
            ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
        else:
            ax.set_ylim(bottom=0)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color(GRID)
        ax.tick_params(colors=MUTED)
    axes[0].legend(frameon=False, labelcolor=INK, fontsize=9)
    fig.suptitle(title, color=INK, fontsize=12, x=0.01, ha="left")
    fig.tight_layout()
    fig.savefig(f"{out}/{fname}", dpi=150, facecolor=SURFACE)

chart("steady", 1, lambda k: k[2] == 10, "random loss each way (%), 10 ms one-way delay",
      "loss.png", "16 KiB messages every 100 ms, 1,000 per point (log scale)", log=True)
chart("steady", 2, lambda k: k[1] == 2, "one-way delay (ms), 2% random loss each way",
      "delay.png", "16 KiB messages every 100 ms, 1,000 per point")
