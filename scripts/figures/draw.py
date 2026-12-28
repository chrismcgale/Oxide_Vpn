"""Draw the README figures. The plots and the animation use only docs/figures/data."""

import csv
import json
import re
from itertools import groupby
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch
from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[2] / "docs" / "figures"
DATA = OUT / "data"

# One Okabe-Ito colour for each transport and each path, in all figures.
COLOUR = {"none": "#000000", "plain": "#0072B2", "obfs": "#D55E00", "quic": "#E69F00",
          "daita": "#009E73"}
NAME = {"none": "No VPN", "plain": "plain", "obfs": "obfs", "quic": "quic",
        "daita": "obfs + DAITA"}
GREY, LIGHT, RED = "#7f7f7f", "#ededed", "#D55E00"

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
    "mathtext.fontset": "stix", "font.size": 10, "axes.titlesize": 10,
    "axes.titlelocation": "left", "axes.linewidth": 0.6, "axes.spines.top": False,
    "axes.spines.right": False, "xtick.direction": "in", "ytick.direction": "in",
    "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.labelsize": 9,
    "ytick.labelsize": 9, "legend.frameon": False, "legend.fontsize": 9.5,
    "lines.linewidth": 0.9, "svg.hashsalt": "oxide", "savefig.facecolor": "white",
})


def read(name):
    with open(DATA / name) as f:
        return list(csv.DictReader(f))


def save(fig, name):
    fig.savefig(OUT / f"{name}.svg", bbox_inches="tight", pad_inches=0.12,
                metadata={"Date": None})
    plt.close(fig)


# --- measured data ---

def wire_time(rows):
    modes = ["none", "plain", "obfs", "quic", "daita"]
    fig, axes = plt.subplots(len(modes), 1, figsize=(7.2, 5.8), sharex=True, sharey=True)
    for ax, letter, mode in zip(axes, "abcde", modes):
        points = [(float(r["time_s"]), int(r["ip_bytes"])) for r in rows if r["mode"] == mode]
        ax.vlines(*zip(*[(t, 0, n) for t, n in points]), color=COLOUR[mode], lw=0.4)
        ax.set_title(f"({letter}) {NAME[mode]}: {len(points)} packets")
        ax.set(xlim=(0, 8), ylim=(0, 1600), yticks=(0, 750, 1500))
    fig.supylabel("IP packet size [bytes]", fontsize=10, x=0.02)
    axes[-1].set_xlabel("Time [s]")
    fig.tight_layout(h_pad=0.5)
    save(fig, "wire_time")


def wire_cdf(rows):
    fig, ax = plt.subplots(figsize=(6.2, 3.0))
    for mode in COLOUR:
        sizes = sorted(int(r["ip_bytes"]) for r in rows if r["mode"] == mode)
        y = [i / len(sizes) for i in range(len(sizes) + 1)]
        ax.step([0, *sizes], y, where="post", color=COLOUR[mode], label=NAME[mode],
                ls="--" if mode == "none" else "-", lw=1.1)
    ax.set(xlabel="IP packet size [bytes]", ylabel="Fraction of packets", xlim=(0, 1550),
           ylim=(0, 1.02))
    fig.legend(loc="lower center", bbox_to_anchor=(0.53, 0.97), ncols=5, columnspacing=1.2,
               handlelength=1.6)
    fig.tight_layout()
    save(fig, "wire_cdf")


def failover():
    lanes = {"first": ("First server", "#0072B2"), "second": ("Second server", "#009E73"),
             "lost": ("Not delivered", GREY), "direct": ("Around the tunnel", RED)}
    fig, axes = plt.subplots(2, 1, figsize=(7.2, 3.9), sharex=True)
    for ax, mode, title in zip(axes, ("off", "on"), ("(a) Without the kill switch",
                                                     "(b) With the kill switch")):
        rows = read(f"failover-{mode}.csv")
        for y, (path, (_, colour)) in enumerate(reversed(lanes.items())):
            # One packet each 0.1 s; one bar for each run of packets with the same path.
            runs = [(k, len(list(g))) for k, g in groupby(r["path"] for r in rows)]
            starts = [0.1 * sum(n for _, n in runs[:i]) for i in range(len(runs))]
            ax.broken_barh([(t, 0.1 * n) for t, (k, n) in zip(starts, runs) if k == path],
                           (y - 0.3, 0.6), color=colour, lw=0)
        leaks = sum(r["path"] == "direct" for r in rows)
        ax.set_title(f"{title}: {leaks} packets go around the tunnel")
        ax.axvline(20, color="black", ls="--", lw=0.8)
        ax.set(yticks=range(4), yticklabels=[n for n, _ in reversed(lanes.values())],
               ylim=(-0.6, 3.6), xlim=(0, 200))
        ax.tick_params(axis="y", length=0)
    axes[0].text(21.5, 3, "server stops", va="center", fontsize=9)
    axes[-1].set_xlabel("Time at which the client sends the packet [s]")
    fig.tight_layout()
    save(fig, "failover")


# --- diagrams ---

def canvas(w, h):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set(xlim=(0, w), ylim=(0, h))
    ax.axis("off")
    fig.subplots_adjust(0, 0, 1, 1)
    return fig, ax


def box(ax, x, y, w, h, text, fill="white", size=10):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.06",
                                fc=fill, ec="black", lw=0.8))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=size)


def arrow(ax, a, b, style="-|>", **kw):
    ax.annotate("", b, a, arrowprops=dict(arrowstyle=style, lw=0.8, shrinkA=0, shrinkB=0,
                                          mutation_scale=9, fc="black", **kw))


def visibility():
    fig, ax = canvas(8.4, 3.75)
    y, h = 1.55, 0.6
    xs = {"Client": 0.1, "Entry relay": 2.3, "Exit server": 4.7, "Destination": 7.0}
    for name, x in xs.items():
        box(ax, x, y, 1.3, h, name, fill=LIGHT if "server" in name or "relay" in name else "white")
    box(ax, 3.2, 3.0, 1.7, h, "Control plane", fill=LIGHT)
    mid = y + h / 2
    arrow(ax, (1.4, mid), (2.3, mid))
    arrow(ax, (3.6, mid), (4.7, mid))
    arrow(ax, (6.0, mid), (7.0, mid))
    ax.text(1.85, mid + 0.08, "encrypted", ha="center", fontsize=8.5)
    ax.text(4.15, mid + 0.08, "encrypted", ha="center", fontsize=8.5)
    ax.text(6.5, mid + 0.08, "plain IP", ha="center", fontsize=8.5)
    arrow(ax, (0.75, y + h), (3.2, 3.3), connectionstyle="angle,angleA=90,angleB=0,rad=4")
    ax.text(1.95, 3.36, "account, device key", ha="center", fontsize=8.5)
    arrow(ax, (2.95, y + h), (3.6, 3.0))
    arrow(ax, (5.35, y + h), (4.5, 3.0))
    ax.text(5.1, 2.62, "peer list, heartbeat", ha="left", fontsize=8.5)
    sees = {
        "Entry relay": "sees\nclient address\nexit address\nnot the traffic",
        "Exit server": "sees\nentry address\ndevice key\nthe traffic",
        "Destination": "sees\nexit address\nits own traffic",
    }
    for name, text in sees.items():
        ax.text(xs[name] + 0.65, y - 0.12, text, ha="center", va="top", fontsize=9,
                linespacing=1.35)
    ax.text(5.05, 3.3, "sees client address, account, device key,\nentry and exit. Not the traffic.",
            va="center", fontsize=9, linespacing=1.35)
    save(fig, "visibility")


def packet_path():
    fig, ax = canvas(8.4, 2.1)
    y, h = 1.25, 0.62
    steps = [(0.1, 1.0, "TUN device", "white"), (1.6, 1.35, "WireGuard\n(boringtun)", LIGHT),
             (3.45, 1.2, "DAITA cell\n(optional)", LIGHT),
             (5.15, 1.45, "Transport", LIGHT), (7.1, 1.2, "Kill switch\n(nftables)", LIGHT)]
    for x, w, text, fill in steps:
        box(ax, x, y, w, h, text, fill)
    mid = y + h / 2
    ends = [(x, x + w) for x, w, *_ in steps]
    for (_, a), (b, _) in zip(ends, ends[1:]):
        arrow(ax, (a, mid), (b, mid))
    for x, text in ((1.35, "IP packet"), (3.2, "ciphertext"), (4.9, "fixed size"),
                    (6.85, "UDP or TCP")):
        ax.text(x, y + h + 0.1, text, ha="center", fontsize=8.5)
    arrow(ax, (2.27, 0.62), (2.27, y))
    ax.text(2.27, 0.52, "X25519 session keys\n+ ML-KEM preshared key", ha="center", va="top",
            fontsize=9)
    ax.text(5.87, y - 0.12, "plain, obfs,\nquic or mimic", ha="center", va="top", fontsize=9)
    arrow(ax, (7.7, y), (7.7, 0.62))
    ax.text(7.7, 0.52, "underlay: only the server\nand the control plane", ha="center", va="top",
            fontsize=9)
    save(fig, "packet_path")


def kill_switch_life():
    fig, ax = canvas(8.4, 2.75)
    y, h = 1.45, 0.55
    box(ax, 0.1, y, 1.2, h, "Disconnected")
    names = ["Select a server", "Connect", "Connected"]
    xs = [2.3, 4.45, 6.4]
    ws = [1.45, 1.2, 1.3]
    for x, w, name in zip(xs, ws, names):
        box(ax, x, y, w, h, name, "white")
    box(ax, 4.2, 0.35, 1.7, h, "Reconnect wait", "white")
    ax.add_patch(FancyBboxPatch((2.05, 0.15), 6.0, 2.2, boxstyle="round,pad=0,rounding_size=0.08",
                                fc=LIGHT, ec="black", lw=0.8, zorder=0))
    ax.text(5.05, 2.44, "Kill switch active, also after a crash", ha="center", fontsize=10)
    mid = y + h / 2
    arrow(ax, (1.3, mid + 0.12), (2.3, mid + 0.12))
    ax.text(1.68, mid + 0.18, "connect", ha="center", fontsize=8.5)
    arrow(ax, (2.05, mid - 0.14), (1.3, mid - 0.14))
    ax.text(1.68, mid - 0.2, "disconnect\nor unblock", ha="center", va="top", fontsize=8.5)
    arrow(ax, (3.75, mid), (4.45, mid))
    arrow(ax, (5.65, mid), (6.4, mid))
    ax.text(6.02, mid + 0.06, "handshake", ha="center", fontsize=8)
    arrow(ax, (5.05, y), (5.05, 0.9))
    ax.text(5.12, 1.17, "error or no answer", fontsize=8.5, va="center")
    arrow(ax, (7.05, y), (5.9, 0.62), connectionstyle="angle,angleA=90,angleB=0,rad=4")
    ax.text(6.55, 0.68, "lost link", ha="center", fontsize=8.5)
    arrow(ax, (4.2, 0.62), (3.02, y), connectionstyle="angle,angleA=0,angleB=90,rad=4")
    ax.text(3.6, 0.68, "next attempt", ha="center", fontsize=8.5)
    save(fig, "kill_switch")


# --- the TUI animation ---

SPEED = 2.5
BG, FG = "#1c1c1c", "#d0d0d0"
ANSI = ["#1c1c1c", "#e06c75", "#7ec07e", "#e5c07b", "#5f9fe8", "#c678dd", "#56b6c2", FG, GREY]


def cells(line, state):
    """Yield (character, colour, background, bold) for one captured line with SGR codes."""
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        if not part.startswith("\x1b["):
            for ch in re.sub(r"\x1b.|[\x0e\x0f]", "", part):
                yield ch, state["fg"], state["bg"], state["bold"]
            continue
        codes = [int(c or 0) for c in part[2:-1].split(";")]
        while codes:
            c = codes.pop(0)
            if c == 0:
                state.update(fg=FG, bg=BG, bold=False)
            elif c == 1:
                state["bold"] = True
            elif c == 22:
                state["bold"] = False
            elif c in (39, 49):
                state["fg" if c == 39 else "bg"] = FG if c == 39 else BG
            elif c in (38, 48):
                assert codes.pop(0) == 5, "only indexed colours are expected"
                state["fg" if c == 38 else "bg"] = ANSI[codes.pop(0)]
            elif 30 <= c <= 37:
                state["fg"] = ANSI[c - 30]
            elif 40 <= c <= 47:
                state["bg"] = ANSI[c - 40]
            elif c == 90:
                state["fg"] = GREY


def tui():
    rec = json.loads((DATA / "tui.json").read_text())
    size = 15
    mono = {b: ImageFont.truetype(font_manager.findfont(font_manager.FontProperties(
        family="DejaVu Sans Mono", weight="bold" if b else "normal")), size) for b in (0, 1)}
    braille = ImageFont.truetype(font_manager.findfont("DejaVu Sans"), size)
    serif = ImageFont.truetype(font_manager.findfont("STIXGeneral"), 20)
    cw, ch = round(mono[0].getlength("M")), 19
    pad, bar = 12, 36
    w, h = rec["cols"] * cw + 2 * pad, rec["rows"] * ch + 2 * pad + bar

    images, times = [], []
    for t, screen, caption in rec["frames"]:
        im = Image.new("RGB", (w, h), "white")
        d = ImageDraw.Draw(im)
        d.rectangle((0, 0, w, h - bar), fill=BG)
        state = {"fg": FG, "bg": BG, "bold": False}
        for row, line in enumerate(screen.split("\n")[:rec["rows"]]):
            for col, (c, fg, bg, bold) in enumerate(cells(line, state)):
                x, y = pad + col * cw, pad + row * ch
                if bg != BG:
                    d.rectangle((x, y, x + cw - 1, y + ch - 1), fill=bg)
                font = braille if "\u2800" <= c <= "\u28ff" else mono[int(bold)]
                d.text((x, y), c, font=font, fill=fg)
        d.text((pad, h - bar + 7), caption, font=serif, fill="black")
        d.text((w - pad, h - bar + 7), f"{SPEED}x speed", font=serif, fill="black", anchor="ra")
        images.append(im)
        times.append(t)
    durations = [max(20, round((b - a) * 1000 / SPEED / 10) * 10)
                 for a, b in zip(times, [*times[1:], rec["end"]])]
    palette = images[len(images) // 2].quantize(64)
    images = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im in images]
    images[0].save(OUT / "tui.gif", save_all=True, append_images=images[1:], loop=0,
                   duration=durations, optimize=True, disposal=1)


rows = read("wire.csv")
wire_time(rows)
wire_cdf(rows)
failover()
visibility()
packet_path()
kill_switch_life()
tui()
