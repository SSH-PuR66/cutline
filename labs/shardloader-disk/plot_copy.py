"""Render the two case figures from case-record.json with Matplotlib."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.patches import FancyArrowPatch, Rectangle

HERE = Path(__file__).resolve().parent
PAPER, INK, MUTED = "#fcfaf5", "#252727", "#504e4b"
RED, LINE, SOFT = "#882e29", "#a19a90", "#eee9df"
FONT = "DejaVu Sans"
MONO = "DejaVu Sans Mono"
SERIF = "DejaVu Serif"


def canvas(width, height):
    fig = plt.figure(figsize=(width, height), facecolor=PAPER)
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, 1), ylim=(0, 1))
    ax.set_axis_off()
    return fig, ax


def label(ax, x, y, value, size, color=INK, family=FONT, **style):
    ax.text(x, y, value, fontsize=size, color=color, family=family,
            ha=style.pop("ha", "left"), va="center", **style)


def rule(ax, x1, y1, x2, y2, color=LINE, width=.75):
    ax.plot([x1, x2], [y1, y2], color=color, lw=width, solid_capstyle="butt")


def arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                                 mutation_scale=11, color=RED, lw=1.15,
                                 shrinkA=0, shrinkB=0))


def flow(record, small=False):
    site = record["copy_site"]
    fig, ax = canvas(4.0 if small else 7.25, 6.35 if small else 4.90)
    label(ax, .055, .945, "A", 12, RED, weight="bold")
    label(ax, .12, .945, "The CopyFileW arguments", 15 if small else 20, family=SERIF)
    rule(ax, .055, .905, .945, .905)
    label(ax, .055, .854, "GetModuleFileNameW(NULL, …)", 11.4, family=MONO)
    arrow(ax, .085, .822, .085, .764)
    label(ax, .115, .793, "writes the host executable’s path", 10, MUTED)
    left, right = .055, .845
    def operand(top, bottom, title, values):
        ax.add_patch(Rectangle((left, bottom), right-left, top-bottom, facecolor=SOFT,
                               edgecolor=LINE, linewidth=.7))
        label(ax, left+.026, top-.031, title, 9.8, MUTED)
        for index, (s, size) in enumerate(values):
            label(ax, left+.026, top-.083-index*.057, s, size, family=MONO)
        middle = (top+bottom)/2
        rule(ax, right, middle, .9, middle, color=RED, width=1.05)
        return middle

    begin = operand(.759, .635, "1  Source buffer", [("[ebp − 0x478]", 12)])
    directory, name = record["target"]["destination"].rsplit("\\", 1)
    operand(.611, .418, "2  Destination path", [(directory+"\\",11.2),(name,12.8)])
    end = operand(.395, .27, "3  Fail if destination exists", [("TRUE  (1)", 11.4)])
    rule(ax, .9, begin, .9, end, color=RED, width=1.05)
    arrow(ax, .9, end, .9, .209)

    ax.add_patch(Rectangle((.055,.09), .89,.119, facecolor=INK, edgecolor="none"))
    label(ax, .082, .168, f'{site["instruction_rva"]}   ff d6   call esi', 12.0,
          PAPER, family=MONO, weight="bold")
    label(ax, .082, .115, "esi  →  KERNEL32!CopyFileW", 10.5, PAPER, family=MONO)
    label(ax, .055, .043, "Arguments in API order. Address is an RVA.", 9.2, MUTED)
    return fig


def sizes(record, small=False):
    fig, ax = canvas(4.0 if small else 7.25, 3.35 if small else 2.8)
    label(ax, .055, .913, "B", 12, RED, weight="bold")
    label(ax, .12, .913, "Files pictured in Explorer", 14.5 if small else 19, family=SERIF)
    rule(ax, .055, .839, .945, .839)
    comparison = record["comparison"]
    values = [int(comparison[key].split()[0].replace(",", "")) for key in
              ("host_size_displayed", "destination_size_displayed")]
    for y, name, v, color in zip((.695, .397), ("Project Proposal", "MediumInstStart"),
                                  values, (INK, RED)):
        label(ax, .055, y, name, 11.2, family=MONO)
        label(ax, .945, y, f"{v:,} KB", 11.2, color, family=MONO, ha="right")
        ax.add_patch(Rectangle((.055, y-.137), .89, .073, facecolor=SOFT, edgecolor="none"))
        ax.add_patch(Rectangle((.055, y-.137), .89*v/max(values), .073,
                               facecolor=color, edgecolor="none"))
    label(ax, .055, .101, "Source: Acronis Figures 2 and 10.", 10, MUTED)
    return fig


def social_card(record):
    fig, ax = canvas(8, 4.2)
    label(ax, .06, .88, "FAULTLINE", 13, RED, family=MONO, weight="bold")
    label(ax, .94, .88, "Campaign I", 12, MUTED, ha="right")
    rule(ax, .06, .81, .94, .81)
    label(ax, .06, .68, "Inside SHARDLOADER’s", 28, family=SERIF)
    label(ax, .06, .53, "CopyFileW call", 28, family=SERIF)
    ax.add_patch(Rectangle((.06, .18), .88, .205, facecolor=INK, edgecolor="none"))
    site = record["copy_site"]
    label(ax, .085, .28, f'RVA {site["instruction_rva"]}    ff d6    call esi', 16, PAPER, family=MONO)
    label(ax, .06, .10, record["target"]["destination"], 13, family=MONO)
    fig.savefig(HERE/"disk-record.png", dpi=150)
    plt.close(fig)


def main():
    record = json.loads((HERE/"case-record.json").read_text(encoding="utf8"))
    social_card(record)
    with PdfPages(HERE/"copy-figures.pdf", metadata={"Title":"SHARDLOADER file-copy evidence",
                  "CreationDate":None, "ModDate":None}) as pdf:
        for draw, name in ((flow, "copy-flow"), (sizes, "file-sizes")):
            for compact in (False, True):
                fig = draw(record, compact)
                fig.savefig(HERE/f"{name}{'-compact' if compact else ''}.png", dpi=180)
                if not compact:
                    pdf.savefig(fig)
                plt.close(fig)


if __name__ == "__main__":
    main()
