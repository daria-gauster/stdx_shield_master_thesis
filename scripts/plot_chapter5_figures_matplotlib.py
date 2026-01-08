#!/usr/bin/env python3


from __future__ import annotations

import argparse
import os
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _parse_float(value: str) -> float:
    v = value.strip()
    v = v.replace("%", "")
    v = v.replace("µs", "")
    v = v.replace("ms", "")
    v = v.replace("**", "")
    v = v.replace(",", "")
    return float(v)


_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(B|K|KB|KIB|M|MB|MIB)\s*$", re.IGNORECASE)


def _size_to_bytes(size_str: str) -> int:
    """Convert sizes like '64 B', '1 KiB', '4 MiB' to bytes."""
    s = size_str.strip()
    m = _SIZE_RE.match(s)
    if not m:
        raise ValueError(f"Unrecognized size: {size_str!r}")
    number = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "b":
        return int(number)
    if unit in ("k", "kb", "kib"):
        return int(number * 1024)
    if unit in ("m", "mb", "mib"):
        return int(number * 1024 * 1024)
    raise ValueError(f"Unsupported unit in size: {size_str!r}")


def _size_label(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{int(size_bytes / 1024)} KiB"
    return f"{int(size_bytes / (1024 * 1024))} MiB"


@dataclass(frozen=True)
class MarkdownTable:
    headers: List[str]
    rows: List[List[str]]

    def as_dict_rows(self) -> List[Dict[str, str]]:
        result: List[Dict[str, str]] = []
        for row in self.rows:
            if len(row) != len(self.headers):
                raise ValueError(f"Row has {len(row)} cells, expected {len(self.headers)}: {row}")
            result.append(dict(zip(self.headers, row)))
        return result


_TABLE_TITLE_RE = re.compile(r"^\*\*Table\s+(?P<num>\d+\.\d+)\s*:\s*(?P<title>[^*]+)\*\*\s*$", re.MULTILINE)


def extract_markdown_table(markdown: str, table_number: str) -> MarkdownTable:
    """Extract a GitHub-flavored markdown table following a '**Table X.Y: ...**' title."""

    # Find the title line.
    for m in _TABLE_TITLE_RE.finditer(markdown):
        if m.group("num") == table_number:
            start = m.end()
            break
    else:
        raise ValueError(f"Table {table_number} title not found")

    # Find the first table line after the title.
    after = markdown[start:]
    lines = after.splitlines()

    table_lines: List[str] = []
    in_table = False
    for line in lines:
        if not in_table:
            if line.strip().startswith("|") and "|" in line.strip()[1:]:
                in_table = True
                table_lines.append(line)
            continue

        # In table: keep collecting until a blank line or non-table line.
        if not line.strip() or not line.strip().startswith("|"):
            break
        table_lines.append(line)

    if len(table_lines) < 2:
        raise ValueError(f"Table {table_number} appears empty or malformed")

    header_cells = [c.strip() for c in table_lines[0].strip().strip("|").split("|")]

    # Skip the separator line (--- etc.).
    data_lines = table_lines[2:] if re.search(r"-+", table_lines[1]) else table_lines[1:]

    rows: List[List[str]] = []
    for line in data_lines:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        # Normalize whitespace-only to empty.
        cells = [c if c else "" for c in cells]
        rows.append(cells)

    return MarkdownTable(headers=header_cells, rows=rows)


def _ensure_out_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def _save_figure(fig, out_dir: str, base_name: str) -> None:
    png_path = os.path.join(out_dir, base_name + ".png")
    pdf_path = os.path.join(out_dir, base_name + ".pdf")

    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    fig.savefig(pdf_path, bbox_inches="tight")


def _mpl_setup():
    import matplotlib as mpl

    # Keep style conservative and thesis-friendly.
    mpl.rcParams.update(
        {
            "figure.figsize": (7.0, 4.2),
            "figure.dpi": 120,
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.labelsize": 10,
            "legend.fontsize": 9,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "grid.linestyle": "-",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "savefig.transparent": False,
        }
    )


def plot_figure_5_1(md: str, out_dir: str) -> None:
    import matplotlib.pyplot as plt

    table = extract_markdown_table(md, "5.3")
    rows = table.as_dict_rows()

    sizes_label = [r["Payload Size"] for r in rows]
    sizes_bytes = [_size_to_bytes(s) for s in sizes_label]

    enclave = [_parse_float(r["Enclave (GB/s)"]) for r in rows]
    native = [_parse_float(r["Native (GB/s)"]) for r in rows]

    # The report text states ChaCha20-Poly1305 achieves 620 MB/s (0.62 GB/s).
    chacha = [0.62 for _ in rows]

    # Use a categorical x-axis for clear tick labels.
    x = list(range(len(sizes_bytes)))
    tick_labels = [_size_label(b) for b in sizes_bytes]

    fig, ax = plt.subplots()
    ax.plot(x, enclave, marker="o", linewidth=2.0, label="AES-256-GCM (SGX enclave)")
    ax.plot(x, native, marker="o", linewidth=2.0, label="AES-256-GCM (native)")
    ax.plot(x, chacha, marker="^", linewidth=2.0, label="ChaCha20-Poly1305 (SGX enclave)")

    ax.set_title("AES-256-GCM Encryption Throughput vs Payload Size")
    ax.set_xlabel("Payload size")
    ax.set_ylabel("Throughput (GB/s)")
    ax.set_xticks(x)
    ax.set_xticklabels(tick_labels)
    ax.set_ylim(bottom=0)
    ax.legend(loc="lower right")

    # Mark peak enclave throughput.
    peak_idx = max(range(len(enclave)), key=lambda i: enclave[i])
    ax.annotate(
        f"Peak: {enclave[peak_idx]:.1f} GB/s",
        xy=(peak_idx, enclave[peak_idx]),
        xytext=(peak_idx, enclave[peak_idx] + 0.8),
        arrowprops={"arrowstyle": "->", "lw": 0.8},
        ha="center",
    )

    _save_figure(fig, out_dir, "figure_5_1_aes_gcm_throughput_mpl")
    plt.close(fig)


def plot_figure_5_2(md: str, out_dir: str) -> None:
    import matplotlib.pyplot as plt

    table = extract_markdown_table(md, "5.6")
    rows = table.as_dict_rows()

    sizes_label = [r["Message Size"] for r in rows]
    sizes_bytes = [_size_to_bytes(s) for s in sizes_label]

    unprot = [_parse_float(r["Unprotected (GB/s)"]) for r in rows]
    prot = [_parse_float(r["Protected (GB/s)"]) for r in rows]

    x = list(range(len(sizes_bytes)))
    tick_labels = [_size_label(b) for b in sizes_bytes]

    fig, ax = plt.subplots()
    ax.plot(x, unprot, marker="^", linewidth=2.0, label="Unprotected pipe")
    ax.plot(x, prot, marker="o", linewidth=2.0, label="StdX Shield protected")

    ax.set_title("Write Path Throughput Comparison")
    ax.set_xlabel("Message size")
    ax.set_ylabel("Throughput (GB/s)")
    ax.set_xticks(x)
    ax.set_xticklabels(tick_labels)
    ax.set_ylim(bottom=0)
    ax.legend(loc="lower right")

    _save_figure(fig, out_dir, "figure_5_2_write_throughput_mpl")
    plt.close(fig)


def plot_figure_5_3(md: str, out_dir: str) -> None:
    import matplotlib.pyplot as plt

    table = extract_markdown_table(md, "5.7")
    rows = table.as_dict_rows()

    sizes_label = [r["Message Size"] for r in rows]
    sizes_bytes = [_size_to_bytes(s) for s in sizes_label]

    unprot = [_parse_float(r["Unprotected (GB/s)"]) for r in rows]
    buffered = [_parse_float(r["Buffered (GB/s)"]) for r in rows]
    unbuffered = [_parse_float(r["Unbuffered (GB/s)"]) for r in rows]

    x = list(range(len(sizes_bytes)))
    tick_labels = [_size_label(b) for b in sizes_bytes]

    fig, ax = plt.subplots()
    ax.plot(x, unprot, marker="^", linewidth=2.0, label="Unprotected pipe")
    ax.plot(x, buffered, marker="o", linewidth=2.0, label="Protected (4 KiB buffer)")
    ax.plot(x, unbuffered, marker="o", linewidth=2.0, linestyle="--", label="Protected (no buffer)")

    ax.set_title("Read Path Throughput with Buffering")
    ax.set_xlabel("Message size")
    ax.set_ylabel("Throughput (GB/s)")
    ax.set_xticks(x)
    ax.set_xticklabels(tick_labels)
    ax.set_ylim(bottom=0)
    ax.legend(loc="lower right")

    _save_figure(fig, out_dir, "figure_5_3_read_throughput_mpl")
    plt.close(fig)


def plot_figure_5_4(md: str, out_dir: str) -> None:
    import matplotlib.pyplot as plt

    table = extract_markdown_table(md, "5.9")
    rows = table.as_dict_rows()

    # Keep only component rows (exclude totals).
    component_rows = [r for r in rows if not r["Component"].lower().startswith("**total")]

    # Some markdown tables include bold totals; we also explicitly ignore the unprotected total row.
    filtered: List[Dict[str, str]] = []
    for r in component_rows:
        component = r["Component"].replace("**", "").strip()
        if component.lower().startswith("total"):
            continue
        filtered.append({**r, "Component": component})

    components = [r["Component"] for r in filtered]
    latencies = [_parse_float(r["Latency (µs)"]) for r in filtered]

    protected_total = 0.0
    unprotected_total = 0.0
    for r in rows:
        comp = r["Component"].replace("**", "").strip().lower()
        if "total (protected)" in comp:
            protected_total = _parse_float(r["Latency (µs)"])
        if "total (unprotected)" in comp:
            unprotected_total = _parse_float(r["Latency (µs)"])

    fig, ax = plt.subplots(figsize=(7.0, 4.0))

    # Stacked bar for protected breakdown.
    bottom = 0.0
    colors = [
        "#4C78A8",
        "#F58518",
        "#54A24B",
        "#E45756",
        "#72B7B2",
    ]

    for idx, (label, val) in enumerate(zip(components, latencies)):
        ax.bar([0], [val], bottom=bottom, label=label, color=colors[idx % len(colors)])
        bottom += val

    # Side-by-side bar for unprotected total.
    if unprotected_total > 0:
        ax.bar([1], [unprotected_total], color="#BAB0AC", label="Unprotected total")

    ax.set_title("Write Latency Breakdown (1 KiB message)")
    ax.set_ylabel("Latency (µs)")
    ax.set_xticks([0, 1])
    ax.set_xticklabels(["Protected (breakdown)", "Unprotected"])
    ax.set_ylim(bottom=0)

    # Annotate totals.
    if protected_total > 0:
        ax.text(0, bottom + 0.15, f"Total: {protected_total:.1f} µs", ha="center", va="bottom")
    if unprotected_total > 0:
        ax.text(1, unprotected_total + 0.15, f"Total: {unprotected_total:.1f} µs", ha="center", va="bottom")

    # Put legend outside to avoid crowding.
    ax.legend(loc="center left", bbox_to_anchor=(1.02, 0.5), borderaxespad=0.0)

    _save_figure(fig, out_dir, "figure_5_4_write_latency_breakdown_mpl")
    plt.close(fig)


def plot_figure_5_5(md: str, out_dir: str) -> None:
    import matplotlib.pyplot as plt

    table = extract_markdown_table(md, "5.13")
    rows = table.as_dict_rows()

    fds = [int(_parse_float(r["Protected FDs"])) for r in rows]
    lookup_us = [_parse_float(r["Lookup Time (µs)"]) for r in rows]

    fig, ax = plt.subplots()
    ax.plot(fds, lookup_us, marker="o", linewidth=2.0, label="Lookup latency")

    ax.set_title("FD Registry Lookup Time vs Protected FD Count")
    ax.set_xlabel("Protected FD count")
    ax.set_ylabel("Lookup time (µs)")
    ax.set_ylim(bottom=0)
    ax.set_xticks(fds)

    _save_figure(fig, out_dir, "figure_5_5_fd_registry_lookup_mpl")
    plt.close(fig)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Plot Chapter 5 figures from existing markdown tables (no evaluation run).")
    parser.add_argument(
        "--input",
        default="/opt/intel/sgxsdk/thesis_chapters/chapter_5_evaluation/chapter_5_evaluation.md",
        help="Path to chapter_5_evaluation.md",
    )
    parser.add_argument(
        "--output-dir",
        default="/opt/intel/sgxsdk/thesis_chapters/chapter_5_evaluation/figures_matplotlib",
        help="Directory to write PNG/PDF figures to.",
    )
    args = parser.parse_args(argv)

    md = _read_text(args.input)
    _ensure_out_dir(args.output_dir)

    _mpl_setup()

    plot_figure_5_1(md, args.output_dir)
    plot_figure_5_2(md, args.output_dir)
    plot_figure_5_3(md, args.output_dir)
    plot_figure_5_4(md, args.output_dir)
    plot_figure_5_5(md, args.output_dir)

    print(f"Wrote matplotlib figures to: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
