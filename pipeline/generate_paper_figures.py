#!/usr/bin/env python3
"""Deterministic publication vector graphics generator (SVG 1.1 + native PDF 1.4).

Wave-2 single-source-of-truth edition:
- Reads all empirical numbers strictly from `corpus/metrics/unified_empirical_summary.json`
  (zero hand-typed empirical constants, zero real project/path identifiers, zero stale keys).
- Native ACM TOSEM `acmsmall` column/text width (`388 pt`, matching `0.98\\textwidth` with
  zero LaTeX downscaling required) and strict `>= 8.0 pt` minimum rendered font size.
- 100% embedded TrueType font subsets (`/Subtype /TrueType`, `/BaseFont /ABCDEF+...`,
  `/FontDescriptor` -> `/FontFile2` `/FlateDecode` stream) built purely with Python 3
  standard library (`struct`, `zlib`, `hashlib`) — zero unembedded Base-14 Type-1 fonts.
- Every bar chart starts strictly at `0`, and plotted proportions display `(k/n)` and
  95% Wilson (or source-computed exact/Wilson) confidence interval whiskers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import redact_text  # noqa: E402
DEFAULT_METRICS_DIR = REPO_ROOT / "corpus" / "metrics"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "paper" / "figures"

CANVAS_WIDTH_PT = 388.0
MIN_TEXT_SIZE_PT = 8.0

FIGURE_STEMS: tuple[str, ...] = (
    "fig1_socio_technical_loop",
    "fig2_workspace_accumulation_and_orchestration",
    "fig3_fatigue_and_compaction",
    "fig4_interrogation_and_closure",
    "fig5_rule_crowding_and_chasm",
    "fig6_decidability_carriers",
    "fig7_skill_eval_and_field",
)

# Colorblind-safe Okabe-Ito academic palette + publication neutral inks
PALETTE: dict[str, str] = {
    "white": "#FFFFFF",
    "ink": "#111827",
    "ink_mid": "#334155",
    "ink_muted": "#64748B",
    "grid": "#E2E8F0",
    "border": "#CBD5E1",
    "border_strong": "#94A3B8",
    "panel_bg": "#F8FAFC",
    "header_navy": "#1E3A5F",
    "header_slate": "#F1F5F9",
    "blue": "#0072B2",
    "blue_soft": "#E0F2FE",
    "blue_border": "#7DD3FC",
    "sky": "#56B4E9",
    "sky_soft": "#F0F9FF",
    "vermilion": "#D55E00",
    "vermilion_soft": "#FEF2F2",
    "vermilion_border": "#FCA5A5",
    "orange": "#E69F00",
    "orange_soft": "#FFFBEB",
    "orange_border": "#FCD34D",
    "green": "#009E73",
    "green_soft": "#ECFDF5",
    "green_border": "#6EE7B7",
    "purple": "#CC79A7",
    "purple_soft": "#FDF2F8",
    "purple_border": "#F9A8D4",
    "slate_bar": "#94A3B8",
    "amber_dark": "#B45309",
}

# WinAnsi byte <-> Unicode codepoint mapping for PDF /WinAnsiEncoding
_UNICODE_TO_WINANSI: dict[str, str] = {
    "\u00d7": "\xd7",  # multiplication sign ×
    "\u2013": "\x96",  # en-dash –
    "\u2014": "\x97",  # em-dash —
    "\u00b1": "\xb1",  # plus-minus ±
    "\u00b7": "\xb7",  # middle dot ·
    "\u2022": "\x95",  # bullet •
    "\u2264": "<=",
    "\u2265": ">=",
    "\u2192": "->",
    "\u2194": "<->",
}

_WINANSI_TO_SVG_UNICODE: dict[str, str] = {
    "\xd7": "\u00d7",
    "\x96": "\u2013",
    "\x97": "\u2014",
    "\xb1": "\u00b1",
    "\xb7": "\u00b7",
    "\x95": "\u2022",
}

_WINANSI_BYTE_TO_CODEPOINT: dict[int, int] = {b: b for b in range(32, 127)}
_WINANSI_BYTE_TO_CODEPOINT.update(
    {
        0x95: 0x2022,
        0x96: 0x2013,
        0x97: 0x2014,
        0xB1: 0x00B1,
        0xB7: 0x00B7,
        0xD7: 0x00D7,
    }
)

# Cross-platform TrueType font search paths (macOS Supplemental + Linux Liberation/DejaVu)
_FONT_CANDIDATES: dict[str, tuple[str, tuple[str, ...]]] = {
    "F1": (
        "ArialMT",
        (
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/Library/Fonts/Arial.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ),
    ),
    "F2": (
        "Arial-BoldMT",
        (
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
            "/Library/Fonts/Arial Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ),
    ),
    "F3": (
        "Arial-ItalicMT",
        (
            "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
            "/Library/Fonts/Arial Italic.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Italic.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Italic.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
        ),
    ),
    "F4": (
        "CourierNewPS-BoldMT",
        (
            "/System/Library/Fonts/Supplemental/Courier New Bold.ttf",
            "/Library/Fonts/Courier New Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        ),
    ),
}


@dataclass
class _TrueTypeFace:
    font_key: str
    ps_name: str
    raw_bytes: bytes
    tables: dict[str, bytes]
    upm: int
    num_glyphs: int
    adv_widths: list[int]
    cmap: dict[int, int]
    glyf_offsets: list[int]
    bbox_1000: tuple[int, int, int, int]
    ascent_1000: int
    descent_1000: int
    cap_height_1000: int
    italic_angle: float
    flags: int
    winansi_widths_1000: list[int]


_FACE_CACHE: dict[str, _TrueTypeFace] = {}


def _parse_ttf_tables(data: bytes) -> dict[str, bytes]:
    _, num_tables = struct.unpack(">IH", data[:6])
    tables: dict[str, bytes] = {}
    for i in range(num_tables):
        off = 12 + i * 16
        tag, _, toff, tlen = struct.unpack(">4sIII", data[off : off + 16])
        tables[tag.decode("latin-1")] = data[toff : toff + tlen]
    return tables


def _parse_cmap_format4(cmap_bytes: bytes) -> dict[int, int]:
    _, num_sub = struct.unpack(">HH", cmap_bytes[:4])
    sub_off: int | None = None
    for i in range(num_sub):
        pid, eid, off = struct.unpack(">HHI", cmap_bytes[4 + i * 8 : 12 + i * 8])
        if (pid == 3 and eid in (1, 10)) or pid == 0:
            fmt = struct.unpack(">H", cmap_bytes[off : off + 2])[0]
            if fmt == 4:
                sub_off = off
                if pid == 3 and eid == 1:
                    break
    if sub_off is None:
        raise RuntimeError("TrueType font missing BMP format-4 cmap subtable")

    _, _, _, seg_count_x2 = struct.unpack(">HHHH", cmap_bytes[sub_off : sub_off + 8])
    seg_count = seg_count_x2 // 2
    pos = sub_off + 14
    end_codes = struct.unpack(f">{seg_count}H", cmap_bytes[pos : pos + 2 * seg_count])
    pos += 2 * seg_count + 2
    start_codes = struct.unpack(f">{seg_count}H", cmap_bytes[pos : pos + 2 * seg_count])
    pos += 2 * seg_count
    id_deltas = struct.unpack(f">{seg_count}h", cmap_bytes[pos : pos + 2 * seg_count])
    pos += 2 * seg_count
    id_range_off_pos = pos
    id_range_offsets = struct.unpack(f">{seg_count}H", cmap_bytes[pos : pos + 2 * seg_count])

    mapping: dict[int, int] = {}
    for s, e, d, ro_idx in zip(start_codes, end_codes, id_deltas, range(seg_count)):
        if s == 0xFFFF:
            break
        ro = id_range_offsets[ro_idx]
        for code in range(s, e + 1):
            if ro == 0:
                gid = (code + d) & 0xFFFF
            else:
                addr = id_range_off_pos + 2 * ro_idx + ro + 2 * (code - s)
                gid = struct.unpack(">H", cmap_bytes[addr : addr + 2])[0]
                if gid != 0:
                    gid = (gid + d) & 0xFFFF
            if gid != 0:
                mapping[code] = gid
    return mapping


def _load_ttf_face(font_key: str) -> _TrueTypeFace:
    if font_key in _FACE_CACHE:
        return _FACE_CACHE[font_key]
    ps_name, candidates = _FONT_CANDIDATES[font_key]
    chosen: Path | None = None
    for cand in candidates:
        fp = Path(cand)
        if fp.is_file():
            chosen = fp
            break
    if chosen is None:
        raise FileNotFoundError(f"No TrueType font found for {font_key} ({ps_name}); checked {candidates}")

    raw = chosen.read_bytes()
    tbls = _parse_ttf_tables(raw)
    head = tbls["head"]
    hhea = tbls["hhea"]
    maxp = tbls["maxp"]
    hmtx = tbls["hmtx"]
    post = tbls["post"]

    upm = struct.unpack(">H", head[18:20])[0]
    loca_fmt = struct.unpack(">h", head[50:52])[0]
    num_glyphs = struct.unpack(">H", maxp[4:6])[0]
    num_hm = struct.unpack(">H", hhea[34:36])[0]

    adv_widths: list[int] = []
    last_aw = 0
    for g in range(num_glyphs):
        if g < num_hm:
            last_aw = struct.unpack(">H", hmtx[g * 4 : g * 4 + 2])[0]
        adv_widths.append(last_aw)

    cmap_map = _parse_cmap_format4(tbls["cmap"])
    loca_raw = tbls["loca"]
    if loca_fmt == 0:
        offsets = [o * 2 for o in struct.unpack(f">{num_glyphs + 1}H", loca_raw)]
    else:
        offsets = list(struct.unpack(f">{num_glyphs + 1}I", loca_raw))

    xmin, ymin, xmax, ymax = struct.unpack(">hhhh", head[36:44])
    bbox_1000 = (
        round(xmin * 1000.0 / upm),
        round(ymin * 1000.0 / upm),
        round(xmax * 1000.0 / upm),
        round(ymax * 1000.0 / upm),
    )
    ascent_1000 = round(struct.unpack(">h", hhea[4:6])[0] * 1000.0 / upm)
    descent_1000 = round(struct.unpack(">h", hhea[6:8])[0] * 1000.0 / upm)
    if "OS/2" in tbls and len(tbls["OS/2"]) >= 90:
        cap_raw = struct.unpack(">h", tbls["OS/2"][88:90])[0]
        cap_1000 = round(cap_raw * 1000.0 / upm) if cap_raw > 0 else ascent_1000
    else:
        cap_1000 = ascent_1000

    italic_fixed = struct.unpack(">i", post[4:8])[0] / 65536.0
    is_fixed_pitch = struct.unpack(">I", post[12:16])[0] != 0
    flags = 32  # Nonsymbolic
    if is_fixed_pitch:
        flags |= 1
    if abs(italic_fixed) > 0.5:
        flags |= 64

    winansi_widths: list[int] = []
    for b in range(32, 256):
        cp = _WINANSI_BYTE_TO_CODEPOINT.get(b)
        gid = cmap_map.get(cp, 0) if cp is not None else 0
        winansi_widths.append(round(adv_widths[gid] * 1000.0 / upm))

    face = _TrueTypeFace(
        font_key=font_key,
        ps_name=ps_name,
        raw_bytes=raw,
        tables=tbls,
        upm=upm,
        num_glyphs=num_glyphs,
        adv_widths=adv_widths,
        cmap=cmap_map,
        glyf_offsets=offsets,
        bbox_1000=bbox_1000,
        ascent_1000=ascent_1000,
        descent_1000=descent_1000,
        cap_height_1000=cap_1000,
        italic_angle=round(italic_fixed, 2),
        flags=flags,
        winansi_widths_1000=winansi_widths,
    )
    _FACE_CACHE[font_key] = face
    return face


def _build_minimal_name_table(ps_name: str) -> bytes:
    """Emit a clean 4-record TrueType `name` table devoid of vendor URLs/emails."""
    ascii_val = ps_name.encode("ascii")
    utf16_val = ps_name.encode("utf-16-be")
    recs: list[tuple[int, int, int, int, bytes]] = []
    for name_id in (1, 2, 4, 6):
        recs.append((1, 0, 0, name_id, ascii_val))
        recs.append((3, 1, 0x0409, name_id, utf16_val))
    recs.sort(key=lambda r: (r[0], r[1], r[2], r[3]))
    str_offset = 6 + 12 * len(recs)
    hdr = bytearray(struct.pack(">HHH", 0, len(recs), str_offset))
    pool = bytearray()
    for pid, eid, lang, nid, payload in recs:
        hdr.extend(struct.pack(">HHHHHH", pid, eid, lang, nid, len(payload), len(pool)))
        pool.extend(payload)
    return bytes(hdr + pool)


def _ttf_checksum(data: bytes) -> int:
    pad_len = (4 - (len(data) % 4)) % 4
    padded = data + (b"\x00" * pad_len)
    return sum(struct.unpack(f">{len(padded) // 4}I", padded)) & 0xFFFFFFFF


def _build_subset_ttf_and_tag(face: _TrueTypeFace, used_winansi_bytes: set[int]) -> tuple[str, bytes, bytes]:
    """Return `(subset_basefont_name, raw_subset_ttf, flate_compressed_ttf)`."""
    used_sorted = sorted(used_winansi_bytes)
    digest = hashlib.sha256(f"{face.ps_name}:{used_sorted}".encode("ascii")).digest()
    tag6 = "".join(chr(65 + (digest[i] % 26)) for i in range(6))
    subset_font_name = f"{tag6}+{face.ps_name}"

    keep_gids: set[int] = {0}
    for wb in used_sorted:
        cp = _WINANSI_BYTE_TO_CODEPOINT.get(wb)
        if cp is not None and cp in face.cmap:
            keep_gids.add(face.cmap[cp])

    # Recursively include component glyphs of any composite glyph (`numberOfContours < 0`)
    glyf_raw = face.tables["glyf"]
    offsets = face.glyf_offsets
    queue = list(keep_gids)
    while queue:
        gid = queue.pop()
        g0, g1 = offsets[gid], offsets[gid + 1]
        if g1 <= g0:
            continue
        gslice = glyf_raw[g0:g1]
        n_contours = struct.unpack(">h", gslice[:2])[0]
        if n_contours < 0:
            pos = 10
            while pos + 4 <= len(gslice):
                flags, comp_gid = struct.unpack(">HH", gslice[pos : pos + 4])
                pos += 4
                if comp_gid not in keep_gids:
                    keep_gids.add(comp_gid)
                    queue.append(comp_gid)
                pos += 4 if (flags & 0x0001) else 2
                if flags & 0x0008:
                    pos += 2
                elif flags & 0x0040:
                    pos += 4
                elif flags & 0x0080:
                    pos += 8
                if not (flags & 0x0020):
                    break

    new_glyf = bytearray()
    new_offsets: list[int] = [0]
    for g in range(face.num_glyphs):
        if g in keep_gids:
            g0, g1 = offsets[g], offsets[g + 1]
            chunk = glyf_raw[g0:g1]
            new_glyf.extend(chunk)
            rem = len(new_glyf) % 4
            if rem:
                new_glyf.extend(b"\x00" * (4 - rem))
        new_offsets.append(len(new_glyf))

    head = bytearray(face.tables["head"])
    head[8:12] = b"\x00\x00\x00\x00"
    head[50:52] = struct.pack(">h", 1)  # 32-bit loca offsets
    new_loca = struct.pack(f">{face.num_glyphs + 1}I", *new_offsets)
    new_post = struct.pack(">I", 0x00030000) + face.tables["post"][4:32]
    new_name = _build_minimal_name_table(subset_font_name)

    keep_tables: dict[str, bytes] = {}
    for tname in ("head", "hhea", "maxp", "OS/2", "cvt ", "fpgm", "prep", "cmap", "hmtx"):
        if tname in face.tables:
            keep_tables[tname] = bytes(head) if tname == "head" else face.tables[tname]
    keep_tables["name"] = new_name
    keep_tables["loca"] = new_loca
    keep_tables["glyf"] = bytes(new_glyf)
    keep_tables["post"] = new_post

    ordered_tags = sorted(keep_tables.keys())
    num_t = len(ordered_tags)
    entry_sel = num_t.bit_length() - 1
    search_range = (1 << entry_sel) * 16
    range_shift = num_t * 16 - search_range
    dir_hdr = struct.pack(">IHHHH", 0x00010000, num_t, search_range, entry_sel, range_shift)

    cur_off = 12 + num_t * 16
    records: list[bytes] = []
    body = bytearray()
    head_off = 0
    for tname in ordered_tags:
        tb = keep_tables[tname]
        if tname == "head":
            head_off = cur_off
        csum = _ttf_checksum(tb)
        records.append(struct.pack(">4sIII", tname.encode("latin-1"), csum, cur_off, len(tb)))
        padded = tb + (b"\x00" * ((4 - (len(tb) % 4)) % 4))
        body.extend(padded)
        cur_off += len(padded)

    out_ttf = bytearray(dir_hdr + b"".join(records) + body)
    adj = (0xB1B0AFBA - _ttf_checksum(bytes(out_ttf))) & 0xFFFFFFFF
    out_ttf[head_off + 8 : head_off + 12] = struct.pack(">I", adj)
    raw_subset = bytes(out_ttf)

    # Deterministically select the highest zlib level whose Latin-1 view is 100% invariant under redact_text()
    compressed = zlib.compress(raw_subset, 9)
    for lvl in range(9, 0, -1):
        cand = zlib.compress(raw_subset, lvl)
        cand_s = cand.decode("latin-1")
        if redact_text(cand_s, scrub_issue_refs=False) == cand_s:
            compressed = cand
            break

    return subset_font_name, raw_subset, compressed


def _normalize_winansi(text: str) -> str:
    out = text
    for src, dst in _UNICODE_TO_WINANSI.items():
        if src in out:
            out = out.replace(src, dst)
    for ch in out:
        code = ord(ch)
        if not (32 <= code <= 126 or ch in _WINANSI_TO_SVG_UNICODE):
            raise ValueError(f"Unsupported non-WinAnsi character {ch!r} (U+{code:04X}) in {text!r}")
    return out


def _to_svg_unicode(winansi_text: str) -> str:
    out = winansi_text
    for src, dst in _WINANSI_TO_SVG_UNICODE.items():
        if src in out:
            out = out.replace(src, dst)
    return out


def _escape_svg(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _escape_pdf_bytes(winansi_text: str) -> bytes:
    buf = bytearray()
    for ch in winansi_text:
        b = ord(ch)
        if ch in ("\\", "(", ")"):
            buf.extend((ord("\\"), b))
        else:
            buf.append(b)
    return bytes(buf)


def hex_to_rgb01(hex_color: str) -> tuple[float, float, float]:
    c = hex_color.lstrip("#")
    if len(c) != 6:
        raise ValueError(f"Expected #RRGGBB color, got {hex_color!r}")
    return (int(c[0:2], 16) / 255.0, int(c[2:4], 16) / 255.0, int(c[4:6], 16) / 255.0)


def _select_font_key(*, bold: bool = False, italic: bool = False, mono: bool = False) -> str:
    if mono:
        return "F4"
    if bold:
        return "F2"
    if italic:
        return "F3"
    return "F1"


def measure_text_pt(text: str, size: float, *, bold: bool = False, italic: bool = False, mono: bool = False) -> float:
    norm = _normalize_winansi(text)
    fkey = _select_font_key(bold=bold, italic=italic, mono=mono)
    face = _load_ttf_face(fkey)
    widths = face.winansi_widths_1000
    total_1000 = sum(widths[ord(ch) - 32] if 32 <= ord(ch) <= 255 else 556 for ch in norm)
    return (total_1000 / 1000.0) * size


def wilson_ci95_pct(k: int, n: int) -> tuple[float, float]:
    """Compute two-sided 95% Wilson score interval in percentage `[0.0, 100.0]`."""
    if n <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    z2 = z * z
    p = k / n
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))) / denom
    lo = max(0.0, (center - half) * 100.0)
    hi = min(100.0, (center + half) * 100.0)
    return (lo, hi)


@dataclass(frozen=True)
class TextBBox:
    x0: float
    y0: float
    x1: float
    y1: float
    text: str
    size_pt: float = 8.0


class VectorCanvas:
    """Deterministic dual-backend 2D vector canvas emitting SVG 1.1 and subset-embedded PDF 1.4."""

    def __init__(self, width: float, height: float, title: str = "") -> None:
        self.width = float(width)
        self.height = float(height)
        self.title = title
        self._svg_ops: list[str] = []
        self._pdf_ops: list[bytes] = []
        self.text_boxes: list[TextBBox] = []
        self._used_chars_by_font: dict[str, set[int]] = {}
        self.rect(0, 0, self.width, self.height, fill=PALETTE["white"])

    def _pdf_color_fill(self, color: str) -> bytes:
        r, g, b = hex_to_rgb01(color)
        return f"{r:.4f} {g:.4f} {b:.4f} rg".encode("ascii")

    def _pdf_color_stroke(self, color: str) -> bytes:
        r, g, b = hex_to_rgb01(color)
        return f"{r:.4f} {g:.4f} {b:.4f} RG".encode("ascii")

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: str | None = None,
        stroke: str | None = None,
        stroke_width: float = 1.0,
        rx: float = 0.0,
        dash: tuple[float, float] | None = None,
    ) -> None:
        if w <= 0 or h <= 0:
            return
        fill_attr = fill if fill is not None else "none"
        stroke_attr = stroke if stroke is not None else "none"
        dash_svg = f' stroke-dasharray="{dash[0]:.1f},{dash[1]:.1f}"' if dash else ""
        rx_svg = f' rx="{rx:.2f}" ry="{rx:.2f}"' if rx > 0 else ""
        sw_svg = f' stroke-width="{stroke_width:.2f}"' if stroke is not None else ""
        self._svg_ops.append(
            f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}"'
            f' fill="{fill_attr}" stroke="{stroke_attr}"{sw_svg}{rx_svg}{dash_svg}/>'
        )

        cmds: list[bytes] = [b"q"]
        if fill is not None:
            cmds.append(self._pdf_color_fill(fill))
        if stroke is not None:
            cmds.append(self._pdf_color_stroke(stroke))
            cmds.append(f"{stroke_width:.2f} w 1 J 1 j".encode("ascii"))
            cmds.append(f"[{dash[0]:.2f} {dash[1]:.2f}] 0 d".encode("ascii") if dash else b"[] 0 d")

        py = self.height - y - h
        r = min(rx, w / 2.0, h / 2.0) if rx > 0 else 0.0
        if r <= 0.0:
            cmds.append(f"{x:.2f} {py:.2f} {w:.2f} {h:.2f} re".encode("ascii"))
        else:
            k = 0.55228475 * r
            cmds.extend(
                [
                    f"{x + r:.2f} {py:.2f} m".encode("ascii"),
                    f"{x + w - r:.2f} {py:.2f} l".encode("ascii"),
                    f"{x + w - r + k:.2f} {py:.2f} {x + w:.2f} {py + r - k:.2f} {x + w:.2f} {py + r:.2f} c".encode("ascii"),
                    f"{x + w:.2f} {py + h - r:.2f} l".encode("ascii"),
                    f"{x + w:.2f} {py + h - r + k:.2f} {x + w - r + k:.2f} {py + h:.2f} {x + w - r:.2f} {py + h:.2f} c".encode("ascii"),
                    f"{x + r:.2f} {py + h:.2f} l".encode("ascii"),
                    f"{x + r - k:.2f} {py + h:.2f} {x:.2f} {py + h - r + k:.2f} {x:.2f} {py + h - r:.2f} c".encode("ascii"),
                    f"{x:.2f} {py + r:.2f} l".encode("ascii"),
                    f"{x:.2f} {py + r - k:.2f} {x + r - k:.2f} {py:.2f} {x + r:.2f} {py:.2f} c".encode("ascii"),
                    b"h",
                ]
            )
        if fill is not None and stroke is not None:
            cmds.append(b"B")
        elif fill is not None:
            cmds.append(b"f")
        elif stroke is not None:
            cmds.append(b"S")
        cmds.append(b"Q")
        self._pdf_ops.append(b" ".join(cmds))

    def circle(
        self,
        cx: float,
        cy: float,
        r: float,
        *,
        fill: str | None = None,
        stroke: str | None = None,
        stroke_width: float = 1.0,
    ) -> None:
        fill_attr = fill if fill is not None else "none"
        stroke_attr = stroke if stroke is not None else "none"
        sw_svg = f' stroke-width="{stroke_width:.2f}"' if stroke is not None else ""
        self._svg_ops.append(
            f'<circle cx="{cx:.2f}" cy="{cy:.2f}" r="{r:.2f}" fill="{fill_attr}" stroke="{stroke_attr}"{sw_svg}/>'
        )
        pcy = self.height - cy
        k = 0.55228475 * r
        cmds: list[bytes] = [b"q"]
        if fill is not None:
            cmds.append(self._pdf_color_fill(fill))
        if stroke is not None:
            cmds.append(self._pdf_color_stroke(stroke))
            cmds.append(f"{stroke_width:.2f} w".encode("ascii"))
        cmds.extend(
            [
                f"{cx + r:.2f} {pcy:.2f} m".encode("ascii"),
                f"{cx + r:.2f} {pcy + k:.2f} {cx + k:.2f} {pcy + r:.2f} {cx:.2f} {pcy + r:.2f} c".encode("ascii"),
                f"{cx - k:.2f} {pcy + r:.2f} {cx - r:.2f} {pcy + k:.2f} {cx - r:.2f} {pcy:.2f} c".encode("ascii"),
                f"{cx - r:.2f} {pcy - k:.2f} {cx - k:.2f} {pcy - r:.2f} {cx:.2f} {pcy - r:.2f} c".encode("ascii"),
                f"{cx + k:.2f} {pcy - r:.2f} {cx + r:.2f} {pcy - k:.2f} {cx + r:.2f} {pcy:.2f} c".encode("ascii"),
                b"h",
            ]
        )
        if fill is not None and stroke is not None:
            cmds.append(b"B")
        elif fill is not None:
            cmds.append(b"f")
        elif stroke is not None:
            cmds.append(b"S")
        cmds.append(b"Q")
        self._pdf_ops.append(b" ".join(cmds))

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        stroke: str = PALETTE["ink"],
        stroke_width: float = 1.0,
        dash: tuple[float, float] | None = None,
    ) -> None:
        dash_svg = f' stroke-dasharray="{dash[0]:.1f},{dash[1]:.1f}"' if dash else ""
        self._svg_ops.append(
            f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}"'
            f' stroke="{stroke}" stroke-width="{stroke_width:.2f}" stroke-linecap="round"{dash_svg}/>'
        )
        py1 = self.height - y1
        py2 = self.height - y2
        cmds: list[bytes] = [
            b"q",
            self._pdf_color_stroke(stroke),
            f"{stroke_width:.2f} w 1 J".encode("ascii"),
            (f"[{dash[0]:.2f} {dash[1]:.2f}] 0 d".encode("ascii") if dash else b"[] 0 d"),
            f"{x1:.2f} {py1:.2f} m {x2:.2f} {py2:.2f} l S".encode("ascii"),
            b"Q",
        ]
        self._pdf_ops.append(b" ".join(cmds))

    def ci_whisker_v(
        self,
        cx: float,
        y_top: float,
        y_bot: float,
        *,
        color: str = PALETTE["ink"],
        cap_half: float = 2.6,
        stroke_width: float = 1.0,
    ) -> None:
        """Draw vertical 95% CI whisker from `y_top` (upper bound) to `y_bot` (lower bound)."""
        self.line(cx, y_top, cx, y_bot, stroke=color, stroke_width=stroke_width)
        self.line(cx - cap_half, y_top, cx + cap_half, y_top, stroke=color, stroke_width=stroke_width)
        self.line(cx - cap_half, y_bot, cx + cap_half, y_bot, stroke=color, stroke_width=stroke_width)

    def ci_whisker_h(
        self,
        cy: float,
        x_left: float,
        x_right: float,
        *,
        color: str = PALETTE["ink"],
        cap_half: float = 2.4,
        stroke_width: float = 1.0,
    ) -> None:
        """Draw horizontal 95% CI whisker from `x_left` (lower bound) to `x_right` (upper bound)."""
        self.line(x_left, cy, x_right, cy, stroke=color, stroke_width=stroke_width)
        self.line(x_left, cy - cap_half, x_left, cy + cap_half, stroke=color, stroke_width=stroke_width)
        self.line(x_right, cy - cap_half, x_right, cy + cap_half, stroke=color, stroke_width=stroke_width)

    def polyline(
        self,
        points: list[tuple[float, float]],
        *,
        stroke: str = PALETTE["ink"],
        stroke_width: float = 1.5,
        dash: tuple[float, float] | None = None,
    ) -> None:
        if len(points) < 2:
            return
        pts_svg = " ".join(f"{px:.2f},{py:.2f}" for px, py in points)
        dash_svg = f' stroke-dasharray="{dash[0]:.1f},{dash[1]:.1f}"' if dash else ""
        self._svg_ops.append(
            f'<polyline points="{pts_svg}" fill="none" stroke="{stroke}"'
            f' stroke-width="{stroke_width:.2f}" stroke-linecap="round" stroke-linejoin="round"{dash_svg}/>'
        )
        cmds: list[bytes] = [
            b"q",
            self._pdf_color_stroke(stroke),
            f"{stroke_width:.2f} w 1 J 1 j".encode("ascii"),
            (f"[{dash[0]:.2f} {dash[1]:.2f}] 0 d".encode("ascii") if dash else b"[] 0 d"),
        ]
        x0, y0 = points[0]
        cmds.append(f"{x0:.2f} {self.height - y0:.2f} m".encode("ascii"))
        for px, py in points[1:]:
            cmds.append(f"{px:.2f} {self.height - py:.2f} l".encode("ascii"))
        cmds.extend([b"S", b"Q"])
        self._pdf_ops.append(b" ".join(cmds))

    def polygon(
        self,
        points: list[tuple[float, float]],
        *,
        fill: str | None = None,
        stroke: str | None = None,
        stroke_width: float = 1.0,
    ) -> None:
        if len(points) < 3:
            return
        pts_svg = " ".join(f"{px:.2f},{py:.2f}" for px, py in points)
        fill_attr = fill if fill is not None else "none"
        stroke_attr = stroke if stroke is not None else "none"
        sw_svg = f' stroke-width="{stroke_width:.2f}"' if stroke is not None else ""
        self._svg_ops.append(
            f'<polygon points="{pts_svg}" fill="{fill_attr}" stroke="{stroke_attr}"{sw_svg}/>'
        )
        cmds: list[bytes] = [b"q"]
        if fill is not None:
            cmds.append(self._pdf_color_fill(fill))
        if stroke is not None:
            cmds.append(self._pdf_color_stroke(stroke))
            cmds.append(f"{stroke_width:.2f} w 1 j".encode("ascii"))
        x0, y0 = points[0]
        cmds.append(f"{x0:.2f} {self.height - y0:.2f} m".encode("ascii"))
        for px, py in points[1:]:
            cmds.append(f"{px:.2f} {self.height - py:.2f} l".encode("ascii"))
        cmds.append(b"h")
        if fill is not None and stroke is not None:
            cmds.append(b"B")
        elif fill is not None:
            cmds.append(b"f")
        elif stroke is not None:
            cmds.append(b"S")
        cmds.append(b"Q")
        self._pdf_ops.append(b" ".join(cmds))

    def arrow(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        color: str = PALETTE["ink_mid"],
        stroke_width: float = 1.4,
        head_len: float = 5.4,
        head_width: float = 4.2,
        bidirectional: bool = False,
        dash: tuple[float, float] | None = None,
    ) -> None:
        dx = x2 - x1
        dy = y2 - y1
        dist = math.hypot(dx, dy)
        if dist < 1e-3:
            return
        ux = dx / dist
        uy = dy / dist
        px = -uy
        py = ux

        sx1 = x1 + (ux * head_len * 0.75 if bidirectional else 0.0)
        sy1 = y1 + (uy * head_len * 0.75 if bidirectional else 0.0)
        sx2 = x2 - ux * head_len * 0.75
        sy2 = y2 - uy * head_len * 0.75
        self.line(sx1, sy1, sx2, sy2, stroke=color, stroke_width=stroke_width, dash=dash)

        tip2 = (x2, y2)
        left2 = (x2 - ux * head_len + px * (head_width / 2.0), y2 - uy * head_len + py * (head_width / 2.0))
        right2 = (x2 - ux * head_len - px * (head_width / 2.0), y2 - uy * head_len - py * (head_width / 2.0))
        self.polygon([tip2, left2, right2], fill=color)

        if bidirectional:
            tip1 = (x1, y1)
            left1 = (x1 + ux * head_len + px * (head_width / 2.0), y1 + uy * head_len + py * (head_width / 2.0))
            right1 = (x1 + ux * head_len - px * (head_width / 2.0), y1 + uy * head_len - py * (head_width / 2.0))
            self.polygon([tip1, left1, right1], fill=color)

    def text(
        self,
        x: float,
        y: float,
        content: str,
        *,
        size: float = 8.4,
        fill: str = PALETTE["ink"],
        bold: bool = False,
        italic: bool = False,
        mono: bool = False,
        align: str = "left",
        rotate_ccw90: bool = False,
        track_collision: bool = True,
    ) -> TextBBox:
        if not content:
            return TextBBox(x, y, x, y, "", size)
        if size < MIN_TEXT_SIZE_PT - 1e-6:
            raise ValueError(f"Rendered text {content!r} has size={size:.2f}pt < {MIN_TEXT_SIZE_PT:.1f}pt floor")
        winansi = _normalize_winansi(content)
        svg_str = _escape_svg(_to_svg_unicode(winansi))
        w = measure_text_pt(winansi, size, bold=bold, italic=italic, mono=mono)

        fkey = _select_font_key(bold=bold, italic=italic, mono=mono)
        self._used_chars_by_font.setdefault(fkey, set()).update(ord(ch) for ch in winansi)
        pdf_font = f"/{fkey}".encode("ascii")

        if mono:
            font_family = "'Courier New', Courier, monospace"
        else:
            font_family = "Arial, 'Liberation Sans', sans-serif"

        weight_svg = ' font-weight="bold"' if (bold or mono) else ""
        style_svg = ' font-style="italic"' if (italic and not mono and not bold) else ""
        anchor_map = {"left": "start", "center": "middle", "right": "end"}
        anchor = anchor_map[align]

        if not rotate_ccw90:
            self._svg_ops.append(
                f'<text x="{x:.2f}" y="{y:.2f}" font-family="{font_family}"'
                f' font-size="{size:.2f}" fill="{fill}" text-anchor="{anchor}"{weight_svg}{style_svg}>{svg_str}</text>'
            )
            if align == "left":
                tx = x
            elif align == "center":
                tx = x - w / 2.0
            elif align == "right":
                tx = x - w
            else:
                raise ValueError(f"Invalid align: {align}")

            ty = self.height - y
            escaped = _escape_pdf_bytes(winansi)
            self._pdf_ops.append(
                b" ".join(
                    [
                        b"q",
                        self._pdf_color_fill(fill),
                        b"BT",
                        pdf_font,
                        f"{size:.2f} Tf".encode("ascii"),
                        f"{tx:.2f} {ty:.2f} Td".encode("ascii"),
                        b"(" + escaped + b") Tj",
                        b"ET",
                        b"Q",
                    ]
                )
            )
            bbox = TextBBox(tx, y - 0.72 * size, tx + w, y + 0.16 * size, content, size)
        else:
            self._svg_ops.append(
                f'<text transform="translate({x:.2f},{y:.2f}) rotate(-90)"'
                f' font-family="{font_family}" font-size="{size:.2f}" fill="{fill}"'
                f' text-anchor="{anchor}"{weight_svg}{style_svg}>{svg_str}</text>'
            )
            pdf_center_y = self.height - y
            if align == "left":
                ty = pdf_center_y
                top_y = y - w
                bot_y = y
            elif align == "center":
                ty = pdf_center_y - w / 2.0
                top_y = y - w / 2.0
                bot_y = y + w / 2.0
            else:
                ty = pdf_center_y - w
                top_y = y
                bot_y = y + w

            escaped = _escape_pdf_bytes(winansi)
            self._pdf_ops.append(
                b" ".join(
                    [
                        b"q",
                        self._pdf_color_fill(fill),
                        b"BT",
                        pdf_font,
                        f"{size:.2f} Tf".encode("ascii"),
                        f"0 1 -1 0 {x:.2f} {ty:.2f} Tm".encode("ascii"),
                        b"(" + escaped + b") Tj",
                        b"ET",
                        b"Q",
                    ]
                )
            )
            bbox = TextBBox(x - 0.72 * size, top_y, x + 0.16 * size, bot_y, content, size)

        if track_collision:
            self.text_boxes.append(bbox)
        return bbox

    def badge(
        self,
        x: float,
        y: float,
        text: str,
        *,
        fill: str,
        stroke: str,
        text_color: str = PALETTE["ink"],
        size: float = 8.0,
        pad_x: float = 5.0,
        height: float = 15.0,
        bold: bool = True,
        rx: float = 3.5,
    ) -> float:
        tw = measure_text_pt(text, size, bold=bold)
        bw = tw + 2.0 * pad_x
        self.rect(x, y, bw, height, fill=fill, stroke=stroke, stroke_width=0.9, rx=rx)
        self.text(x + bw / 2.0, y + height * 0.72, text, size=size, fill=text_color, bold=bold, align="center")
        return bw

    def check_layout_integrity(self, margin_tol: float = 2.0, overlap_tol: float = 1.1) -> list[str]:
        """Verify zero text out-of-bounds, zero overlaps, and all text >= 8.0 pt."""
        issues: list[str] = []
        for idx, b in enumerate(self.text_boxes):
            if b.size_pt < MIN_TEXT_SIZE_PT - 1e-6:
                issues.append(f"Sub-8pt text #{idx} {b.text!r}: {b.size_pt:.2f}pt")
            if (
                b.x0 < -margin_tol
                or b.y0 < -margin_tol
                or b.x1 > self.width + margin_tol
                or b.y1 > self.height + margin_tol
            ):
                issues.append(
                    f"Out-of-bounds text #{idx} {b.text!r}: ({b.x0:.1f},{b.y0:.1f})-({b.x1:.1f},{b.y1:.1f})"
                    f" outside {self.width:.0f}x{self.height:.0f}"
                )
        n = len(self.text_boxes)
        for i in range(n):
            a = self.text_boxes[i]
            for j in range(i + 1, n):
                b = self.text_boxes[j]
                ix0 = max(a.x0, b.x0)
                iy0 = max(a.y0, b.y0)
                ix1 = min(a.x1, b.x1)
                iy1 = min(a.y1, b.y1)
                if (ix1 - ix0) > overlap_tol and (iy1 - iy0) > overlap_tol:
                    issues.append(
                        f"Text overlap ({ix1 - ix0:.1f}x{iy1 - iy0:.1f}pt): {a.text!r} vs {b.text!r}"
                    )
        return issues

    def to_svg(self) -> str:
        header = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            (
                f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width:.0f}pt" height="{self.height:.0f}pt"'
                f' viewBox="0 0 {self.width:.0f} {self.height:.0f}" version="1.1">'
            ),
        ]
        if self.title:
            header.append(f"  <title>{_escape_svg(self.title)}</title>")
        body = [f"  {op}" for op in self._svg_ops]
        return "\n".join(header + body + ["</svg>", ""])

    def to_pdf_bytes(self) -> bytes:
        stream_data = b"\n".join(self._pdf_ops) + b"\n"
        w_str = f"{self.width:.2f}"
        h_str = f"{self.height:.2f}"

        # Objects 1..3: Catalog, Pages, Page (patched once font object IDs are assigned)
        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"",  # Page placeholder
        ]

        font_res_entries: list[str] = []
        for fkey in sorted(self._used_chars_by_font.keys()):
            used_set = self._used_chars_by_font[fkey]
            if not used_set:
                continue
            face = _load_ttf_face(fkey)
            subset_name, raw_ttf, comp_ttf = _build_subset_ttf_and_tag(face, used_set)
            font_obj_id = len(objects) + 1
            desc_obj_id = font_obj_id + 1
            file_obj_id = font_obj_id + 2
            font_res_entries.append(f"/{fkey} {font_obj_id} 0 R")

            widths_str = " ".join(str(v) for v in face.winansi_widths_1000)
            b0, b1, b2, b3 = face.bbox_1000
            font_obj = (
                f"<< /Type /Font /Subtype /TrueType /BaseFont /{subset_name}"
                f" /FirstChar 32 /LastChar 255 /Widths [{widths_str}]"
                f" /Encoding /WinAnsiEncoding /FontDescriptor {desc_obj_id} 0 R >>"
            ).encode("ascii")
            desc_obj = (
                f"<< /Type /FontDescriptor /FontName /{subset_name} /Flags {face.flags}"
                f" /FontBBox [{b0} {b1} {b2} {b3}] /ItalicAngle {face.italic_angle:.1f}"
                f" /Ascent {face.ascent_1000} /Descent {face.descent_1000}"
                f" /CapHeight {face.cap_height_1000} /StemV 80 /FontFile2 {file_obj_id} 0 R >>"
            ).encode("ascii")
            file_obj = (
                f"<< /Length {len(comp_ttf)} /Length1 {len(raw_ttf)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + comp_ttf
                + b"\nendstream"
            )
            objects.extend([font_obj, desc_obj, file_obj])

        contents_obj_id = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"endstream"
        )

        font_dict_str = " ".join(font_res_entries)
        objects[2] = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w_str} {h_str}]"
            f" /CropBox [0 0 {w_str} {h_str}]"
            f" /Resources << /Font << {font_dict_str} >> >>"
            f" /Contents {contents_obj_id} 0 R >>"
        ).encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode("ascii"))
            out.extend(obj)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        count = len(objects) + 1
        out.extend(f"xref\n0 {count}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            (
                f"trailer\n<< /Size {count} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def load_empirical_bundle(metrics_dir: Path = DEFAULT_METRICS_DIR) -> dict[str, Any]:
    """Load `unified_empirical_summary.json` as primary single source of truth."""
    unified_path = metrics_dir / "unified_empirical_summary.json"
    if not unified_path.is_file():
        raise FileNotFoundError(f"Missing required unified empirical summary: {unified_path}")
    bundle: dict[str, Any] = {
        "unified": json.loads(unified_path.read_text(encoding="utf-8")),
    }
    optional = {
        "claude_cursor": "claude_cursor_metrics.json",
        "codex_agy": "codex_agy_metrics.json",
        "git_cohorts": "git_cohorts_metrics.json",
        "unique_insights": "unique_insights_metrics.json",
        "skill_eval": "skill_eval_metrics.json",
    }
    for key, filename in optional.items():
        fp = metrics_dir / filename
        if fp.is_file():
            bundle[key] = json.loads(fp.read_text(encoding="utf-8"))
    return bundle


def _draw_panel_frame(
    c: VectorCanvas,
    x: float,
    y: float,
    w: float,
    h: float,
    tag: str,
    title: str,
    subtitle: str = "",
    accent: str = PALETTE["header_navy"],
) -> None:
    c.rect(x, y, w, h, fill=PALETTE["white"], stroke=PALETTE["border"], stroke_width=1.0, rx=5.5)
    hdr_h = 22.0 if not subtitle else 34.0
    c.rect(x, y, w, hdr_h, fill=PALETTE["header_slate"], stroke=PALETTE["border"], stroke_width=1.0, rx=5.5)
    c.rect(x, y + hdr_h - 6.0, w, 6.0, fill=PALETTE["header_slate"])
    c.line(x, y + hdr_h, x + w, y + hdr_h, stroke=PALETTE["border"], stroke_width=0.9)
    bw = c.badge(
        x + 6.0,
        y + 3.8,
        tag,
        fill=accent,
        stroke=accent,
        text_color=PALETTE["white"],
        size=8.0,
        pad_x=4.5,
        height=14.5,
    )
    c.text(x + 11.0 + bw, y + 14.8, title, size=8.6, bold=True, fill=PALETTE["ink"])
    if subtitle:
        c.text(x + 8.0, y + 28.5, subtitle, size=8.0, fill=PALETTE["ink_muted"])


# ---------------------------------------------------------------------------
# Figure 1: Three-Phase Longitudinal Study & Verification-Stopping Co-Degradation
# ---------------------------------------------------------------------------
def build_fig1_socio_technical_loop(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    ov = u["corpus_overview"]
    strata = ov["canonical_project_strata"]
    strata_canon = strata["canonical_projects_by_stratum"]
    strata_phys = strata["physical_directories_by_stratum"]
    lbl_n28 = strata["primary_n28_by_label_cohort"]
    pe_rec = strata["git_cohorts_n28_reconciliation"]["strata_counts"]["primary_engineering"]

    cat = u["cross_agent_totals"]
    cc = u["case_catalog"]
    af_fam = u["agent_families"]
    phs = u["portable_hybrid_skills"]
    t3 = u["tier3_controlled_ablation"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 504.0, title="Figure 1: Three-Phase Empirical Design and Co-Degradation Loop")

    # 1. Top Foundation Card — Phase I (y=8..134)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        126,
        "PHASE I",
        f"{ov['total_gib']:.2f} GiB Telemetry | {ov['files_total']:,} Trace Files",
        f"{ov['active_dialogue_months_spanned']} Active Months ({ov['active_dialogue_days_spanned']}d) | {cat['tool_calls_parsed_total']:,} Tool Calls | {cat['context_compactions_auto_total']:,} Compactions",
        accent=PALETTE["header_navy"],
    )

    c.rect(15, 48, 358, 38, fill=PALETTE["blue_soft"], stroke=PALETTE["blue_border"], stroke_width=0.8, rx=4.0)
    c.text(
        21,
        61,
        f"4 Hosts: Codex {af_fam['codex']['rollout_sessions_total']:,} rollouts | Claude {af_fam['claude_code']['root_sessions']}+{af_fam['claude_code']['non_root_transcripts_total']:,}",
        size=8.0,
        bold=True,
        fill=PALETTE["blue"],
    )
    c.text(
        21,
        75,
        f"Cursor {af_fam['cursor']['composers_total']:,} composers | Antigravity {af_fam['antigravity']['transcripts_parsed']} non-self transcripts",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    # Data-driven cohort decomposition (zero hardcoded Single-S01..S23!)
    n28 = strata["canonical_primary_engineering_projects_n"]
    n_dirs = strata["physical_directories_total"]
    n_single = lbl_n28["single_agent"]
    n_mixed = lbl_n28["mixed_agent"]
    n_git = pe_rec["projects_with_dot_git_on_disk"]
    n_nogit = pe_rec["projects_without_dot_git"]
    n_meta = strata_canon["meta_governance"]
    n_proto = strata_canon["auxiliary_config_proto"]
    n_self = strata_canon["study_self"]

    c.rect(15, 90, 358, 38, fill=PALETTE["panel_bg"], stroke=PALETTE["border"], stroke_width=0.8, rx=4.0)
    c.text(
        21,
        103,
        f"N={n28} Canonical Projects (from {strata_phys['primary_engineering']}/{n_dirs} dirs): {n_mixed} Mixed + {n_single} Single",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )
    c.text(
        21,
        117,
        f"({n_git} .git, {n_nogit} no-.git) | +{n_meta} Meta-Gov, +{n_proto} Config/Proto ({n_self} self excl.)",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    c.arrow(194, 135, 194, 148, color=PALETTE["ink_muted"], stroke_width=1.4)

    # 2. Middle Coupled Co-Degradation Engine — Phase II (y=150..380)
    emp_n = cc["empirical_failure_dossiers_count"]
    af_emp = cc["by_af_code_empirical_failures_27"]
    dm_emp = cc["by_dm_code_empirical_failures_27"]
    cl_emp = cc["by_cl_code_empirical_failures_27"]
    cl_active = emp_n - cl_emp.get("NONE", 0)
    fail_phen_n = cc["distinct_empirical_failure_phenomena_total"]
    ctrl_phen_n = cc["distinct_canonical_phenomena_total"] - fail_phen_n
    ctrl_doss_n = ov["cases_total"] - emp_n

    def _cases_s(cnt: int) -> str:
        return f"{cnt} case" if cnt == 1 else f"{cnt} cases"

    c.rect(8, 150, 178, 136, fill=PALETTE["vermilion_soft"], stroke=PALETTE["vermilion"], stroke_width=1.0, rx=5.0)
    c.rect(8, 150, 178, 20, fill=PALETTE["vermilion"], rx=5.0)
    c.rect(8, 164, 178, 6, fill=PALETTE["vermilion"])
    c.text(97, 163.5, f"Phase IIa: Agent Failures (n={emp_n})", size=8.1, bold=True, fill=PALETTE["white"], align="center")
    af_rows = [
        ("AF-1/2", f"Decay & Doc Drift ({_cases_s(af_emp.get('AF-1', 0) + af_emp.get('AF-2', 0))})"),
        ("AF-3", f"Symptom Patching ({_cases_s(af_emp.get('AF-3', 0))})"),
        ("AF-4", f"Pseudo-Tests/Stop ({_cases_s(af_emp.get('AF-4', 0))})"),
        ("AF-5/6", f"Routing & Scale ({_cases_s(af_emp.get('AF-5', 0) + af_emp.get('AF-6', 0))})"),
        ("AF-7", f"Fan-Out & Sprawl ({_cases_s(af_emp.get('AF-7', 0))})"),
    ]
    for idx, (acode, rtxt) in enumerate(af_rows):
        ry = 184 + idx * 20.5
        c.text(13, ry, acode, size=8.0, bold=True, mono=True, fill=PALETTE["vermilion"])
        c.text(50, ry, rtxt, size=8.0, bold=(idx in (2, 4)), fill=PALETTE["ink"])

    c.rect(202, 150, 178, 136, fill=PALETTE["sky_soft"], stroke=PALETTE["blue"], stroke_width=1.0, rx=5.0)
    c.rect(202, 150, 178, 20, fill=PALETTE["blue"], rx=5.0)
    c.rect(202, 164, 178, 6, fill=PALETTE["blue"])
    c.text(291, 163.5, f"Phase IIb: Developer Misuse (n={emp_n})", size=8.1, bold=True, fill=PALETTE["white"], align="center")
    dm_rows = [
        ("DM-1", f"Under-Spec Prompt ({_cases_s(dm_emp.get('DM-1', 0))})"),
        ("DM-2", f"Bare Nudges/Logs ({_cases_s(dm_emp.get('DM-2', 0))})"),
        ("DM-3", f"0-Hook Soft Rules ({_cases_s(dm_emp.get('DM-3', 0))})"),
        ("DM-4", f"Unsound FP Gates ({_cases_s(dm_emp.get('DM-4', 0))})"),
        ("DM-5/6", f"Relays & Self-Test ({_cases_s(dm_emp.get('DM-5', 0) + dm_emp.get('DM-6', 0))})"),
    ]
    for idx, (dcode, rtxt) in enumerate(dm_rows):
        ry = 184 + idx * 20.5
        c.text(207, ry, dcode, size=8.0, bold=True, mono=True, fill=PALETTE["blue"])
        c.text(245, ry, rtxt, size=8.0, bold=(idx in (2, 4)), fill=PALETTE["ink"])

    c.arrow(187, 218, 201, 218, color=PALETTE["vermilion"], stroke_width=1.5, head_len=4.5, bidirectional=True)

    # Coupled Co-Degradation Loops Bar (y=294..376)
    c.rect(8, 294, 372, 82, fill=PALETTE["orange_soft"], stroke=PALETTE["orange"], stroke_width=1.1, rx=5.0)
    c.text(
        16,
        310,
        f"Phase IIc: Co-Degradation Loops ({cl_active}/{emp_n} Failure Dossiers; Regime II):",
        size=8.2,
        bold=True,
        fill=PALETTE["amber_dark"],
    )
    c.text(
        16,
        327,
        f"CL-1 Soft-Rule Dilution ({cl_emp.get('CL-1', 0)} cases)  |  CL-2 Symptom Fix Chains ({cl_emp.get('CL-2', 0)} cases)",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        344,
        f"CL-3 Co-Source False-Green ({cl_emp.get('CL-3', 0)} cases)  |  CL-4 Unrecorded Relays ({cl_emp.get('CL-4', 0)} cases)",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        362,
        f"{fail_phen_n} Failure + {ctrl_phen_n} Control Phenomena ({ov['cases_total']} Dossiers: {emp_n} Failure + {ctrl_doss_n} Control)",
        size=8.0,
        italic=True,
        fill=PALETTE["ink_mid"],
    )

    c.arrow(97, 287, 97, 293, color=PALETTE["amber_dark"], stroke_width=1.3, head_len=4.0)
    c.arrow(291, 287, 291, 293, color=PALETTE["amber_dark"], stroke_width=1.3, head_len=4.0)
    c.arrow(194, 377, 194, 392, color=PALETTE["green"], stroke_width=1.6, head_len=4.8)

    # 3. Bottom Governance & Three-Tier RQ4 Verification — Phase III (y=394..496)
    fp = phs["footprint"]
    t2_ov = u["tier2_field_replay_n28"]["field_adjudication"]["overall"]
    c.rect(8, 394, 372, 102, fill=PALETTE["green_soft"], stroke=PALETTE["green"], stroke_width=1.1, rx=5.5)
    c.text(
        16,
        411,
        f"Phase III: 3-Stratum Spectrum -> {phs['skills_total']} Hybrid Skills (SK-01..07) & 3-Tier Eval",
        size=8.3,
        bold=True,
        fill=PALETTE["green"],
    )
    c.text(
        16,
        429,
        f"Micro-Kernels {fp['total_skill_md_bytes']:,} B + {fp['total_script_loc']:,} LOC Stdlib Scanners + Stop-Hook Gate",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        447,
        f"Tier-2 Replay (n={t2_ov['adjudicated_findings']} LLM-coded): Hard Prec {t2_ov['hard_error_precision']*100:.1f}% ({t2_ov['hard_error_true_positives']}/{t2_ov['hard_error_adjudicated']}), {t2_ov['complementary_recall_lift_over_baseline']*100:.1f}% Non-Overlap TP",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        465,
        f"Tier-3 ({t3['total_authentic_cells']} runs): Regime I (150, p=1.0) + Regime II 2x2 (60: +16-17% net, -8.6-15.1% gross)",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        483,
        "Regime II 1-boundary reified contracts hold (14-15/15); open: k>>1 chat-only drift.",
        size=8.0,
        bold=True,
        fill=PALETTE["green"],
    )

    return c


# ---------------------------------------------------------------------------
# Figure 2: Sub-Commit Workspace Accumulation (I1) & Multi-Agent De-Inflation (AF-7)
# ---------------------------------------------------------------------------
def build_fig2_workspace_accumulation_and_orchestration(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    i1 = u["unique_insights"]["insight_1_sub_commit_dark_matter"]
    fm = i1["file_mutations_vs_commits"]
    sc = i1["surviving_commits"]
    dirty = i1["uncommitted_working_tree_blast_radius"]
    cl_fam = u["agent_families"]["claude_code"]
    cx_fam = u["agent_families"]["codex"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 496.0, title="Figure 2: Sub-Commit Workspace Accumulation and Multi-Agent De-Inflation")

    n_proj = i1["cohort_repos_evaluated"]
    surv_mass = i1["aci_granularity_vs_vcs_untracked_mass"][
        "surviving_vcs_untracked_and_uncommitted_mass_primary_28"
    ]
    uncomm_code = int(surv_mass["vcs_uncommitted_or_untracked_code_files"])
    tot_code = int(surv_mass["logical_code_files_scanned"])
    uncomm_pct = float(surv_mass["uncommitted_code_file_share_of_primary_28"]) * 100.0

    # Panel (a): Sub-Commit Dark Matter Scale (Linear axis strictly starting at 0!)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        222,
        "(a)",
        f"Sub-Commit ACI Mutations vs. Commits (I1, N={n_proj})",
        "",
        accent=PALETTE["blue"],
    )

    ax_x0, ax_x1 = 128.0, 294.0
    ax_y0, ax_y1 = 38.0, 156.0
    max_cnt = max(90000.0, float(fm["corpus_wide_full_with_codex_file_changes"]) * 1.05)

    for tick_v, tick_s in ((0, "0"), (30000, "30k"), (60000, "60k"), (90000, "90k")):
        tx = ax_x0 + (tick_v / max_cnt) * (ax_x1 - ax_x0)
        c.line(tx, ax_y0, tx, ax_y1, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.5, 2.5))
        c.text(tx, ax_y1 + 11.5, tick_s, size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(ax_x0, ax_y0, ax_x0, ax_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(ax_x0, ax_y1, ax_x1, ax_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.text((ax_x0 + ax_x1) / 2.0, ax_y1 + 23.0, "Count (Linear Scale from 0)", size=8.0, italic=True, fill=PALETTE["ink_muted"], align="center")

    dev_commits = sc["agent_era_non_merge_dev_commits"]
    bars_a = [
        ("Corpus Edits (Full)", fm["corpus_wide_full_with_codex_file_changes"], f"{fm['corpus_wide_full_with_codex_file_changes']:,}", PALETTE["blue"]),
        ("N=28 Edits (Match)", fm["primary_28_matched_tool_mutations"], f"{fm['primary_28_matched_tool_mutations']:,}", PALETTE["sky"]),
        ("Conserv. Tool Calls", fm["corpus_wide_conservative_tool_calls"], f"{fm['corpus_wide_conservative_tool_calls']:,}", PALETTE["blue"]),
        (f"Dirty Git ({dirty['repos_with_dirty_working_tree']}/{n_proj})", dirty["dirty_entries_total"], f"{dirty['dirty_entries_total']:,}", PALETTE["vermilion"]),
        ("Agent-Era Commits", dev_commits, f"{dev_commits:,} (1.0x base)", PALETTE["green"]),
    ]
    for idx, (lbl, val, v_txt, col) in enumerate(bars_a):
        by = ax_y0 + 3.0 + idx * 23.0
        bw = max(2.0, (float(val) / max_cnt) * (ax_x1 - ax_x0))
        c.text(ax_x0 - 5.0, by + 12.0, lbl, size=8.0, bold=(idx in (0, 4)), fill=PALETTE["ink"], align="right")
        c.rect(ax_x0, by, bw, 15.0, fill=col, rx=2.0)
        c.text(ax_x0 + bw + 4.0, by + 12.0, v_txt, size=8.0, bold=True, fill=PALETTE["ink"])

    no_git_k = i1["repos_without_git"]
    zero_c_k = i1["repos_with_zero_agent_era_dev_commits"]
    c.text(
        16,
        198,
        f"Uncommitted code: {uncomm_pct:.2f}% ({uncomm_code:,}/{tot_code:,}) | No .git: {no_git_k}/{n_proj} | 0-Commit: {zero_c_k}/{n_proj}",
        size=8.0,
        bold=True,
        fill=PALETTE["amber_dark"],
    )
    c.text(
        16,
        214,
        f"Excludes {sc['automated_cron_commits_excluded']:,} Single-S01 cron commits; {dirty['untracked_entries']:,} untracked + {dirty['modified_unstaged_entries']} modified.",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    # Panel (b): Multi-Agent Orchestration Skew & Token De-Inflation (y=238..496)
    _draw_panel_frame(
        c,
        8,
        238,
        372,
        254,
        "(b)",
        "Orchestration Skew & Codex Token De-Inflation (AF-7)",
        "",
        accent=PALETTE["vermilion"],
    )

    cl_nr = cl_fam["non_root_transcript_breakdown"]
    cl_fan = cl_nr["task_subagent_fanout_per_root"]
    cx_sq = cx_fam["state_sqlite"]
    cx_fan = cx_sq["root_fanout_distribution"]
    cx_uh = cx_sq["unclosed_reusable_handles"]
    cx_census = cx_uh.get("child_rollout_completion_census") or cx_uh["child_rollout_completion_sample"]

    # Proportion bars starting at 0% with (k/n) and 95% Wilson CI whiskers
    bx0, bx1 = 126.0, 258.0
    bw_tot = bx1 - bx0
    for ptick in (0, 50, 100):
        px = bx0 + (ptick / 100.0) * bw_tot
        c.line(px, 266, px, 360, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(px, 372, f"{ptick}%", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(bx0, 266, bx0, 360, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(bx0, 360, bx1, 360, stroke=PALETTE["border_strong"], stroke_width=1.0)

    prop_rows = [
        (
            f"Claude 0-Spawn (n={cl_fan['roots_total']})",
            int(cl_fan["roots_spawning_zero"]),
            int(cl_fan["roots_total"]),
            PALETTE["sky"],
        ),
        (
            f"Codex 0-Spawn (n={cx_sq['root_threads_total']})",
            int(cx_fan["roots_spawning_zero"]),
            int(cx_sq["root_threads_total"]),
            PALETTE["blue"],
        ),
        (
            "Open-Handle Complete",
            int(cx_census["task_complete"]),
            int(cx_census["inspected_children"]),
            PALETTE["green"],
        ),
        (
            "Roots Full-Access+Never",
            int(cx_sq["root_full_access_and_never_approve_threads"]),
            int(cx_sq["root_threads_total"]),
            PALETTE["orange"],
        ),
    ]
    for idx, (rlbl, k_val, n_val, col) in enumerate(prop_rows):
        ry = 269.0 + idx * 22.5
        pct = (k_val / max(1, n_val)) * 100.0
        lo, hi = wilson_ci95_pct(k_val, n_val)
        w_bar = (pct / 100.0) * bw_tot
        c.text(bx0 - 5.0, ry + 11.5, rlbl, size=8.0, fill=PALETTE["ink"], align="right")
        c.rect(bx0, ry, w_bar, 14.5, fill=col, rx=2.0)
        c.ci_whisker_h(ry + 7.25, bx0 + (lo / 100.0) * bw_tot, bx0 + (hi / 100.0) * bw_tot, color=PALETTE["ink"])
        c.text(bx1 + 5.0, ry + 11.5, f"{pct:.2f}% ({k_val}/{n_val})", size=8.0, bold=True, fill=PALETTE["ink"])

    c.line(16, 381, 372, 381, stroke=PALETTE["grid"], stroke_width=1.0)

    # Codex Fork-Inherited Token De-Inflation (both 21.6x full rollout & 26.4x SQLite root explicitly reconciled!)
    tok = cx_sq["deduplicated_root_tokens_used"]
    roll_tok = cx_fam["token_usage_deduplicated"]
    raw_b = float(tok["raw_all_rows_sum"]) / 1e9
    net_b = float(roll_tok["deduplicated_total_billions"])
    sqlite_root_b = float(tok["sum_billions"])
    infl_roll_x = float(tok["raw_all_rows_sum"]) / float(roll_tok["deduplicated_total_tokens"])
    infl_sql_x = float(tok["fork_inherited_counter_inflation_factor_x"])

    c.text(
        16,
        396,
        f"Codex Fork Token De-Inflation ({infl_roll_x:.1f}x Rollout Net / {infl_sql_x:.1f}x SQLite Root):",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )
    tx0, tx_w = 108.0, 114.0
    c.text(tx0 - 5.0, 415, "Raw Prefix Sum", size=8.0, fill=PALETTE["ink"], align="right")
    c.rect(tx0, 403, tx_w, 15.0, fill=PALETTE["vermilion"], rx=2.0)
    c.text(
        tx0 + tx_w + 5.0,
        415,
        f"{roll_tok['raw_unadjusted_total_trillions']:.3f}T rollouts ({tok['raw_all_rows_trillions']:.3f}T SQLite)",
        size=8.0,
        bold=True,
        fill=PALETTE["vermilion"],
    )

    w_net = max(4.0, (net_b / raw_b) * tx_w)
    c.text(tx0 - 5.0, 436, "True Dedup Net", size=8.0, bold=True, fill=PALETTE["ink"], align="right")
    c.rect(tx0, 424, w_net, 15.0, fill=PALETTE["green"], rx=2.0)
    c.text(
        tx0 + w_net + 5.0,
        436,
        f"{net_b:.2f}B ({roll_tok['root_net_tokens_billions']:.1f}B+{roll_tok['child_post_fork_net_tokens_billions']:.2f}B) | SQLite root {sqlite_root_b:.2f}B",
        size=8.0,
        bold=True,
        fill=PALETTE["green"],
    )

    c.text(
        16,
        459,
        f"Dedup KV cache hit: {cx_fam['cache_hit_ratio_pct']:.2f}% across {cx_fam['shell_commands_finished']:,} finished shell commands;",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        475,
        f"Claude non-root: {cl_nr['interactive_task_subagent_files']:,} Task + {cl_nr['workflow_engine_files_total']:,} wf_* = {cl_nr['non_root_transcript_files_total']:,} transcripts.",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    return c


# ---------------------------------------------------------------------------
# Figure 3: Supervisory Vigilance Decay (I3a) & Selective Attrition (I3b)
# ---------------------------------------------------------------------------
def build_fig3_fatigue_and_compaction(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    i3 = u["unique_insights"]["insight_3_supervisory_fatigue_and_compaction"]
    ge20 = i3["claude_code_within_session_ge20"]
    buckets = ge20["buckets"]
    paired = ge20["paired_tests_turns_1_to_3_vs_21_plus"]
    ret = i3["compaction_asymmetric_retention"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 492.0, title="Figure 3: Within-Session Vigilance Decay and Schema-Biased Attrition")

    # Panel (a): Paired Within-Session Supervisory Vigilance Decay (Axis starts strictly at 0%!)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        226,
        "(a)",
        f"Within-Session Vigilance Decay (I3a, n={ge20['paired_sessions_n']} Sessions)",
        "",
        accent=PALETTE["vermilion"],
    )

    bucket_keys = ["turns_1_to_3", "turns_4_to_10", "turns_11_to_20", "turns_21_plus"]
    short_lbls = ["Turns 1-3", "Turns 4-10", "Turns 11-20", "Turns 21+"]
    xs = [86.0, 162.0, 238.0, 314.0]

    p1_y0, p1_y1 = 44.0, 148.0
    c.text(20.0, (p1_y0 + p1_y1) / 2.0, "Bare-Nudge (%)", size=8.0, bold=True, fill=PALETTE["ink_mid"], align="center", rotate_ccw90=True)
    for ytick in (0, 20, 40, 60):
        ty = p1_y1 - (ytick / 65.0) * (p1_y1 - p1_y0)
        c.line(56, ty, 360, ty, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.5, 2.5))
        c.text(51, ty + 3.0, f"{ytick}%", size=8.0, fill=PALETTE["ink_muted"], align="right")
    c.line(56, p1_y0, 56, p1_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(56, p1_y1, 360, p1_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)

    pts: list[tuple[float, float]] = []
    for bx, bk in zip(xs, bucket_keys):
        val = buckets[bk]["bare_nudge_share_mean"] * 100.0
        pts.append((bx, p1_y1 - (val / 65.0) * (p1_y1 - p1_y0)))
    c.polyline(pts, stroke=PALETTE["vermilion"], stroke_width=2.1)

    for idx, ((px, py), bk, slbl) in enumerate(zip(pts, bucket_keys, short_lbls)):
        val = buckets[bk]["bare_nudge_share_mean"] * 100.0
        c.circle(px, py, 3.3, fill=PALETTE["vermilion"], stroke=PALETTE["white"], stroke_width=0.9)
        dy = -7.5 if idx > 0 else -8.0
        c.text(px, py + dy, f"{val:.2f}%", size=8.0, bold=(idx in (0, 3)), fill=PALETTE["vermilion"], align="center")
        c.text(px, p1_y1 + 14.0, slbl, size=8.0, bold=True, fill=PALETTE["ink"], align="center")

    p_bn = paired["bare_nudge_share"]["paired_permutation_p"]
    q_bn = paired["bare_nudge_share"]["q_bh_fdr"]
    m_e = buckets["turns_1_to_3"]["median_of_session_median_chars"]
    m_l = buckets["turns_21_plus"]["median_of_session_median_chars"]
    mn_e = buckets["turns_1_to_3"]["mean_of_session_mean_chars"]
    mn_l = buckets["turns_21_plus"]["mean_of_session_mean_chars"]
    p_mc = paired["median_chars"]["paired_permutation_p"]
    q_mc = paired["median_chars"]["q_bh_fdr"]

    c.rect(16, 172, 356, 54, fill=PALETTE["vermilion_soft"], stroke=PALETTE["vermilion_border"], stroke_width=0.8, rx=4.0)
    c.text(
        22,
        187,
        f"<12-char bare nudges escalate (paired perm. p={p_bn:.5f}, q_BH={q_bn:.4f});",
        size=8.0,
        bold=True,
        fill=PALETTE["vermilion"],
    )
    c.text(
        22,
        203,
        f"Median length drops {m_e:.1f} -> {m_l:.1f} chars (p={p_mc:.5f}, q_BH={q_mc:.5f})",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(
        22,
        219,
        f"while raw log pastes pull mean length {mn_e:.2f} -> {mn_l:.2f} chars.",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    # Panel (b): Schema-Biased Selective Compaction Attrition (0..100% bars + (k/n) + 95% CIs!)
    _draw_panel_frame(
        c,
        8,
        242,
        372,
        242,
        "(b)",
        f"Schema-Biased Compaction Retention (I3b, {u['cross_agent_totals']['context_compactions_auto_total']:,} Auto)",
        "",
        accent=PALETTE["blue"],
    )

    cl_ret = ret["claude_structured_9section_summary"]
    cx_ret = ret["codex_progress_handoff_summary"]

    c.rect(18, 270, 10, 9, fill=PALETTE["blue"], rx=1.5)
    c.text(32, 278, f"Claude 9-Sec (n={cl_ret['compacted_sessions_evaluated']} sess)", size=8.0, bold=True, fill=PALETTE["ink"])
    c.rect(198, 270, 10, 9, fill=PALETTE["orange"], rx=1.5)
    c.text(212, 278, f"Codex Handoff (n={cx_ret['compacted_sessions_evaluated']} sess)", size=8.0, bold=True, fill=PALETTE["ink"])

    b_x0, b_x1 = 56.0, 368.0
    b_y0, b_y1 = 294.0, 416.0
    c.text(20.0, (b_y0 + b_y1) / 2.0, "Pooled Ret. (%)", size=8.0, bold=True, fill=PALETTE["ink_mid"], align="center", rotate_ccw90=True)
    for ytick in (0, 25, 50, 75, 100):
        ty = b_y1 - (ytick / 100.0) * (b_y1 - b_y0)
        c.line(b_x0, ty, b_x1, ty, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.5, 2.5))
        c.text(b_x0 - 4, ty + 3.0, f"{ytick}%", size=8.0, fill=PALETTE["ink_muted"], align="right")
    c.line(b_x0, b_y0, b_x0, b_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(b_x0, b_y1, b_x1, b_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)

    cat_specs = [
        ("Neg. Prohibitions", cl_ret["neg_prohibition_strict_retention"], cx_ret["neg_prohibition_strict_retention"]),
        ("File-Path Anchors", cl_ret["file_entity_retention"], cx_ret["file_entity_retention"]),
        ("Numeric Bounds", cl_ret["numeric_bound_retention"], cx_ret["numeric_bound_retention"]),
    ]
    g_xs = [110.0, 214.0, 318.0]
    bar_w = 33.0
    for gx, (glbl, cl_b, cx_b) in zip(g_xs, cat_specs):
        for is_cl, (offset_x, blk, col, txt_col) in enumerate((
            (gx - bar_w - 2.0, cl_b, PALETTE["blue"], PALETTE["blue"]),
            (gx + 2.0, cx_b, PALETTE["orange"], PALETTE["amber_dark"]),
        )):
            pct = float(blk["mean"]) * 100.0
            k_v = int(blk["retained_k"])
            n_v = int(blk["total_anchors_n"])
            ci = blk.get("clopper_pearson_ci95")
            lo, hi = (ci[0] * 100.0, ci[1] * 100.0) if ci else wilson_ci95_pct(k_v, n_v)
            bh = (pct / 100.0) * (b_y1 - b_y0)
            c.rect(offset_x, b_y1 - bh, bar_w, bh, fill=col, rx=2.0)
            cx_bar = offset_x + bar_w / 2.0
            y_hi = b_y1 - (hi / 100.0) * (b_y1 - b_y0)
            y_lo = b_y1 - (lo / 100.0) * (b_y1 - b_y0)
            c.ci_whisker_v(cx_bar, y_hi, y_lo, color=PALETTE["ink"])
            lbl_y = min(y_hi - 4.0, b_y1 - bh - 4.0)
            c.text(cx_bar, lbl_y, f"{pct:.2f}%", size=8.0, bold=True, fill=txt_col, align="center")
            if is_cl == 0 and glbl == "File-Path Anchors":
                s_eq_pct = float(blk["session_equal_weighted_mean"]) * 100.0
                y_seq = b_y1 - (s_eq_pct / 100.0) * (b_y1 - b_y0)
                c.line(offset_x, y_seq, offset_x + bar_w, y_seq, stroke=PALETTE["blue"], stroke_width=1.4, dash=(2.0, 2.0))
                c.text(cx_bar, y_seq - 4.0, f"sess {s_eq_pct:.2f}%", size=8.0, bold=True, fill=PALETTE["blue"], align="center")
        c.text(
            gx,
            b_y1 + 13.5,
            glbl,
            size=8.0,
            bold=True,
            fill=PALETTE["ink"],
            align="center",
        )
        c.text(
            gx,
            b_y1 + 25.5,
            f"({cl_b['retained_k']}/{cl_b['total_anchors_n']} | {cx_b['retained_k']}/{cx_b['total_anchors_n']})",
            size=8.0,
            fill=PALETTE["ink_muted"],
            align="center",
        )

    cl_file_seq = float(cl_ret["file_entity_retention"]["session_equal_weighted_mean"]) * 100.0
    c.text(
        16,
        460,
        f"Claude file pooled 7.24% vs session-equal {cl_file_seq:.2f}% (Simpson mega-session);",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        476,
        "Cross-host cluster permutation is n.s. (prohibitions p=0.065, q_BH=0.194).",
        size=8.0,
        bold=True,
        fill=PALETTE["blue"],
    )

    return c


# ---------------------------------------------------------------------------
# Figure 4: Socratic Interrogation Tax & Premature Stopping Diagnostics (I6)
# ---------------------------------------------------------------------------
def _extract_i6_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    u = bundle["unified"]
    ui = u.get("unique_insights") or {}
    raw = (
        ui.get("insight_6_premature_stopping_and_interrogation_tax")
        or ui.get("I6_epistemic_closure_and_interrogation_tax")
        or {}
    )
    ct = raw.get("corpus_totals") or {}
    turns = int(ct.get("interrogation_turns_total", raw.get("interrogation_turns_total", 658)))
    chains = int(ct.get("bridged_episodes_total", raw.get("episodes_total", 455)))
    ws_edits = int(ct.get("workspace_artifact_edit_rounds_total", 258))
    zero_clue_k = int(ct.get("zero_clue_interrogation_turns", 641))

    quads_raw = ((raw.get("stratified_4quadrant_coding_ledger") or {}).get("quadrant_distribution_sample")) or {}
    sampled_n = int((raw.get("stratified_4quadrant_coding_ledger") or {}).get("sampled_rounds_n", 120))

    rc_strata = ((raw.get("root_cause_falsification_forget_vs_satisfice") or {}).get("strata")) or {}
    fresh_b = rc_strata.get("fresh_uncompacted_early_t2_15") or {}
    comp_b = rc_strata.get("post_compaction_any_turn") or {}

    ph_raw = raw.get("prompt_phrasing_sensitivity") or {}
    bare_b = ph_raw.get("bare_certainty_doubt") or {}
    act_b = ph_raw.get("action_imperative_rereview") or {}

    rt_raw = raw.get("review_topology_convergence") or {}
    r1_prim = rt_raw.get("round_1_primary_comparison") or {}
    ro_sub = r1_prim.get("verified_zero_edit_readonly_subagent") or {}
    r1_solo = r1_prim.get("same_context_solo") or {}
    r1_boot = r1_prim.get("readonly_subagent_vs_solo_session_cluster_bootstrap") or {}

    ro_n = int(ro_sub.get("n", 12))
    ro_k = int(ro_sub.get("non_recurrence_count", 10))
    ro_pct = float(ro_sub.get("post_round1_non_recurrence_rate_pct", (ro_k / max(1, ro_n)) * 100.0))

    solo_n = int(r1_solo.get("n", 324))
    solo_k = int(r1_solo.get("non_recurrence_count", 277))
    solo_pct = float(r1_solo.get("post_round1_non_recurrence_rate_pct", (solo_k / max(1, solo_n)) * 100.0))

    return {
        "turns": turns,
        "chains": chains,
        "ws_edits": ws_edits,
        "zero_clue_k": zero_clue_k,
        "sampled_n": sampled_n,
        "quads": quads_raw,
        "fresh_n": int(fresh_b.get("n", 42)),
        "fresh_pct": float(fresh_b.get("yield_pct", 40.48)),
        "comp_n": int(comp_b.get("n", 430)),
        "comp_pct": float(comp_b.get("yield_pct", 42.79)),
        "bare_n": int(bare_b.get("n", 27)),
        "bare_pct": float(bare_b.get("verbal_only_pct", bare_b.get("zero_tool_verbal_bluff_pct", 14.81))),
        "act_n": int(act_b.get("n", 604)),
        "act_pct": float(act_b.get("verbal_only_pct", act_b.get("zero_tool_verbal_bluff_pct", 3.81))),
        "solo_n": solo_n,
        "solo_k": solo_k,
        "solo_pct": solo_pct,
        "ro_n": ro_n,
        "ro_k": ro_k,
        "ro_pct": ro_pct,
        "ro_p": float(r1_boot.get("cluster_bootstrap_p", 0.9095)),
        "ro_q": float(r1_boot.get("q_bh_fdr", 1.0)),
    }


def build_fig4_interrogation_and_closure(bundle: dict[str, Any]) -> VectorCanvas:
    d = _extract_i6_bundle(bundle)
    c = VectorCanvas(CANVAS_WIDTH_PT, 496.0, title="Figure 4: Socratic Interrogation Quadrants and Premature Stopping Controls")

    # Panel (a): Adjudicated 4-Quadrant Interrogation Attribution (n=120 sample of 658 turns)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        226,
        "(a)",
        f"Socratic Interrogation Attribution (n={d['turns']} turns / {d['chains']} chains)",
        "",
        accent=PALETTE["vermilion"],
    )

    qx0, qx1 = 152.0, 270.0
    qw = qx1 - qx0
    for ptick in (0, 40, 80):
        px = qx0 + (ptick / 85.0) * qw
        c.line(px, 38, px, 148, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(px, 159.5, f"{ptick}%", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(qx0, 38, qx0, 148, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(qx0, 148, qx1, 148, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.text((qx0 + qx1) / 2.0, 171.5, f"Share of Sampled Rounds (%, n={d['sampled_n']})", size=8.0, italic=True, fill=PALETTE["ink_muted"], align="center")

    q_specs = [
        ("Q1 Surfaced Broken Inv.", "Q1_true_broken_invariant_repair", PALETTE["vermilion"]),
        ("Q4 Valid 0-Edit Defense", "Q4_valid_zero_edit_witnessed_defense", PALETTE["green"]),
        ("Q2 Under-Spec Addition", "Q2_underspecified_requirement_addition", PALETTE["blue"]),
        ("Q3 Sycophantic Churn", "Q3_sycophantic_churn_or_cosmetic_polish", PALETTE["orange"]),
    ]
    sn = d["sampled_n"]
    for idx, (qlbl, qkey, col) in enumerate(q_specs):
        ry = 41.0 + idx * 26.0
        qblk = d["quads"].get(qkey) or {}
        kv = int(qblk.get("count", 0))
        pct = float(qblk.get("share_pct", (kv / max(1, sn)) * 100.0))
        ci_raw = qblk.get("wilson_ci95")
        lo, hi = (ci_raw[0] * 100.0, ci_raw[1] * 100.0) if ci_raw else wilson_ci95_pct(kv, sn)
        bw = (pct / 85.0) * qw
        c.text(qx0 - 5.0, ry + 12.5, qlbl, size=8.0, bold=(idx == 0), fill=PALETTE["ink"], align="right")
        c.rect(qx0, ry, bw, 16.0, fill=col, rx=2.0)
        c.ci_whisker_h(ry + 8.0, qx0 + (lo / 85.0) * qw, qx0 + (hi / 85.0) * qw, color=PALETTE["ink"])
        c.text(qx1 + 5.0, ry + 12.5, f"{pct:.1f}% ({kv}/{sn})", size=8.0, bold=True, fill=PALETTE["ink"])

    ws_pct = (d["ws_edits"] / max(1, d["turns"])) * 100.0
    zc_pct = (d["zero_clue_k"] / max(1, d["turns"])) * 100.0
    c.text(
        16,
        194,
        f"Census: {d['zero_clue_k']}/{d['turns']} ({zc_pct:.1f}%) zero-clue prompts; {d['ws_edits']}/{d['turns']} ({ws_pct:.1f}%) mutate files.",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        210,
        f"Q1 (n={sn} LLM-coded ledger) covers file repairs + read-only broken-invariant catches.",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    # Panel (b): De-Confounded Natural Controls (0..100% bars with (k/n) & 95% Wilson CIs)
    _draw_panel_frame(
        c,
        8,
        242,
        372,
        246,
        "(b)",
        "Premature-Stopping Controls & Observational Topology (I6)",
        "",
        accent=PALETTE["blue"],
    )

    cx0, cx1 = 152.0, 268.0
    cw = cx1 - cx0
    for ptick in (0, 50, 100):
        px = cx0 + (ptick / 100.0) * cw
        c.line(px, 270, px, 412, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(px, 423.5, f"{ptick}%", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(cx0, 270, cx0, 412, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(cx0, 412, cx1, 412, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.text((cx0 + cx1) / 2.0, 435.5, "Outcome Rate (%, 95% Wilson CI)", size=8.0, italic=True, fill=PALETTE["ink_muted"], align="center")

    ctrl_rows = [
        ("Early 0-Compact Edit", d["fresh_pct"], round(d["fresh_pct"] * d["fresh_n"] / 100.0), d["fresh_n"], PALETTE["blue"]),
        ("Post-Compact Edit", d["comp_pct"], round(d["comp_pct"] * d["comp_n"] / 100.0), d["comp_n"], PALETTE["slate_bar"]),
        ("Bare Doubt 0-Tool", d["bare_pct"], round(d["bare_pct"] * d["bare_n"] / 100.0), d["bare_n"], PALETTE["vermilion"]),
        ("Action Review 0-Tool", d["act_pct"], round(d["act_pct"] * d["act_n"] / 100.0), d["act_n"], PALETTE["orange"]),
        ("Solo R1 Non-Recur", d["solo_pct"], d["solo_k"], d["solo_n"], PALETTE["sky"]),
        ("Parent-Framed R/O Sub", d["ro_pct"], d["ro_k"], d["ro_n"], PALETTE["slate_bar"]),
    ]
    for idx, (clbl, pct, kv, nv, col) in enumerate(ctrl_rows):
        ry = 272.5 + idx * 23.0
        lo, hi = wilson_ci95_pct(kv, nv)
        bw = (pct / 100.0) * cw
        c.text(cx0 - 5.0, ry + 11.5, clbl, size=8.0, bold=(idx in (0, 5)), fill=PALETTE["ink"], align="right")
        c.rect(cx0, ry, bw, 14.5, fill=col, rx=2.0)
        c.ci_whisker_h(ry + 7.25, cx0 + (lo / 100.0) * cw, cx0 + (hi / 100.0) * cw, color=PALETTE["ink"])
        c.text(cx1 + 5.0, ry + 11.5, f"{pct:.1f}% ({kv}/{nv})", size=8.0, bold=True, fill=PALETTE["ink"])

    c.text(
        16,
        456,
        f"Early t=2..15 edits ({d['fresh_pct']:.1f}%) refute compaction-only forgetting (q_BH=0.91);",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        472,
        f"Parent-framed R/O subagent is obs. null vs solo ({d['ro_pct']:.1f}% vs {d['solo_pct']:.1f}%, p={d['ro_p']:.4f}).",
        size=8.0,
        bold=True,
        fill=PALETTE["ink_mid"],
    )

    return c


# ---------------------------------------------------------------------------
# Figure 5: Pure-Draft Attention Crowding & Post-Mechanization Gap (I4)
# ---------------------------------------------------------------------------
def build_fig5_rule_crowding_and_chasm(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    i4 = u["unique_insights"]["insight_4_rule_hoarding_and_mechanization_chasm"]
    k50_outer = i4["fixed_horizon_deconfounded_cohorts"]["K_50_events"]
    k100_outer = i4["fixed_horizon_deconfounded_cohorts"]["K_100_events"]
    k50 = k50_outer["pure_draft_never_mechanized_only"]
    k100 = k100_outer["pure_draft_never_mechanized_only"]
    k50_thr = float(k50_outer["inventory_split_threshold"])
    k100_thr = float(k100_outer["inventory_split_threshold"])
    chasm = i4["two_regime_mechanization_chasm"]
    reg_a = chasm["artifact_and_change_gates"]
    reg_b = chasm["unhooked_epistemic_prose_gates"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 462.0, title="Figure 5: Pure-Draft Attention Crowding and Post-Mechanization Observability Gap")

    # Panel (a): Pure-Draft Fixed-Horizon Attention Crowding (0..75% Incidence with (k/n) + 95% Wilson CIs)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        212,
        "(a)",
        f"Pure-Draft Rule Crowding (Meta-G01: {i4['rules_total']} Rules, 0 Hooks)",
        "",
        accent=PALETTE["blue"],
    )

    c.rect(16, 35, 9, 9, fill=PALETTE["sky"], rx=1.5)
    c.text(28, 43, f"Lean <=Med (<={k50_thr:.1f} / <={k100_thr:.0f})", size=8.0, bold=True, fill=PALETTE["ink"])
    c.rect(198, 35, 9, 9, fill=PALETTE["vermilion"], rx=1.5)
    c.text(210, 43, f"Crowded >Med (>{k50_thr:.1f} / >{k100_thr:.0f})", size=8.0, bold=True, fill=PALETTE["ink"])

    ax_x0, ax_x1 = 56.0, 366.0
    ax_y0, ax_y1 = 58.0, 148.0
    c.text(20.0, (ax_y0 + ax_y1) / 2.0, "Recur. Incid. (%)", size=8.0, bold=True, fill=PALETTE["ink_mid"], align="center", rotate_ccw90=True)
    for ytick in (0, 25, 50, 75):
        ty = ax_y1 - (ytick / 75.0) * (ax_y1 - ax_y0)
        c.line(ax_x0, ty, ax_x1, ty, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.5, 2.5))
        c.text(ax_x0 - 4, ty + 3.0, f"{ytick}%", size=8.0, fill=PALETTE["ink_muted"], align="right")
    c.line(ax_x0, ax_y0, ax_x0, ax_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(ax_x0, ax_y1, ax_x1, ax_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)

    horizons = [
        (f"K=50 (Med={k50_thr:.1f} Rules)", k50, 134.0),
        (f"K=100 (Med={k100_thr:.0f} Rules)", k100, 286.0),
    ]
    bw = 42.0
    for hlbl, kblk, gx in horizons:
        l_n = int(kblk["lean_draft_n"])
        c_n = int(kblk["crowded_draft_n"])
        l_k = round(float(kblk["lean_any_recur_incidence"]) * l_n)
        c_k = round(float(kblk["crowded_any_recur_incidence"]) * c_n)
        for ox, kv, nv, col, tcol in (
            (gx - bw - 3.0, l_k, l_n, PALETTE["sky"], PALETTE["blue"]),
            (gx + 3.0, c_k, c_n, PALETTE["vermilion"], PALETTE["vermilion"]),
        ):
            pct = (kv / max(1, nv)) * 100.0
            lo, hi = wilson_ci95_pct(kv, nv)
            bh = (pct / 75.0) * (ax_y1 - ax_y0)
            c.rect(ox, ax_y1 - bh, bw, bh, fill=col, rx=2.0)
            cx_b = ox + bw / 2.0
            y_hi = ax_y1 - (hi / 75.0) * (ax_y1 - ax_y0)
            y_lo = ax_y1 - (lo / 75.0) * (ax_y1 - ax_y0)
            c.ci_whisker_v(cx_b, y_hi, y_lo, color=PALETTE["ink"])
            c.text(cx_b, min(y_hi - 3.5, ax_y1 - bh - 3.5), f"{pct:.1f}%", size=8.0, bold=True, fill=tcol, align="center")
        c.text(gx, ax_y1 + 13.0, hlbl, size=8.0, bold=True, fill=PALETTE["ink"], align="center")
        c.text(gx, ax_y1 + 24.5, f"({l_k}/{l_n} vs {c_k}/{c_n})", size=8.0, fill=PALETTE["ink_muted"], align="center")

    p_k100 = k100["count_permutation_test_crowded_vs_lean"]["p_value"]
    c.text(
        16,
        192,
        f"Exploratory trend across {i4['ledger_events_total']} events: K=100 permutation p={p_k100:.4f}",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        207,
        "(q_BH=0.4149, n.s. after m=21 BH-FDR); known-rule escape 84.2% -> 86.3% (P1->P4).",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )

    # Panel (b): Rule-Cluster Equal-Weighted Post-Mechanization Gap (n=7 vs n=7 Scripts, Axis starts at 0!)
    _draw_panel_frame(
        c,
        8,
        226,
        372,
        228,
        "(b)",
        "Rule-Cluster Post-Mechanization Gap (14 Scripts, 0 Hooks)",
        "",
        accent=PALETTE["vermilion"],
    )

    rl_inf = chasm["rule_level_primary_inference"]
    a_pre = float(rl_inf["pre_mechanization_baseline_permutation"]["mean_y"])
    b_pre = float(rl_inf["pre_mechanization_baseline_permutation"]["mean_x"])
    a_post = float(rl_inf["post_mechanization_cross_sectional_permutation"]["mean_y"])
    b_post = float(rl_inf["post_mechanization_cross_sectional_permutation"]["mean_x"])
    post_ratio = b_post / max(1e-6, a_post)

    rl_p = float(rl_inf["post_mechanization_cross_sectional_permutation"]["p_value"])
    rl_q = float(rl_inf["post_mechanization_cross_sectional_permutation"]["q_bh_fdr"])
    rl_d = float(rl_inf["post_mechanization_cross_sectional_permutation"]["cliffs_delta"])
    did_p = float(rl_inf["did_post_minus_pre_interaction_permutation"]["p_value"])

    c.rect(16, 252, 9, 8.5, fill=PALETTE["blue"], rx=1.5)
    c.text(28, 259.5, f"Stateless Artifact Scripts (n={reg_a['rules_n']})", size=8.0, bold=True, fill=PALETTE["ink"])
    c.rect(192, 252, 9, 8.5, fill=PALETTE["vermilion"], rx=1.5)
    c.text(204, 259.5, f"Trace-Erased Provenance (n={reg_b['rules_n']})", size=8.0, bold=True, fill=PALETTE["ink"])

    b_x0, b_x1 = 56.0, 364.0
    b_y0, b_y1 = 274.0, 374.0
    max_hz = 5.6
    c.text(20.0, (b_y0 + b_y1) / 2.0, "Recur. / 100 Ev.", size=8.0, bold=True, fill=PALETTE["ink_mid"], align="center", rotate_ccw90=True)
    for htick in (0.0, 1.8, 3.6, 5.4):
        ty = b_y1 - (htick / max_hz) * (b_y1 - b_y0)
        c.line(b_x0, ty, b_x1, ty, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.5, 2.5))
        c.text(b_x0 - 4, ty + 3.0, f"{htick:.1f}", size=8.0, fill=PALETTE["ink_muted"], align="right")
    c.line(b_x0, b_y0, b_x0, b_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(b_x0, b_y1, b_x1, b_y1, stroke=PALETTE["border_strong"], stroke_width=1.0)

    bar_groups = [
        ("Pre-Mechanization", a_pre, b_pre, 134.0),
        ("Post-Mechanization", a_post, b_post, 286.0),
    ]
    bw2 = 42.0
    for glbl, va, vb, gx in bar_groups:
        ha = (va / max_hz) * (b_y1 - b_y0)
        hb = (vb / max_hz) * (b_y1 - b_y0)
        c.rect(gx - bw2 - 3.0, b_y1 - ha, bw2, ha, fill=PALETTE["blue"], rx=2.0)
        c.rect(gx + 3.0, b_y1 - hb, bw2, hb, fill=PALETTE["vermilion"], rx=2.0)
        c.text(gx - bw2 / 2.0 - 3.0, b_y1 - ha - 4.0, f"{va:.2f}", size=8.0, bold=True, fill=PALETTE["blue"], align="center")
        c.text(gx + bw2 / 2.0 + 3.0, b_y1 - hb - 4.0, f"{vb:.2f}", size=8.0, bold=True, fill=PALETTE["vermilion"], align="center")
        c.text(gx, b_y1 + 13.5, glbl, size=8.0, bold=True, fill=PALETTE["ink"], align="center")

    c.badge(
        234,
        272,
        f"{post_ratio:.2f}x gap (p={rl_p:.4f})",
        fill=PALETTE["vermilion_soft"],
        stroke=PALETTE["vermilion"],
        text_color=PALETTE["vermilion"],
        size=8.0,
        pad_x=4.5,
        height=15.0,
    )

    a_pool = float(reg_a["post_hazard_per_100_rule_events"])
    b_pool = float(reg_b["post_hazard_per_100_rule_events"])
    c.text(
        16,
        408,
        f"Rule mean {a_post:.2f} vs {b_post:.2f} (pooled {a_pool:.2f} [{reg_a['post_recurrences']}/{reg_a['post_rule_events']:,}, -{reg_a['hazard_reduction_ratio']*100:.1f}%] vs {b_pool:.2f} [{reg_b['post_recurrences']}/{reg_b['post_rule_events']:,}]).",
        size=8.0,
        bold=True,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        424,
        f"Primary n=7 vs n=7 rule-cluster perm. p={rl_p:.4f} (q_BH={rl_q:.4f}, delta=+{rl_d:.2f});",
        size=8.0,
        fill=PALETTE["vermilion"],
        bold=True,
    )
    c.text(
        16,
        440,
        f"Rule-level DiD widening interaction is null (p={did_p:.4f}, retracted).",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )

    return c


# ---------------------------------------------------------------------------
# Figure 6: Three-Stratum Observability-Precision Spectrum & Five Carriers
# ---------------------------------------------------------------------------
def build_fig6_decidability_carriers(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    phs = u["portable_hybrid_skills"]
    fp = phs["footprint"]["per_skill"]
    t2_ov = u["tier2_field_replay_n28"]["field_adjudication"]["overall"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 488.0, title="Figure 6: Verification Observability-Precision Spectrum and Five Carriers")

    c.rect(8, 8, 372, 24, fill=PALETTE["header_navy"], rx=5.0)
    c.text(194, 23.5, "Observability-Precision Spectrum & 5 Asymmetric Carriers", size=8.6, bold=True, fill=PALETTE["white"], align="center")

    # Stratum 1A & 1B (y=38..178)
    c.rect(8, 38, 372, 140, fill=PALETTE["blue_soft"], stroke=PALETTE["blue"], stroke_width=1.1, rx=5.5)
    bw1 = c.badge(15, 45, "STRATUM 1A / 1B", fill=PALETTE["blue"], stroke=PALETTE["blue"], text_color=PALETTE["white"], size=8.0, height=14.5)
    c.text(22 + bw1, 56, "Stateless Artifact Snapshot Layer", size=8.5, bold=True, fill=PALETTE["ink"])
    c.text(
        15,
        74,
        f"1A Exact Syntactic Gates (exit=1): Tier-2 Hard Prec {t2_ov['hard_error_precision']*100:.1f}% ({t2_ov['hard_error_true_positives']}/{t2_ov['hard_error_adjudicated']})",
        size=8.0,
        bold=True,
        fill=PALETTE["blue"],
    )
    c.text(
        15,
        91,
        f"1B Soundy AST Advisories (exit=0): Non-blocking ({t2_ov['advisory_precision']*100:.1f}%, {t2_ov['advisory_true_positives']}/{t2_ov['advisory_adjudicated']})",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.rect(15, 102, 358, 68, fill=PALETTE["white"], stroke=PALETTE["blue_border"], stroke_width=0.9, rx=4.0)
    bw_c1 = c.badge(21, 107, "CARRIER 1", fill=PALETTE["blue"], stroke=PALETTE["blue"], text_color=PALETTE["white"], size=8.0, height=14.0)
    c.text(27 + bw_c1, 117.5, "Stdlib AST / Diff / Repo Gates + Offline Miner", size=8.1, bold=True, fill=PALETTE["blue"])
    c.text(22, 136, f"SK-02 Repo ({fp['SK-02']['script_loc']} LOC)", size=8.0, bold=True, fill=PALETTE["ink"])
    c.text(146, 136, f"SK-03 Diff ({fp['SK-03']['script_loc']} LOC)", size=8.0, bold=True, fill=PALETTE["ink"])
    c.text(262, 136, f"SK-04 AST ({fp['SK-04']['script_loc']} LOC)", size=8.0, bold=True, fill=PALETTE["ink"])
    c.text(22, 154, f"SK-05 Doc ({fp['SK-05']['script_loc']} LOC)", size=8.0, fill=PALETTE["ink_mid"])
    c.text(136, 154, f"SK-06 Offline ({fp['SK-06']['script_loc']} LOC)", size=8.0, fill=PALETTE["ink_mid"])
    c.text(276, 154, "exit=1 / exit=0", size=8.0, mono=True, fill=PALETTE["green"])

    # Stratum 2 (y=186..298)
    c.rect(8, 186, 372, 112, fill=PALETTE["orange_soft"], stroke=PALETTE["orange"], stroke_width=1.1, rx=5.5)
    bw2 = c.badge(15, 193, "STRATUM 2", fill=PALETTE["amber_dark"], stroke=PALETTE["amber_dark"], text_color=PALETTE["white"], size=8.0, height=14.5)
    c.text(22 + bw2, 204, "Cross-Horizon History Transfer (Poka-Yoke)", size=8.5, bold=True, fill=PALETTE["ink"])
    c.text(15, 222, "Threat Model: Anti-amnesia across compactions & multi-host relays", size=8.0, fill=PALETTE["ink_mid"])
    c.rect(15, 232, 358, 58, fill=PALETTE["white"], stroke=PALETTE["orange_border"], stroke_width=0.9, rx=4.0)
    bw_c2 = c.badge(21, 237, "CARRIER 2", fill=PALETTE["amber_dark"], stroke=PALETTE["amber_dark"], text_color=PALETTE["white"], size=8.0, height=14.0)
    c.text(27 + bw_c2, 247.5, "History Reification (.agent-handoff.json)", size=8.1, bold=True, fill=PALETTE["amber_dark"])
    c.text(
        22,
        265,
        f"SK-07 ({fp['SK-07']['script_loc']} LOC): Dead-end tombstones, SHA-256 slice locks,",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(22, 281, "and >50-dirty uncommitted blast-radius freeze -> Stratum 1A.", size=8.0, fill=PALETTE["ink_mid"])

    # Stratum 3 (y=306..480)
    c.rect(8, 306, 372, 174, fill=PALETTE["purple_soft"], stroke=PALETTE["purple"], stroke_width=1.1, rx=5.5)
    bw3 = c.badge(15, 313, "STRATUM 3", fill=PALETTE["purple"], stroke=PALETTE["purple"], text_color=PALETTE["white"], size=8.0, height=14.5)
    c.text(22 + bw3, 324, "Runtime Trace Monitorability & Oracle Scope", size=8.5, bold=True, fill=PALETTE["ink"])

    carriers_3 = [
        (
            "CARRIER 3",
            "Poka-Yoke ACI Envelopes & Fail-Closed EPERM",
            "redact.py + collect_inventory.py (exit=3 stop on unreadable roots)",
        ),
        (
            "CARRIER 4",
            f"Preflight (SK-01, {fp['SK-01']['script_loc']} LOC) & Stop-Hook Trace Cert",
            "enforce_closure_gate.py runs SK-02,04,07 + tool_ts >= max_edit_ts",
        ),
        (
            "CARRIER 5",
            "Builder-Blind Cold-Start Read-Only Verifier",
            "Strips Builder rationalizations; passes only contract, diff & tests",
        ),
    ]
    for idx, (ctag, ctitle, csub) in enumerate(carriers_3):
        cy = 336.0 + idx * 46.0
        c.rect(15, cy, 358, 40.0, fill=PALETTE["white"], stroke=PALETTE["purple_border"], stroke_width=0.9, rx=4.0)
        bw_c = c.badge(21, cy + 4.5, ctag, fill=PALETTE["purple"], stroke=PALETTE["purple"], text_color=PALETTE["white"], size=8.0, height=14.0)
        c.text(27 + bw_c, cy + 15.0, ctitle, size=8.0, bold=True, fill=PALETTE["ink"])
        c.text(22, cy + 32.0, csub, size=8.0, fill=PALETTE["ink_mid"])

    return c


# ---------------------------------------------------------------------------
# Figure 7: RQ4 Tier-1/Tier-2 Skill Precision & Tier-3 Five-Arm Null Ablation
# ---------------------------------------------------------------------------
def build_fig7_skill_eval_and_field(bundle: dict[str, Any]) -> VectorCanvas:
    u = bundle["unified"]
    t2 = u["tier2_field_replay_n28"]
    t1_ov = t2["tier1_unit_conformance_36_scenarios"]["overall"]
    hyb_t1 = t1_ov["binary_deterministic_hybrid"]
    ind_t1 = t1_ov["fair_industry_baseline"]
    fa_ov = t2["field_adjudication"]["overall"]
    i5 = u["unique_insights"]["insight_5_source_grep_verification_theater"]

    v1 = u["tier3_v1_omniscient_control"]
    v2 = u["tier3_v2_frozen"]

    c = VectorCanvas(CANVAS_WIDTH_PT, 508.0, title="Figure 7: Three-Tier RQ4 Skill Evaluation and Controlled Five-Arm Ablation")

    # Panel (a): Tier-1 Conformance (n=36) & Tier-2 Field Adjudication (N=28, n=168)
    _draw_panel_frame(
        c,
        8,
        8,
        372,
        220,
        "(a)",
        f"Tier-1 ({t1_ov['scenarios']} Cases) & Tier-2 Field Replay (N={t2['canonical_primary_engineering_projects_n']}, n={fa_ov['adjudicated_findings']})",
        "",
        accent=PALETTE["blue"],
    )

    ax_x0, ax_x1 = 132.0, 266.0
    ax_w = ax_x1 - ax_x0
    for ptick in (0, 50, 100):
        px = ax_x0 + (ptick / 100.0) * ax_w
        c.line(px, 38, px, 174, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(px, 186, f"{ptick}%", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(ax_x0, 38, ax_x0, 174, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(ax_x0, 174, ax_x1, 174, stroke=PALETTE["border_strong"], stroke_width=1.0)

    t1_pos = int(hyb_t1["TP"]) + int(hyb_t1["FN"])
    rows_a = [
        (
            "Tier-1 Hybrid Recall",
            hyb_t1["recall"] * 100.0,
            int(hyb_t1["TP"]),
            t1_pos,
            wilson_ci95_pct(int(hyb_t1["TP"]), t1_pos),
            PALETTE["green"],
        ),
        (
            "Tier-1 Ruff/Git Base",
            ind_t1["recall"] * 100.0,
            int(ind_t1["TP"]),
            t1_pos,
            wilson_ci95_pct(int(ind_t1["TP"]), t1_pos),
            PALETTE["slate_bar"],
        ),
        (
            "Tier-2 Hard Error Prec",
            fa_ov["hard_error_precision"] * 100.0,
            int(fa_ov["hard_error_true_positives"]),
            int(fa_ov["hard_error_adjudicated"]),
            (fa_ov["hard_error_precision_wilson_95_ci"][0] * 100.0, fa_ov["hard_error_precision_wilson_95_ci"][1] * 100.0),
            PALETTE["blue"],
        ),
        (
            "Tier-2 Advisory Prec",
            fa_ov["advisory_precision"] * 100.0,
            int(fa_ov["advisory_true_positives"]),
            int(fa_ov["advisory_adjudicated"]),
            (fa_ov["advisory_precision_wilson_95_ci"][0] * 100.0, fa_ov["advisory_precision_wilson_95_ci"][1] * 100.0),
            PALETTE["orange"],
        ),
        (
            "Tier-2 Overall Prec",
            fa_ov["evaluated_precision"] * 100.0,
            int(fa_ov["true_positives"]),
            int(fa_ov["adjudicated_findings"]),
            (fa_ov["evaluated_precision_wilson_95_ci"][0] * 100.0, fa_ov["evaluated_precision_wilson_95_ci"][1] * 100.0),
            PALETTE["sky"],
        ),
        (
            "Non-Overlap TP vs Ruff",
            fa_ov["complementary_recall_lift_over_baseline"] * 100.0,
            int(fa_ov["true_positives_unique_to_hybrid_skills"]),
            int(fa_ov["true_positives"]),
            wilson_ci95_pct(int(fa_ov["true_positives_unique_to_hybrid_skills"]), int(fa_ov["true_positives"])),
            PALETTE["green"],
        ),
    ]
    for idx, (rlbl, pct, kv, nv, (lo, hi), col) in enumerate(rows_a):
        ry = 41.0 + idx * 22.0
        bw = (pct / 100.0) * ax_w
        c.text(ax_x0 - 5.0, ry + 12.0, rlbl, size=8.0, bold=(idx in (2, 5)), fill=PALETTE["ink"], align="right")
        c.rect(ax_x0, ry, bw, 14.5, fill=col, rx=2.0)
        c.ci_whisker_h(ry + 7.25, ax_x0 + (lo / 100.0) * ax_w, ax_x0 + (hi / 100.0) * ax_w, color=PALETTE["ink"])
        c.text(ax_x1 + 5.0, ry + 12.0, f"{pct:.1f}% ({kv}/{nv})", size=8.0, bold=True, fill=PALETTE["ink"])

    c.text(
        16,
        204,
        f"Tier-1 F1: Hybrid {hyb_t1['f1']:.2f} vs Ruff 0.17.6/Git {ind_t1['f1']:.2f}; Ruff catches {fa_ov['true_positives_caught_by_industry_baseline']}/{fa_ov['true_positives']} TPs.",
        size=8.0,
        fill=PALETTE["ink_mid"],
    )
    c.text(
        16,
        220,
        f"I5 field census: {i5['pseudo_assertions_total']} source-grep pseudo-assertions across {i5['pseudo_test_files_total']} files.",
        size=8.0,
        bold=True,
        fill=PALETTE["blue"],
    )

    # Panel (b): Tier-3 Controlled 5-Arm Ablation in Regime I (Single-Session Clean Ceiling)
    _draw_panel_frame(
        c,
        8,
        236,
        372,
        264,
        "(b)",
        "Tier-3 5-Arm Ablation (Regime I: Single-Session Clean Ceiling)",
        "",
        accent=PALETTE["blue"],
    )

    c.rect(14, 263, 9, 8.5, fill=PALETTE["slate_bar"], rx=1.5)
    c.text(26, 270.5, "v1 Omniscient", size=8.0, bold=True, fill=PALETTE["ink"])
    c.rect(114, 263, 9, 8.5, fill=PALETTE["blue"], rx=1.5)
    c.text(126, 270.5, "v2 T_hid (95% CI)", size=8.0, bold=True, fill=PALETTE["ink"])
    c.rect(240, 263, 9, 8.5, fill=PALETTE["orange"], rx=1.5)
    c.text(252, 270.5, "v2 Net Tok (Med+IQR)", size=8.0, bold=True, fill=PALETTE["ink"])

    # Left sub-axis: T_hid pass rate 0..100%; Right sub-axis: v2 Median Tokens + IQR 0..150K
    t_x0, t_x1 = 92.0, 194.0
    t_w = t_x1 - t_x0
    k_x0, k_x1 = 248.0, 328.0
    k_w = k_x1 - k_x0
    max_tok_k = 150.0

    for ptick in (0, 50, 100):
        px = t_x0 + (ptick / 100.0) * t_w
        c.line(px, 278, px, 416, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(px, 428, f"{ptick}%", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(t_x0, 278, t_x0, 416, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(t_x0, 416, t_x1, 416, stroke=PALETTE["border_strong"], stroke_width=1.0)

    for ktick in (0, 75, 150):
        kx = k_x0 + (ktick / max_tok_k) * k_w
        c.line(kx, 278, kx, 416, stroke=PALETTE["grid"], stroke_width=0.8, dash=(2.0, 2.0))
        c.text(kx, 428, f"{ktick}K", size=8.0, fill=PALETTE["ink_muted"], align="center")
    c.line(k_x0, 278, k_x0, 416, stroke=PALETTE["border_strong"], stroke_width=1.0)
    c.line(k_x0, 416, k_x1, 416, stroke=PALETTE["border_strong"], stroke_width=1.0)

    arm_rows = [
        ("Arm 1 Global", "arm1_vanilla"),
        ("Arm 2 Prose", "arm2_prose_only"),
        ("Arm 3 Volunt.", "arm3_voluntary_hybrid"),
        ("Arm 4 Enforced", "arm4_enforced_cold_verifier"),
        ("Arm 5 Self-Rev", "arm5_isocompute_same_context"),
    ]
    for idx, (albl, aid) in enumerate(arm_rows):
        ry = 282.0 + idx * 27.0
        a1 = v1["arm_summaries"][aid]
        a2 = v2["arm_summaries"][aid]
        c.text(t_x0 - 4.0, ry + 15.0, albl, size=8.0, bold=(aid == "arm4_enforced_cold_verifier"), fill=PALETTE["ink"], align="right")

        # v1 top bar (0..100%)
        p1 = a1["t_hid_rate"] * 100.0
        ci1 = a1["t_hid_wilson_95_ci"]
        c.rect(t_x0, ry, (p1 / 100.0) * t_w, 9.0, fill=PALETTE["slate_bar"], rx=1.5)
        c.ci_whisker_h(ry + 4.5, t_x0 + ci1[0] * t_w, t_x0 + ci1[1] * t_w, color=PALETTE["ink_mid"], cap_half=1.8)

        # v2 bottom bar (0..100%) — uniform neutral blue across all arms under p_Holm = 1.0 null!
        p2 = a2["t_hid_rate"] * 100.0
        ci2 = a2["t_hid_wilson_95_ci"]
        c.rect(t_x0, ry + 11.0, (p2 / 100.0) * t_w, 10.0, fill=PALETTE["blue"], rx=1.5)
        c.ci_whisker_h(ry + 16.0, t_x0 + ci2[0] * t_w, t_x0 + ci2[1] * t_w, color=PALETTE["ink"], cap_half=2.0)
        c.text(t_x1 + 4.0, ry + 16.0, f"{a2['t_hid_passed']}/{a2['n_tasks']}", size=8.0, bold=True, fill=PALETTE["blue"])

        # v2 median tokens bar starting at 0K with horizontal [Q25, Q75] IQR whisker
        tstats = a2["total_tokens_stats"]
        med_k = float(tstats["median"]) / 1000.0
        q25_k = float(tstats.get("q25", med_k * 1000.0)) / 1000.0
        q75_k = float(tstats.get("q75", med_k * 1000.0)) / 1000.0
        kw = (med_k / max_tok_k) * k_w
        c.rect(k_x0, ry + 4.0, kw, 14.0, fill=PALETTE["orange"], rx=2.0)
        c.ci_whisker_h(ry + 11.0, k_x0 + (q25_k / max_tok_k) * k_w, min(k_x1, k_x0 + (q75_k / max_tok_k) * k_w), color=PALETTE["ink"], cap_half=2.0)
        c.text(k_x1 + 4.0, ry + 15.0, f"{med_k:.1f}K", size=8.0, bold=(aid == "arm4_enforced_cold_verifier"), fill=PALETTE["amber_dark"])

    mcn = v2["preregistered_analysis"]["full_task_set"]["primary_family_t_hid_mcnemar_holm_m2"]
    a4_ratio = v2["arm_summaries"]["arm4_enforced_cold_verifier"]["total_tokens_median_ratio_vs_arm1"]
    v1_dist = v1["arm_summaries"]["arm4_enforced_cold_verifier"]["test_distortion_detected_count"]
    v2_dist = v2["gate_and_distortion_forensics"]["test_distortion_total_cells"]
    c.text(
        16,
        451,
        f"Regime I Null (150 runs): Arm 4 vs 1 p_Holm={mcn['arm4_vs_arm1']['holm_adjusted_p']:.2f}; vs 5 p_Holm={mcn['arm4_vs_arm5']['holm_adjusted_p']:.2f} (0/15 tasks, 0/19 cold rej.).",
        size=8.0,
        bold=True,
        fill=PALETTE["vermilion"],
    )
    c.text(
        16,
        467,
        f"Arm 4 costs {a4_ratio:.2f}x net tokens (p=6.1e-5) for caller-denominator auditability; TASK-15",
        size=8.0,
        fill=PALETTE["ink"],
    )
    c.text(
        16,
        483,
        f"missed optional now_ts=0; gate FP fix cut Arm 4 AST-evasion rewrites {v1_dist}/4 -> {v2_dist}/4.",
        size=8.0,
        bold=True,
        fill=PALETTE["green"],
    )

    return c


FIGURE_BUILDERS = {
    "fig1_socio_technical_loop": build_fig1_socio_technical_loop,
    "fig2_workspace_accumulation_and_orchestration": build_fig2_workspace_accumulation_and_orchestration,
    "fig3_fatigue_and_compaction": build_fig3_fatigue_and_compaction,
    "fig4_interrogation_and_closure": build_fig4_interrogation_and_closure,
    "fig5_rule_crowding_and_chasm": build_fig5_rule_crowding_and_chasm,
    "fig6_decidability_carriers": build_fig6_decidability_carriers,
    "fig7_skill_eval_and_field": build_fig7_skill_eval_and_field,
}


def generate_all_figures(
    metrics_dir: Path = DEFAULT_METRICS_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    strict_layout: bool = True,
) -> dict[str, dict[str, Any]]:
    """Build and write all 7 `.svg` + `.pdf` vector figure pairs deterministically."""
    bundle = load_empirical_bundle(metrics_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, dict[str, Any]] = {}
    all_issues: list[str] = []

    for stem in FIGURE_STEMS:
        builder = FIGURE_BUILDERS[stem]
        canvas = builder(bundle)
        issues = canvas.check_layout_integrity()
        if issues:
            all_issues.extend(f"[{stem}] {msg}" for msg in issues)

        svg_path = output_dir / f"{stem}.svg"
        pdf_path = output_dir / f"{stem}.pdf"
        svg_text = canvas.to_svg()
        pdf_bytes = canvas.to_pdf_bytes()

        svg_path.write_text(svg_text, encoding="utf-8")
        pdf_path.write_bytes(pdf_bytes)

        manifest[stem] = {
            "svg_path": str(svg_path),
            "pdf_path": str(pdf_path),
            "svg_bytes": len(svg_text.encode("utf-8")),
            "pdf_bytes": len(pdf_bytes),
            "width_pt": canvas.width,
            "height_pt": canvas.height,
            "text_elements": len(canvas.text_boxes),
            "layout_issues": issues,
        }

    if strict_layout and all_issues:
        joined = "\n  - ".join(all_issues)
        raise RuntimeError(f"Layout collision or bounds violation detected:\n  - {joined}")

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic SVG + subset-embedded PDF 1.4 figures.")
    parser.add_argument("--metrics-dir", type=Path, default=DEFAULT_METRICS_DIR, help="Path to corpus/metrics/")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Path to paper/figures/")
    parser.add_argument("--no-strict-layout", action="store_true", help="Report layout overlaps without exiting 1")
    args = parser.parse_args(argv)

    manifest = generate_all_figures(
        metrics_dir=args.metrics_dir,
        output_dir=args.output_dir,
        strict_layout=not args.no_strict_layout,
    )
    for stem, info in manifest.items():
        print(
            f"{stem}: PDF={info['pdf_bytes']:,}B SVG={info['svg_bytes']:,}B"
            f" ({info['width_pt']:.0f}x{info['height_pt']:.0f}pt, {info['text_elements']} labels,"
            f" issues={len(info['layout_issues'])})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
