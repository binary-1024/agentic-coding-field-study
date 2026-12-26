#!/usr/bin/env python3
"""Generate Chinese large-font data journalism SVGs and high-DPI WeChat PNGs for `paper/tech-blog-zh.md`.

Reads empirical metrics directly from `corpus/metrics/unified_empirical_summary.json`,
emits 6 crisp 1040px-wide Chinese vector figures under `paper/assets/fig_blog_1..6_*.svg`
(preserving `paper/figures/fig1..7.{svg,pdf}` untouched for LaTeX/arXiv builds),
verifies XML validity, layout bounds/collision hygiene, redaction idempotence, and
zero forbidden terminology, and rasterizes all 7 blog figures (including
`paper/assets/fig_ch7_low_touch_workflow.svg`) to `@2x` 2080px PNGs under
`paper/assets/png/` via `rsvg-convert` when available.
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import redact_text  # noqa: E402

DEFAULT_SUMMARY_PATH = REPO_ROOT / "corpus" / "metrics" / "unified_empirical_summary.json"
DEFAULT_ASSETS_DIR = REPO_ROOT / "paper" / "assets"
DEFAULT_PNG_SUBDIR = "png"

CANVAS_W = 1040
MIN_FONT_PX = 10.5

FONT_SANS = "'PingFang SC', 'Hiragino Sans GB', 'Noto Sans CJK SC', 'Microsoft YaHei', sans-serif"
FONT_MONO = "'SF Mono', 'Menlo', 'Monaco', monospace"

FORBIDDEN_SUBSTRINGS: tuple[str, ...] = (
    "phase transition",
    "epistemic closure",
    "orthogonal",
    "macro law",
    "dark matter",
    "proof-carrying",
    "相变",
    "正交",
    "认识论闭合",
    "宏观定律",
    "携带证明",
    "暗物质",
    "agy-toc",
)

COLORS: dict[str, str] = {
    "white": "#FFFFFF",
    "navy": "#0F172A",
    "slate_800": "#1E293B",
    "slate_700": "#334155",
    "slate_600": "#475569",
    "slate_500": "#64748B",
    "slate_400": "#94A3B8",
    "slate_300": "#CBD5E1",
    "slate_200": "#E2E8F0",
    "slate_100": "#F1F5F9",
    "slate_50": "#F8FAFC",
    "blue_700": "#0369A1",
    "blue_600": "#0284C7",
    "blue_400": "#38BDF8",
    "blue_200": "#BAE6FD",
    "blue_100": "#E0F2FE",
    "blue_50": "#F0F9FF",
    "emerald_800": "#065F46",
    "emerald_700": "#047857",
    "emerald_600": "#059669",
    "emerald_300": "#6EE7B7",
    "emerald_200": "#A7F3D0",
    "emerald_100": "#D1FAE5",
    "emerald_50": "#ECFDF5",
    "teal_600": "#0D9488",
    "amber_800": "#92400E",
    "amber_700": "#B45309",
    "amber_600": "#D97706",
    "amber_500": "#F59E0B",
    "amber_300": "#FCD34D",
    "amber_50": "#FFFBEB",
    "red_700": "#B91C1C",
    "red_600": "#DC2626",
    "red_400": "#F87171",
    "red_300": "#FCA5A5",
    "red_50": "#FEF2F2",
}


def esc(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def wilson_ci95_pct(k: int, n: int) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    z2 = z * z
    p = k / n
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))) / denom
    return (max(0.0, (center - half) * 100.0), min(100.0, (center + half) * 100.0))


def estimate_text_width_px(text: str, size: float, mono: bool = False) -> float:
    w = 0.0
    for ch in text:
        cp = ord(ch)
        if cp > 0x2E7F:
            w += 1.02 * size
        elif mono:
            w += 0.61 * size
        elif ch in "MW@%":
            w += 0.78 * size
        elif ch in "il.,:;|!()[] ":
            w += 0.34 * size
        else:
            w += 0.56 * size
    return w


@dataclass(frozen=True)
class BBox:
    x0: float
    y0: float
    x1: float
    y1: float
    label: str
    size: float


class BlogSvgCanvas:
    """Clean SVG 1.1 builder matching `paper/assets/fig_ch7_low_touch_workflow.svg` design."""

    def __init__(self, width: int, height: int, title: str) -> None:
        self.width = width
        self.height = height
        self.title = title
        self.ops: list[str] = []
        self.bboxes: list[BBox] = []
        # Outer white rounded frame
        self.ops.append(f'<rect x="0" y="0" width="{width}" height="{height}" rx="10" fill="{COLORS["white"]}"/>')
        self.ops.append(
            f'<rect x="0.75" y="0.75" width="{width - 1.5:.2f}" height="{height - 1.5:.2f}"'
            f' rx="9.5" fill="none" stroke="{COLORS["slate_200"]}" stroke-width="1.2"/>'
        )

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: str = "none",
        stroke: str | None = None,
        stroke_width: float = 1.2,
        rx: float = 0.0,
        dash: str | None = None,
        shadow: bool = False,
    ) -> None:
        attrs = [f'x="{x:.1f}"', f'y="{y:.1f}"', f'width="{w:.1f}"', f'height="{h:.1f}"']
        if rx > 0:
            attrs.append(f'rx="{rx:.1f}"')
        attrs.append(f'fill="{fill}"')
        if stroke:
            attrs.append(f'stroke="{stroke}"')
            attrs.append(f'stroke-width="{stroke_width:.2f}"')
        if dash:
            attrs.append(f'stroke-dasharray="{dash}"')
        if shadow:
            attrs.append('filter="url(#cardShadow)"')
        self.ops.append(f"<rect {' '.join(attrs)}/>")

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        stroke: str = COLORS["slate_300"],
        stroke_width: float = 1.2,
        dash: str | None = None,
        marker_end: str | None = None,
    ) -> None:
        attrs = [
            f'x1="{x1:.1f}"',
            f'y1="{y1:.1f}"',
            f'x2="{x2:.1f}"',
            f'y2="{y2:.1f}"',
            f'stroke="{stroke}"',
            f'stroke-width="{stroke_width:.2f}"',
        ]
        if dash:
            attrs.append(f'stroke-dasharray="{dash}"')
        if marker_end:
            attrs.append(f'marker-end="url(#{marker_end})"')
        self.ops.append(f"<line {' '.join(attrs)}/>")

    def polyline(
        self,
        pts: list[tuple[float, float]],
        *,
        stroke: str,
        stroke_width: float = 2.4,
        dash: str | None = None,
    ) -> None:
        pstr = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        self.ops.append(
            f'<polyline points="{pstr}" fill="none" stroke="{stroke}"'
            f' stroke-width="{stroke_width:.2f}" stroke-linecap="round" stroke-linejoin="round"{dash_attr}/>'
        )

    def circle(
        self,
        cx: float,
        cy: float,
        r: float,
        *,
        fill: str,
        stroke: str | None = None,
        stroke_width: float = 1.5,
    ) -> None:
        s_attr = f' stroke="{stroke}" stroke-width="{stroke_width:.2f}"' if stroke else ""
        self.ops.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{fill}"{s_attr}/>')

    def whisker_h(self, cy: float, x_lo: float, x_hi: float, color: str = COLORS["slate_700"]) -> None:
        self.line(x_lo, cy, x_hi, cy, stroke=color, stroke_width=1.3)
        self.line(x_lo, cy - 3.8, x_lo, cy + 3.8, stroke=color, stroke_width=1.3)
        self.line(x_hi, cy - 3.8, x_hi, cy + 3.8, stroke=color, stroke_width=1.3)

    def whisker_v(self, cx: float, y_hi: float, y_lo: float, color: str = COLORS["slate_700"]) -> None:
        self.line(cx, y_hi, cx, y_lo, stroke=color, stroke_width=1.3)
        self.line(cx - 4.0, y_hi, cx + 4.0, y_hi, stroke=color, stroke_width=1.3)
        self.line(cx - 4.0, y_lo, cx + 4.0, y_lo, stroke=color, stroke_width=1.3)

    def text(
        self,
        x: float,
        y: float,
        content: str,
        *,
        size: float = 12.0,
        fill: str = COLORS["navy"],
        weight: int = 400,
        anchor: str = "start",
        mono: bool = False,
        track: bool = True,
    ) -> BBox:
        if size < MIN_FONT_PX - 1e-6:
            raise ValueError(f"Font size {size}px < {MIN_FONT_PX}px minimum on {content!r}")
        ff = FONT_MONO if mono else FONT_SANS
        fw_attr = f' font-weight="{weight}"' if weight != 400 else ""
        self.ops.append(
            f'<text x="{x:.1f}" y="{y:.1f}" font-family="{ff}" font-size="{size:.1f}"'
            f'{fw_attr} fill="{fill}" text-anchor="{anchor}">{esc(content)}</text>'
        )
        est_w = estimate_text_width_px(content, size, mono=mono)
        if anchor == "start":
            x0, x1 = x, x + est_w
        elif anchor == "middle":
            x0, x1 = x - est_w / 2.0, x + est_w / 2.0
        elif anchor == "end":
            x0, x1 = x - est_w, x
        else:
            raise ValueError(f"Unknown anchor {anchor}")
        bb = BBox(x0, y - 0.78 * size, x1, y + 0.16 * size, content, size)
        if track:
            self.bboxes.append(bb)
        return bb

    def pill(
        self,
        x: float,
        y: float,
        h: float,
        label: str,
        *,
        fill: str,
        text_color: str,
        stroke: str | None = None,
        size: float = 11.2,
        pad_x: float = 10.0,
        rx: float | None = None,
        mono: bool = False,
    ) -> float:
        tw = estimate_text_width_px(label, size, mono=mono)
        w = tw + 2.0 * pad_x
        rad = (h / 2.0) if rx is None else rx
        self.rect(x, y, w, h, fill=fill, stroke=stroke, stroke_width=1.0, rx=rad)
        self.text(x + w / 2.0, y + h * 0.69, label, size=size, fill=text_color, weight=700, anchor="middle", mono=mono)
        return w

    def header_banner(self, title: str, subtitle: str = "") -> None:
        self.rect(24, 16, 992, 46 if not subtitle else 58, fill=COLORS["navy"], rx=9, shadow=True)
        if not subtitle:
            self.text(42, 44.5, title, size=15.0, fill=COLORS["white"], weight=700)
        else:
            self.text(42, 39.5, title, size=14.8, fill=COLORS["white"], weight=700)
            self.text(42, 59.5, subtitle, size=11.5, fill=COLORS["slate_300"], weight=400)

    def panel(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        tag: str,
        title: str,
        *,
        accent: str = COLORS["blue_600"],
    ) -> None:
        self.rect(x, y, w, h, fill=COLORS["white"], stroke=COLORS["slate_200"], stroke_width=1.3, rx=9, shadow=True)
        self.rect(x, y, w, 38, fill=COLORS["slate_100"], stroke=COLORS["slate_200"], stroke_width=1.0, rx=9)
        self.rect(x + 1, y + 30, w - 2, 8, fill=COLORS["slate_100"])
        self.line(x, y + 38, x + w, y + 38, stroke=COLORS["slate_200"], stroke_width=1.1)
        pw = self.pill(x + 12, y + 8, 22, tag, fill=accent, text_color=COLORS["white"], size=11.0, pad_x=8.5, rx=5)
        self.text(x + 20 + pw, y + 24.5, title, size=13.2, fill=COLORS["navy"], weight=700)

    def check_integrity(self) -> list[str]:
        issues: list[str] = []
        for idx, b in enumerate(self.bboxes):
            if b.x0 < 4.0 or b.y0 < 4.0 or b.x1 > self.width - 4.0 or b.y1 > self.height - 4.0:
                issues.append(
                    f"Out-of-bounds text #{idx} {b.label!r}: ({b.x0:.1f},{b.y0:.1f})-({b.x1:.1f},{b.y1:.1f})"
                    f" in {self.width}x{self.height}"
                )
        n = len(self.bboxes)
        for i in range(n):
            a = self.bboxes[i]
            for j in range(i + 1, n):
                b = self.bboxes[j]
                ix = min(a.x1, b.x1) - max(a.x0, b.x0)
                iy = min(a.y1, b.y1) - max(a.y0, b.y0)
                if ix > 3.0 and iy > 2.2:
                    issues.append(f"Overlap ({ix:.1f}x{iy:.1f}px): {a.label!r} vs {b.label!r}")
        return issues

    def to_svg(self) -> str:
        defs = """  <defs>
    <filter id="cardShadow" x="-3%" y="-3%" width="106%" height="110%">
      <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#0F172A" flood-opacity="0.05"/>
    </filter>
    <marker id="arrowSlate" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.2" markerHeight="6.2" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#475569"/>
    </marker>
    <marker id="arrowGreen" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.2" markerHeight="6.2" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#059669"/>
    </marker>
    <marker id="arrowAmber" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.2" markerHeight="6.2" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#D97706"/>
    </marker>
    <marker id="arrowBlue" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.2" markerHeight="6.2" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#0284C7"/>
    </marker>
    <marker id="arrowRed" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.2" markerHeight="6.2" orient="auto-start-reverse">
      <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="#DC2626"/>
    </marker>
  </defs>"""
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" viewBox="0 0 {self.width} {self.height}">',
            f"  <title>{esc(self.title)}</title>",
            defs,
            *(f"  {op}" for op in self.ops),
            "</svg>",
            "",
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Figure 1: Corpus Scale & Verification-Stopping Asymmetry Loop (Ch. 1)
# ---------------------------------------------------------------------------
def build_fig_blog_1_asymmetry_loop(u: dict[str, Any]) -> BlogSvgCanvas:
    ov = u["corpus_overview"]
    cat = u["cross_agent_totals"]
    t3 = u["tier3_controlled_ablation"]
    i1_surv = u["unique_insights"]["insight_1_sub_commit_dark_matter"]["aci_granularity_vs_vcs_untracked_mass"][
        "surviving_vcs_untracked_and_uncommitted_mass_primary_28"
    ]
    i3_paired = u["unique_insights"]["insight_3_supervisory_fatigue_and_compaction"]["claude_code_within_session_ge20"]
    i4 = u["unique_insights"]["insight_4_rule_hoarding_and_mechanization_chasm"]
    i5 = u["unique_insights"]["insight_5_source_grep_verification_theater"]
    i6 = u["unique_insights"]["insight_6_premature_stopping_and_interrogation_tax"]["corpus_totals"]

    uncomm_pct = float(i1_surv["uncommitted_code_file_share_of_primary_28"]) * 100.0
    late_nudge_pct = float(i3_paired["buckets"]["turns_21_plus"]["bare_nudge_share_mean"]) * 100.0
    q4_esc_pct = float(i4["equal_event_quartiles"][3]["known_rule_escape_rate"]) * 100.0
    edit_yield_pct = (int(i6["workspace_artifact_edit_rounds_total"]) / int(i6["interrogation_turns_total"])) * 100.0

    c = BlogSvgCanvas(CANVAS_W, 472, "研究全景：从 18.44 GiB 现场日志取证到“报错有人拦、交卷没人管”的非对称机制")
    c.header_banner(
        f"{ov['total_gib']:.2f} GiB 本机日志取证全景：为什么编程 Agent“报错有人拦，交卷没人管”",
    )

    # Row 1: 4 metric foundation cards (y=74..140)
    cards_top = [
        (
            f"{ov['total_gib']:.2f} GiB 原始现场日志",
            f"{ov['active_dialogue_months_spanned']} 个月 ({ov['active_dialogue_days_spanned']} 天) · {ov['files_total']:,} 个文件",
            COLORS["blue_50"],
            COLORS["blue_200"],
            COLORS["blue_700"],
        ),
        (
            f"{cat['tool_calls_parsed_total']:,} 次去重工具调用",
            "Cursor / Claude / Codex / Antigravity",
            COLORS["slate_50"],
            COLORS["slate_300"],
            COLORS["navy"],
        ),
        (
            f"{ov['canonical_primary_engineering_projects_n']} 个独立主工程项目",
            f"45 目录去重 · {cat['context_compactions_auto_total']:,} 次自动压缩",
            COLORS["slate_50"],
            COLORS["slate_300"],
            COLORS["navy"],
        ),
        (
            f"{t3['total_authentic_cells']} 组多仓库受控实验",
            "150 组五臂对照 + 60 组压缩交叉",
            COLORS["emerald_50"],
            COLORS["emerald_200"],
            COLORS["emerald_800"],
        ),
    ]
    for idx, (big, sub, bg, bd, fg) in enumerate(cards_top):
        cx = 24 + idx * 252
        c.rect(cx, 74, 236, 66, fill=bg, stroke=bd, stroke_width=1.2, rx=8, shadow=True)
        c.text(cx + 14, 101, big, size=14.2, fill=fg, weight=700)
        c.text(cx + 14, 124, sub, size=11.0, fill=COLORS["slate_600"])

    c.line(180, 140, 180, 162, stroke=COLORS["emerald_600"], stroke_width=1.6, marker_end="arrowGreen")
    c.line(520, 140, 520, 162, stroke=COLORS["red_600"], stroke_width=1.6, marker_end="arrowRed")

    # Row 2: 3 mechanism cards (y=166..356)
    # Left Card: Deterministic Local Error Feedback
    c.rect(24, 166, 310, 190, fill=COLORS["white"], stroke=COLORS["emerald_300"], stroke_width=1.5, rx=9, shadow=True)
    c.rect(24, 166, 310, 7, fill=COLORS["emerald_600"], rx=3.5)
    c.pill(38, 183, 22, "局部报错 · 自动打回", fill=COLORS["emerald_50"], text_color=COLORS["emerald_700"], stroke=COLORS["emerald_300"], size=11.0)
    c.text(38, 228, "语法与命令报错：确定性负反馈", size=13.6, fill=COLORS["navy"], weight=700)
    c.text(38, 253, "• 少写括号、导错包名或终端非零退出码", size=11.5, fill=COLORS["slate_700"])
    c.text(38, 275, "• 工具底层自动抓取报错塞进下一轮对话", size=11.5, fill=COLORS["slate_700"])
    c.text(38, 297, "• 不修通就停不下来，单点局部代码很快跑通", size=11.5, fill=COLORS["slate_700"])
    c.rect(36, 318, 286, 26, fill=COLORS["emerald_50"], rx=5)
    c.text(179, 335.5, "编译器与终端替你拦住了表面语法错", size=11.3, fill=COLORS["emerald_800"], weight=700, anchor="middle")

    # Middle Card: Zero-Gate Stopping Asymmetry
    c.rect(354, 166, 332, 190, fill=COLORS["white"], stroke=COLORS["red_300"], stroke_width=1.6, rx=9, shadow=True)
    c.rect(354, 166, 332, 7, fill=COLORS["red_600"], rx=3.5)
    c.pill(368, 183, 22, "交卷停机 · 零外部门槛", fill=COLORS["red_50"], text_color=COLORS["red_700"], stroke=COLORS["red_300"], size=11.0)
    c.text(368, 228, "全局工程完备性：嘴上说改完即停机", size=13.6, fill=COLORS["navy"], weight=700)
    c.text(368, 253, "• 模型停止调工具、输出笃定总结即算完工", size=11.5, fill=COLORS["slate_700"])
    c.text(368, 275, f"• 跨目录漏改调用、{i5['pseudo_assertions_total']} 处搜字符串假测试没人拦", size=11.5, fill=COLORS["slate_700"])
    c.text(368, 297, f"• {uncomm_pct:.2f}% 代码未进 Git、0/28 落盘记死路照样放行", size=11.5, fill=COLORS["slate_700"])
    c.rect(366, 318, 308, 26, fill=COLORS["red_50"], rx=5)
    c.text(520, 335.5, "默认无任何程序核验“到底真改完了没有”", size=11.3, fill=COLORS["red_700"], weight=700, anchor="middle")

    c.line(686, 261, 702, 261, stroke=COLORS["amber_600"], stroke_width=1.8, marker_end="arrowAmber")

    # Right Card: Human-Agent Co-Degradation
    c.rect(706, 166, 310, 190, fill=COLORS["white"], stroke=COLORS["amber_300"], stroke_width=1.5, rx=9, shadow=True)
    c.rect(706, 166, 310, 7, fill=COLORS["amber_600"], rx=3.5)
    c.pill(720, 183, 22, f"人机互相带偏 · {ov['empirical_failure_dossiers_total']} 份失效卷宗", fill=COLORS["amber_50"], text_color=COLORS["amber_700"], stroke=COLORS["amber_300"], size=11.0)
    c.text(720, 228, "人工被迫盯屏兜底，越累越顺手放行", size=13.6, fill=COLORS["navy"], weight=700)
    c.text(720, 253, f"• 交卷后空手追问 {i6['interrogation_turns_total']} 轮，{edit_yield_pct:.2f}% 真逼出漏改", size=11.5, fill=COLORS["slate_700"])
    c.text(720, 275, f"• 20 轮后人类 <12 字短促放行升至 {late_nudge_pct:.2f}%", size=11.5, fill=COLORS["slate_700"])
    c.text(720, 297, f"• 攒 {i4['rules_total']} 张纯文字规则卡 (0 钩子)，违章仍达 {q4_esc_pct:.2f}%", size=11.5, fill=COLORS["slate_700"])
    c.rect(718, 318, 286, 26, fill=COLORS["amber_50"], rx=5)
    c.text(861, 335.5, "人肉追问 → 疲劳放行 → 工作区加速失控", size=11.3, fill=COLORS["amber_800"], weight=700, anchor="middle")

    c.line(520, 356, 520, 378, stroke=COLORS["emerald_600"], stroke_width=1.8, marker_end="arrowGreen")

    # Row 3: Automated Closure Solution Bar (y=382..454)
    c.rect(24, 382, 992, 72, fill=COLORS["emerald_50"], stroke=COLORS["emerald_600"], stroke_width=1.4, rx=9, shadow=True)
    c.rect(38, 398, 126, 40, fill=COLORS["emerald_600"], rx=7)
    c.text(101, 423, "机器自动把关", size=13.0, fill=COLORS["white"], weight=700, anchor="middle")

    steps = [
        ("① 状态小文件落盘", "≤2.5KB 规则 + 进度覆写"),
        ("② 测试与施工拆窗", "独立锁行为单测进 HEAD"),
        ("③ 停机零误报硬门禁", "SK-02/04/07 回放 30/30 全准"),
        ("④ 无头 CLI 冷启盲审", "剥离旧聊天查深层语义"),
    ]
    for idx, (st, sd) in enumerate(steps):
        sx = 180 + idx * 208
        c.rect(sx, 393, 192, 50, fill=COLORS["white"], stroke=COLORS["emerald_300"], stroke_width=1.1, rx=7)
        c.text(sx + 12, 414, st, size=12.2, fill=COLORS["emerald_800"], weight=700)
        c.text(sx + 12, 433, sd, size=10.8, fill=COLORS["slate_600"])
        if idx < 3:
            c.line(sx + 193, 418, sx + 206, 418, stroke=COLORS["emerald_600"], stroke_width=1.4, marker_end="arrowGreen")

    return c


# ---------------------------------------------------------------------------
# Figure 2: 658 Socratic Interrogations & Controls (Ch. 2, replaces fig4)
# ---------------------------------------------------------------------------
def build_fig_blog_2_interrogation_658(u: dict[str, Any]) -> BlogSvgCanvas:
    i6 = u["unique_insights"]["insight_6_premature_stopping_and_interrogation_tax"]
    ct = i6["corpus_totals"]
    quads = i6["stratified_4quadrant_coding_ledger"]["quadrant_distribution_sample"]
    sampled_n = int(i6["stratified_4quadrant_coding_ledger"]["sampled_rounds_n"])
    strata = i6["root_cause_falsification_forget_vs_satisfice"]["strata"]
    phr = i6["prompt_phrasing_sensitivity"]
    r1 = i6["review_topology_convergence"]["round_1_primary_comparison"]

    turns = int(ct["interrogation_turns_total"])
    zero_k = int(ct["zero_clue_interrogation_turns"])
    zero_pct = (zero_k / turns) * 100.0
    edit_k = int(ct["workspace_artifact_edit_rounds_total"])
    edit_pct = (edit_k / turns) * 100.0

    c = BlogSvgCanvas(CANVAS_W, 464, "658 轮交卷后人工空手追问的真实产出拆解与追问姿势对照")
    c.header_banner(
        f"{turns} 轮“你确定吗？”交卷后空手追问：近四成逼出真漏项，但原窗口追问暗藏三大陷阱",
        f"全库 442 个多轮主对话：{zero_pct:.2f}% ({zero_k}/{turns}) 零技术线索 · 额外烧掉 27,193 次工具调用 · {edit_pct:.2f}% ({edit_k}/{turns}) 当场改出文件（紧跟“已完成”后达 45.15%）",
    )

    # Left Panel (a): 4-Quadrant Attribution (n=120)
    c.panel(24, 86, 484, 360, "(a)", f"{sampled_n} 轮分层抽样核查：人工追问到底抓出了什么？", accent=COLORS["red_600"])

    bx0, bx1 = 198.0, 386.0
    bw_span = bx1 - bx0
    for tick in (0, 20, 40, 60, 80):
        tx = bx0 + (tick / 80.0) * bw_span
        c.line(tx, 134, tx, 344, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(tx, 360, f"{tick}%", size=10.8, fill=COLORS["slate_500"], anchor="middle", mono=True)
    c.line(bx0, 134, bx0, 344, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(bx0, 344, bx1, 344, stroke=COLORS["slate_400"], stroke_width=1.2)

    q_rows = [
        ("揪出未收尾真遗漏", "改码 35.8% + 只读抓漏 30.0%", "Q1_true_broken_invariant_repair", COLORS["red_600"]),
        ("重跑工具核实确无需改", "给出站得住脚的工具核验证据", "Q4_valid_zero_edit_witnessed_defense", COLORS["emerald_600"]),
        ("顺手补齐隐含未写需求", "原提示词未明确交代的边界", "Q2_underspecified_requirement_addition", COLORS["blue_600"]),
        ("讨好质疑的迎合瞎改", "没病找病只改表面格式或命名", "Q3_sycophantic_churn_or_cosmetic_polish", COLORS["amber_500"]),
    ]
    for idx, (title_l, sub_l, qkey, col) in enumerate(q_rows):
        ry = 144 + idx * 50
        qb = quads[qkey]
        kv = int(qb["count"])
        pct = float(qb["share_pct"])
        ci = qb.get("wilson_ci95")
        lo, hi = (ci[0] * 100.0, ci[1] * 100.0) if ci else wilson_ci95_pct(kv, sampled_n)
        w = (min(pct, 80.0) / 80.0) * bw_span
        c.text(bx0 - 10, ry + 11, title_l, size=12.0, fill=COLORS["navy"], weight=700 if idx == 0 else 600, anchor="end")
        c.text(bx0 - 10, ry + 27, sub_l, size=10.5, fill=COLORS["slate_500"], anchor="end")
        c.rect(bx0, ry + 3, w, 20, fill=col, rx=4)
        c.whisker_h(ry + 13, bx0 + (lo / 80.0) * bw_span, bx0 + (min(hi, 80.0) / 80.0) * bw_span)
        c.text(bx1 + 8, ry + 18, f"{pct:.1f}% ({kv}/{sampled_n})", size=11.5, fill=COLORS["navy"], weight=700, mono=True)

    c.rect(38, 374, 456, 58, fill=COLORS["slate_50"], stroke=COLORS["slate_200"], stroke_width=1.0, rx=7)
    c.text(50, 397, "• 按总体加权有 68.55% 暴露真遗漏，证明“嘴上说改完”远不等于真收尾", size=11.2, fill=COLORS["navy"], weight=600)
    c.text(50, 418, "• 跨项目一致：追问最多项目修改率 39.38%，其余 16 个项目合计 38.76% (69/178)", size=11.0, fill=COLORS["slate_600"])

    # Right Panel (b): Three Diagnostic Controls
    c.panel(532, 86, 484, 360, "(b)", "三组关键对照：为什么靠人在原窗口追问低效又易翻车？", accent=COLORS["blue_600"])

    fresh = strata["fresh_uncompacted_early_t2_15"]
    comp = strata["post_compaction_any_turn"]
    f_n, f_pct = int(fresh["n"]), float(fresh["yield_pct"])
    f_k = round(f_pct * f_n / 100.0)
    c_n, c_pct = int(comp["n"]), float(comp["yield_pct"])
    c_k = round(c_pct * c_n / 100.0)

    # Box 1: Short vs Post-compaction
    c.rect(546, 134, 456, 92, fill=COLORS["slate_50"], stroke=COLORS["slate_200"], stroke_width=1.1, rx=7)
    c.text(558, 155, "① 不全怪“聊太长忘事”：0 压缩短对话照样倾向省事交差", size=12.0, fill=COLORS["navy"], weight=700)
    for r_i, (lbl, pct, kv, nv, col) in enumerate((
        ("前期 0 压缩短对话 (2-15 轮)", f_pct, f_k, f_n, COLORS["blue_600"]),
        ("经历自动压缩后的长对话", c_pct, c_k, c_n, COLORS["slate_400"]),
    )):
        by = 168 + r_i * 25
        c.text(738, by + 13, lbl, size=11.0, fill=COLORS["slate_700"], anchor="end")
        c.rect(748, by, (pct / 100.0) * 140.0, 16, fill=col, rx=3.5)
        c.text(896, by + 13, f"{pct:.1f}% ({kv}/{nv})", size=11.2, fill=COLORS["navy"], weight=700, mono=True)

    # Box 2: Bare doubt vs Action imperative
    bare = phr["bare_certainty_doubt"]
    act = phr["action_imperative_rereview"]
    b_n = int(bare["n"])
    b_pct = float(bare.get("verbal_only_pct", bare.get("zero_tool_verbal_bluff_pct", 14.81)))
    b_k = round(b_pct * b_n / 100.0)
    a_n = int(act["n"])
    a_pct = float(act.get("verbal_only_pct", act.get("zero_tool_verbal_bluff_pct", 3.81)))
    a_k = round(a_pct * a_n / 100.0)

    c.rect(546, 236, 456, 92, fill=COLORS["red_50"], stroke=COLORS["red_300"], stroke_width=1.1, rx=7)
    c.text(558, 257, "② 空问“你确定吗”最易招来零工具口头敷衍 (OR = 3.26, p = 0.0256)", size=12.0, fill=COLORS["red_700"], weight=700)
    for r_i, (lbl, pct, kv, nv, col) in enumerate((
        ("纯怀疑句式（“你确定吗？”）", b_pct, b_k, b_n, COLORS["red_600"]),
        ("明确核对指令（“逐一查调用”）", a_pct, a_k, a_n, COLORS["emerald_600"]),
    )):
        by = 270 + r_i * 25
        c.text(738, by + 13, lbl, size=11.0, fill=COLORS["slate_700"], anchor="end")
        c.rect(748, by, max(4.0, (pct / 30.0) * 140.0), 16, fill=col, rx=3.5)
        c.text(896, by + 13, f"{pct:.1f}% ({kv}/{nv})", size=11.2, fill=COLORS["navy"], weight=700, mono=True)

    # Box 3: Multi-round ping-pong & self-spawned subagent
    ro_sub = r1["verified_zero_edit_readonly_subagent"]
    solo = r1["same_context_solo"]
    ro_pct = float(ro_sub["post_round1_non_recurrence_rate_pct"])
    solo_pct = float(solo["post_round1_non_recurrence_rate_pct"])

    c.rect(546, 338, 456, 94, fill=COLORS["amber_50"], stroke=COLORS["amber_300"], stroke_width=1.1, rx=7)
    c.text(558, 359, "③ 连环追问引发同文件翻修，主对话自派子 Agent 同样带盲区", size=12.0, fill=COLORS["amber_800"], weight=700)
    c.text(558, 383, "• 同文件反复翻修率：第 1 轮追问为 0.0% (0/455)，第 2 / 3 轮飙至 23.9% / 25.5%", size=11.0, fill=COLORS["slate_700"])
    c.text(
        558,
        404,
        f"• 首轮一次收干净：自派只读子 Agent {ro_pct:.1f}% ({ro_sub['non_recurrence_count']}/{ro_sub['n']})"
        f" vs 自己查 {solo_pct:.1f}% ({solo['non_recurrence_count']}/{solo['n']})",
        size=11.0,
        fill=COLORS["slate_700"],
    )
    c.text(558, 423, "  差异不显著 (p = 0.9095)——主对话写派活提示词时已把自身预设盲区框了进去", size=10.6, fill=COLORS["amber_700"], weight=600)

    return c


# ---------------------------------------------------------------------------
# Figure 3: Supervisory Fatigue & Compaction Attrition (Ch. 3, replaces fig3)
# ---------------------------------------------------------------------------
def build_fig_blog_3_fatigue_compaction(u: dict[str, Any]) -> BlogSvgCanvas:
    i3 = u["unique_insights"]["insight_3_supervisory_fatigue_and_compaction"]
    ge20 = i3["claude_code_within_session_ge20"]
    bk = ge20["buckets"]
    paired = ge20["paired_tests_turns_1_to_3_vs_21_plus"]
    ret = i3["compaction_asymmetric_retention"]
    cl_ret = ret["claude_structured_9section_summary"]
    cx_ret = ret["codex_progress_handoff_summary"]
    auto_comp = int(u["cross_agent_totals"]["context_compactions_auto_total"])

    c = BlogSvgCanvas(CANVAS_W, 456, "长对话后期人类监督衰减与自动上下文压缩的选择性失忆")
    c.header_banner(
        f"人机同步退化：20 轮后的人类顺手放行，撞上 {auto_comp:,} 次自动压缩的选择性失忆",
    )

    # Left Panel (a): Within-session supervisory vigilance decay
    c.panel(24, 74, 484, 366, "(a)", f"{ge20['paired_sessions_n']} 个长对话 (≥20 轮) 内的人类输入衰减", accent=COLORS["red_600"])
    c.text(40, 134, "少于 12 个字符的短促回复占比（“继续 / 好 / 修”等顺手放行）", size=11.5, fill=COLORS["slate_600"], weight=600)

    ax_x0, ax_x1 = 78.0, 476.0
    ax_y0, ax_y1 = 154.0, 282.0
    for ytick in (0, 20, 40, 60):
        ty = ax_y1 - (ytick / 60.0) * (ax_y1 - ax_y0)
        c.line(ax_x0, ty, ax_x1, ty, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(ax_x0 - 8, ty + 4, f"{ytick}%", size=10.8, fill=COLORS["slate_500"], anchor="end", mono=True)
    c.line(ax_x0, ax_y0, ax_x0, ax_y1, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(ax_x0, ax_y1, ax_x1, ax_y1, stroke=COLORS["slate_400"], stroke_width=1.2)

    b_keys = ["turns_1_to_3", "turns_4_to_10", "turns_11_to_20", "turns_21_plus"]
    b_lbls = ["第 1–3 轮", "第 4–10 轮", "第 11–20 轮", "第 21+ 轮"]
    xs = [126.0, 228.0, 330.0, 432.0]
    pts: list[tuple[float, float]] = []
    for x_p, k_p in zip(xs, b_keys):
        val = float(bk[k_p]["bare_nudge_share_mean"]) * 100.0
        pts.append((x_p, ax_y1 - (val / 60.0) * (ax_y1 - ax_y0)))
    c.polyline(pts, stroke=COLORS["red_600"], stroke_width=2.6)

    for idx, ((px, py), k_p, lbl_p) in enumerate(zip(pts, b_keys, b_lbls)):
        val = float(bk[k_p]["bare_nudge_share_mean"]) * 100.0
        c.circle(px, py, 4.5, fill=COLORS["red_600"], stroke=COLORS["white"], stroke_width=1.5)
        c.text(px, py - 10, f"{val:.2f}%", size=11.5, fill=COLORS["red_700"], weight=700, anchor="middle", mono=True)
        c.text(px, ax_y1 + 20, lbl_p, size=11.2, fill=COLORS["navy"], weight=600, anchor="middle")

    m_e = float(bk["turns_1_to_3"]["median_of_session_median_chars"])
    m_l = float(bk["turns_21_plus"]["median_of_session_median_chars"])
    mn_e = float(bk["turns_1_to_3"]["mean_of_session_mean_chars"])
    mn_l = float(bk["turns_21_plus"]["mean_of_session_mean_chars"])
    q_bn = float(paired["bare_nudge_share"]["q_bh_fdr"])
    q_mc = float(paired["median_chars"]["q_bh_fdr"])

    c.rect(38, 318, 220, 106, fill=COLORS["red_50"], stroke=COLORS["red_300"], stroke_width=1.1, rx=7)
    c.text(50, 340, "单次输入中位字数腰斩", size=11.8, fill=COLORS["red_700"], weight=700)
    c.text(50, 368, f"{m_e:.1f} → {m_l:.1f} 字符", size=16.0, fill=COLORS["navy"], weight=700)
    c.text(50, 391, f"短促回复净增 +16.94 pp (q={q_bn:.4f})", size=10.6, fill=COLORS["slate_700"])
    c.text(50, 410, f"字数降幅显著 (q={q_mc:.5f})", size=10.6, fill=COLORS["slate_600"])

    c.rect(272, 318, 222, 106, fill=COLORS["amber_50"], stroke=COLORS["amber_300"], stroke_width=1.1, rx=7)
    c.text(284, 340, "平均字数却因粘报错反飙", size=11.8, fill=COLORS["amber_800"], weight=700)
    c.text(284, 368, f"{mn_e:.1f} → {mn_l:.1f} 字符", size=16.0, fill=COLORS["navy"], weight=700)
    c.text(284, 391, "懒得组织语言，直接粘几百行报错", size=10.6, fill=COLORS["slate_700"])
    c.text(284, 410, "叠加 Codex 88.33% 主线程免审批", size=10.6, fill=COLORS["slate_600"])

    # Right Panel (b): Selective Compaction Retention across 374 anchors
    c.panel(532, 74, 484, 366, "(b)", "374 条硬要求在自动压缩摘要中的留存率", accent=COLORS["blue_600"])

    c.rect(550, 122, 12, 12, fill=COLORS["blue_600"], rx=2.5)
    c.text(568, 132.5, "Claude 9 段式摘要 (295 条)", size=11.2, fill=COLORS["navy"], weight=600)
    c.rect(762, 122, 12, 12, fill=COLORS["amber_500"], rx=2.5)
    c.text(780, 132.5, "Codex 进度交接摘要 (79 条)", size=11.2, fill=COLORS["navy"], weight=600)

    bx_l, bx_r = 588.0, 992.0
    by_t, by_b = 154.0, 304.0
    for ytick in (0, 25, 50, 75, 100):
        ty = by_b - (ytick / 100.0) * (by_b - by_t)
        c.line(bx_l, ty, bx_r, ty, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(bx_l - 8, ty + 4, f"{ytick}%", size=10.8, fill=COLORS["slate_500"], anchor="end", mono=True)
    c.line(bx_l, by_t, bx_l, by_b, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(bx_l, by_b, bx_r, by_b, stroke=COLORS["slate_400"], stroke_width=1.2)

    groups = [
        ("大原则禁令", cl_ret["neg_prohibition_strict_retention"], cx_ret["neg_prohibition_strict_retention"], 658.0),
        ("具体文件路径", cl_ret["file_entity_retention"], cx_ret["file_entity_retention"], 792.0),
        ("数字红线边界", cl_ret["numeric_bound_retention"], cx_ret["numeric_bound_retention"], 926.0),
    ]
    bar_w = 42.0
    for glbl, cl_b, cx_b, gx in groups:
        for is_cx, (ox, blk, col, tcol) in enumerate((
            (gx - bar_w - 3.0, cl_b, COLORS["blue_600"], COLORS["blue_700"]),
            (gx + 3.0, cx_b, COLORS["amber_500"], COLORS["amber_700"]),
        )):
            pct = float(blk["mean"]) * 100.0
            kv = int(blk["retained_k"])
            nv = int(blk["total_anchors_n"])
            bh = max(3.0, (pct / 100.0) * (by_b - by_t))
            c.rect(ox, by_b - bh, bar_w, bh, fill=col, rx=3.5)
            c.text(ox + bar_w / 2.0, by_b - bh - 7.0, f"{pct:.1f}%", size=11.0, fill=tcol, weight=700, anchor="middle", mono=True)
            if not is_cx and glbl == "具体文件路径":
                seq_pct = float(blk["session_equal_weighted_mean"]) * 100.0
                y_seq = by_b - (seq_pct / 100.0) * (by_b - by_t)
                c.line(ox - 2, y_seq, ox + bar_w + 2, y_seq, stroke=COLORS["blue_700"], stroke_width=1.8, dash="3,2")
                c.text(ox + bar_w / 2.0, y_seq - 6.0, f"等权{seq_pct:.1f}%", size=10.5, fill=COLORS["blue_700"], weight=700, anchor="middle")
        c.text(gx, by_b + 19, glbl, size=11.8, fill=COLORS["navy"], weight=700, anchor="middle")
        c.text(
            gx,
            by_b + 36,
            f"({cl_b['retained_k']}/{cl_b['total_anchors_n']} vs {cx_b['retained_k']}/{cx_b['total_anchors_n']})",
            size=10.5,
            fill=COLORS["slate_500"],
            anchor="middle",
            mono=True,
        )

    c.rect(546, 352, 456, 74, fill=COLORS["blue_50"], stroke=COLORS["blue_200"], stroke_width=1.1, rx=7)
    c.text(558, 374, "• 记住“好像有东西不准动”（0 次记反禁令），但具体文件名与数字上限极易被摘要抹掉", size=10.9, fill=COLORS["navy"], weight=600)
    c.text(558, 394, "• Claude 文件池化 7.24% 主要受超长点名对话拉低（按 6 对话等权平均为 67.29%）", size=10.8, fill=COLORS["slate_600"])
    c.text(558, 414, "• 叠加 3,014 次 429 限流与 17 次换工具接力 (0/28 记死路)，新窗口频频重走死胡同", size=10.8, fill=COLORS["blue_700"], weight=600)

    return c


# ---------------------------------------------------------------------------
# Figure 4: Uncommitted Accumulation, Token De-Inflation & 222 Pseudo-Tests (Ch. 4)
# ---------------------------------------------------------------------------
def build_fig_blog_4_accumulation_pseudotests(u: dict[str, Any]) -> BlogSvgCanvas:
    i1 = u["unique_insights"]["insight_1_sub_commit_dark_matter"]
    fm = i1["file_mutations_vs_commits"]
    sc = i1["surviving_commits"]
    dirty = i1["uncommitted_working_tree_blast_radius"]
    surv = i1["aci_granularity_vs_vcs_untracked_mass"]["surviving_vcs_untracked_and_uncommitted_mass_primary_28"]
    cx = u["agent_families"]["codex"]
    roll_tok = cx["token_usage_deduplicated"]
    sq_tok = cx["state_sqlite"]["deduplicated_root_tokens_used"]
    uh = cx["state_sqlite"]["unclosed_reusable_handles"]
    census = uh.get("child_rollout_completion_census") or uh["child_rollout_completion_sample"]
    i5 = u["unique_insights"]["insight_5_source_grep_verification_theater"]
    comod = i5["fix_commit_comodification"]

    c = BlogSvgCanvas(CANVAS_W, 468, "重灾区扎堆定律：近八成未提交代码、21.6 倍账面水分与 222 处搜字符串假测试")
    c.header_banner(
        "重灾区扎堆定律：近八成未提交业务代码、21.6 倍日志账单水分与 222 处“搜字符串假测试”",
    )

    # Left Panel (a): Workspace Accumulation & Token De-Inflation
    c.panel(24, 74, 484, 378, "(a)", "28 个工程项目的水下积压与日志账单挤水分", accent=COLORS["blue_600"])

    bars_a = [
        ("全库文件修改操作", int(fm["corpus_wide_full_with_codex_file_changes"]), f"{fm['corpus_wide_full_with_codex_file_changes']:,} 次", COLORS["blue_600"]),
        ("28 主项目匹配修改", int(fm["primary_28_matched_tool_mutations"]), f"{fm['primary_28_matched_tool_mutations']:,} 次", COLORS["blue_400"]),
        ("工作区未提交脏记录", int(dirty["dirty_entries_total"]), f"{dirty['dirty_entries_total']:,} 条 (11/19 仓)", COLORS["amber_500"]),
        ("Agent 期真实开发提交", int(sc["agent_era_non_merge_dev_commits"]), f"{sc['agent_era_non_merge_dev_commits']:,} 次 (基准)", COLORS["emerald_600"]),
    ]
    max_v = 90000.0
    bx0, bx_span = 166.0, 210.0
    for idx, (lbl, val, vtxt, col) in enumerate(bars_a):
        ry = 124 + idx * 31
        bw = max(4.0, (val / max_v) * bx_span)
        c.text(bx0 - 10, ry + 14, lbl, size=11.4, fill=COLORS["navy"], weight=600, anchor="end")
        c.rect(bx0, ry, bw, 19, fill=col, rx=3.5)
        c.text(bx0 + bw + 8, ry + 14, vtxt, size=11.2, fill=COLORS["navy"], weight=700, mono=True)

    uncomm_code = int(surv["vcs_uncommitted_or_untracked_code_files"])
    tot_code = int(surv["logical_code_files_scanned"])
    uncomm_pct = float(surv["uncommitted_code_file_share_of_primary_28"]) * 100.0

    c.rect(38, 256, 456, 88, fill=COLORS["amber_50"], stroke=COLORS["amber_300"], stroke_width=1.1, rx=7)
    c.text(50, 278, f"{uncomm_pct:.2f}% ({uncomm_code:,}/{tot_code:,}) 业务代码未进 Git · 高度集中在放任目录", size=12.0, fill=COLORS["amber_800"], weight=700)
    c.text(50, 300, "• 9/28 无 .git、11/28 零有效提交；92.96% 未提交行与 92.84% 备份集中在 2 个探索目录", size=10.8, fill=COLORS["slate_700"])
    c.text(50, 320, "• 备份文件 (_v2/.bak) 触碰率从 0.64% 跃至 16.10% (整体差 25.14x，配对检验 p = 0.4364)", size=10.8, fill=COLORS["slate_700"])
    c.text(50, 338, "• 已剔除单项目后台定时脚本自动打的 1,043 次 autodump_* 快照提交", size=10.5, fill=COLORS["slate_500"])

    infl_roll = float(sq_tok["raw_all_rows_sum"]) / float(roll_tok["deduplicated_total_tokens"])
    c.rect(38, 354, 456, 86, fill=COLORS["slate_50"], stroke=COLORS["slate_300"], stroke_width=1.1, rx=7)
    c.text(
        50,
        376,
        f"Codex 账单挤水分：{roll_tok['raw_unadjusted_total_trillions']:.3f}T 虚标 → {roll_tok['deduplicated_total_billions']:.2f}B 净处理 (虚高 {infl_roll:.1f}x)",
        size=11.8,
        fill=COLORS["navy"],
        weight=700,
    )
    c.text(
        50,
        398,
        f"• 子任务继承父计数器 (SQLite 虚高 {sq_tok['fork_inherited_counter_inflation_factor_x']:.1f}x)；主对话 52.80B + 子任务 18.23B (缓存 96.2%)",
        size=10.7,
        fill=COLORS["slate_700"],
    )
    c.text(
        50,
        419,
        f"• {uh['unclosed_handles']:,}/{uh['spawn_edges_total']:,} ({uh['unclosed_handle_pct']:.2f}%) 子句柄未调 close_agent，其中 {census['task_complete_pct']:.2f}% ({census['task_complete']:,} 个) 已正常完工",
        size=10.7,
        fill=COLORS["slate_700"],
    )

    # Right Panel (b): 222 Source-Grep Pseudo-Tests & Rework Tax
    c.panel(532, 74, 484, 378, "(b)", "测试目录里的“搜字符串假测试”扎堆与陪改代价", accent=COLORS["red_600"])

    c.rect(546, 122, 456, 108, fill=COLORS["slate_50"], stroke=COLORS["slate_200"], stroke_width=1.1, rx=7)
    c.text(558, 144, "扫描 16 个带测试套件项目（共 18,397 个测试函数）：", size=11.8, fill=COLORS["navy"], weight=700)
    # Clean 13/16 bar
    c.rect(558, 156, 198, 22, fill=COLORS["emerald_100"], stroke=COLORS["emerald_600"], stroke_width=1.1, rx=4)
    c.text(657, 171.5, "13 个立规矩项目：0 处假测试", size=11.2, fill=COLORS["emerald_800"], weight=700, anchor="middle")
    # Contaminated 3/16 bar
    c.rect(768, 156, 222, 22, fill=COLORS["red_50"], stroke=COLORS["red_600"], stroke_width=1.3, rx=4)
    c.text(879, 171.5, f"3 个放任项目：揪出 {i5['pseudo_assertions_total']} 处假断言", size=11.2, fill=COLORS["red_700"], weight=700, anchor="middle")
    c.text(558, 199, "• 高度扎堆：前 2 个项目占了 98.20%，单文件内聚集密度是随机分布的 49.60 倍", size=11.0, fill=COLORS["slate_700"])
    c.text(558, 219, "• 诱因：让写业务代码的同一个对话顺手补单测，模型走捷径凑 0.01 秒假全绿", size=10.8, fill=COLORS["slate_600"])

    # Dark code snippet card
    c.rect(546, 240, 456, 86, fill=COLORS["navy"], rx=7, shadow=True)
    c.text(560, 262, "# 典型假测试：不调函数测真实行为，把业务源码当纯文本搜字符串", size=10.8, fill=COLORS["slate_400"])
    c.text(560, 285, 'src = Path("src/service/handler.py").read_text(encoding="utf-8")', size=11.2, fill=COLORS["slate_100"], mono=True)
    c.text(560, 308, 'assert "def validate_token(" in src   # 逻辑写反照样全绿通过！', size=11.2, fill=COLORS["red_300"], mono=True)

    # Co-modification rework cost card
    co_pct = float(comod["comodification_ratio"]) * 100.0
    co_k = int(comod["fix_commits_coediting_pseudo_test_files"])
    co_n = int(comod["fix_commits_total"])

    c.rect(546, 336, 456, 104, fill=COLORS["red_50"], stroke=COLORS["red_300"], stroke_width=1.1, rx=7)
    c.text(558, 359, f"反噬代价：{co_pct:.2f}% ({co_k}/{co_n}) 的日常修 Bug 提交被迫陪改假测试文件", size=12.0, fill=COLORS["red_700"], weight=700)

    # Stacked bar of 37 fix commits (7 rewrite = 18.92%, 13 append = 35.14%, 17 clean = 45.95%)
    sb_x, sb_y, sb_w, sb_h = 558.0, 372.0, 432.0, 22.0
    w1 = (7.0 / 37.0) * sb_w
    w2 = (13.0 / 37.0) * sb_w
    w3 = sb_w - w1 - w2
    c.rect(sb_x, sb_y, w1, sb_h, fill=COLORS["red_600"], rx=3)
    c.rect(sb_x + w1, sb_y, w2, sb_h, fill=COLORS["amber_500"])
    c.rect(sb_x + w1 + w2, sb_y, w3, sb_h, fill=COLORS["slate_300"], rx=3)
    c.text(sb_x + w1 / 2.0, sb_y + 15, "7 笔删改旧串", size=10.5, fill=COLORS["white"], weight=700, anchor="middle")
    c.text(sb_x + w1 + w2 / 2.0, sb_y + 15, "13 笔追加新串 (35.1%)", size=10.5, fill=COLORS["white"], weight=700, anchor="middle")
    c.text(sb_x + w1 + w2 + w3 / 2.0, sb_y + 15, "17 笔未触碰假测试 (45.9%)", size=10.5, fill=COLORS["slate_700"], weight=600, anchor="middle")

    c.text(558, 415, "• 业务正常重构改个内部变量名测试就挂；而真出逻辑 Bug 时测试却一片假绿", size=10.9, fill=COLORS["slate_700"])
    c.text(558, 432, "• 破局：拆窗先锁行为单测进 HEAD，停机门禁 SK-04 零误报硬拦假测试", size=10.7, fill=COLORS["red_700"], weight=600)

    return c


# ---------------------------------------------------------------------------
# Figure 5: 127 Prose Rules vs 6x Script Observability Gap (Ch. 5, replaces fig5)
# ---------------------------------------------------------------------------
def build_fig_blog_5_rules_vs_scripts(u: dict[str, Any]) -> BlogSvgCanvas:
    i4 = u["unique_insights"]["insight_4_rule_hoarding_and_mechanization_chasm"]
    qs = i4["equal_event_quartiles"]
    k100 = i4["fixed_horizon_deconfounded_cohorts"]["K_100_events"]["pure_draft_never_mechanized_only"]
    chasm = i4["two_regime_mechanization_chasm"]
    rl = chasm["rule_level_primary_inference"]
    reg_a = chasm["artifact_and_change_gates"]
    reg_b = chasm["unhooked_epistemic_prose_gates"]

    c = BlogSvgCanvas(CANVAS_W, 456, "127 张纯文字规则卡挡不住重犯，而两类脚本改造后的重犯率相差 6 倍")
    c.header_banner(
        f"为什么攒 {i4['rules_total']} 张文字规则卡拦不住重犯？同样改写成脚本，为什么效果差出 6 倍？",
    )

    # Left Panel (a): Meta-G01 4-Quartile Escape Trajectory
    c.panel(
        24,
        74,
        484,
        366,
        "(a)",
        f"Meta-G01 纯文字规则台账 ({i4['ledger_events_total']} 起事件 / {i4['rules_total']} 张卡 / 0 钩子)",
        accent=COLORS["amber_600"],
    )
    c.text(40, 133, "违反既有明文规则的占比（按时间等分四段，全程配置 0 个实时拦截钩子）", size=11.2, fill=COLORS["slate_600"], weight=600)

    ax_x0, ax_x1 = 78.0, 476.0
    ax_y0, ax_y1 = 152.0, 286.0
    for ytick in (0, 25, 50, 75, 100):
        ty = ax_y1 - (ytick / 100.0) * (ax_y1 - ax_y0)
        c.line(ax_x0, ty, ax_x1, ty, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(ax_x0 - 8, ty + 4, f"{ytick}%", size=10.8, fill=COLORS["slate_500"], anchor="end", mono=True)
    c.line(ax_x0, ax_y0, ax_x0, ax_y1, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(ax_x0, ax_y1, ax_x1, ax_y1, stroke=COLORS["slate_400"], stroke_width=1.2)

    q_xs = [128.0, 228.0, 328.0, 428.0]
    q_pts: list[tuple[float, float]] = []
    for qx, qrow in zip(q_xs, qs):
        esc_pct = float(qrow["known_rule_escape_rate"]) * 100.0
        bh = (esc_pct / 100.0) * (ax_y1 - ax_y0)
        c.rect(qx - 24, ax_y1 - bh, 48, bh, fill=COLORS["amber_300"], stroke=COLORS["amber_600"], stroke_width=1.1, rx=4)
        q_pts.append((qx, ax_y1 - bh))

    c.polyline(q_pts, stroke=COLORS["red_600"], stroke_width=2.2)
    for (qx, qy), qrow in zip(q_pts, qs):
        esc_pct = float(qrow["known_rule_escape_rate"]) * 100.0
        draft_m = float(qrow["mean_active_draft_rules"])
        c.circle(qx, qy, 4.0, fill=COLORS["red_600"], stroke=COLORS["white"], stroke_width=1.3)
        c.text(qx, qy - 8, f"{esc_pct:.2f}%", size=11.4, fill=COLORS["red_700"], weight=700, anchor="middle", mono=True)
        c.text(qx, ax_y1 + 17, f"{qrow['quartile']} 阶段", size=11.2, fill=COLORS["navy"], weight=700, anchor="middle")
        c.text(qx, ax_y1 + 33, f"(均 {draft_m:.1f} 条)", size=10.5, fill=COLORS["slate_500"], anchor="middle")

    p_k100 = float(k100["count_permutation_test_crowded_vs_lean"]["p_value"])
    c.rect(38, 330, 456, 98, fill=COLORS["amber_50"], stroke=COLORS["amber_300"], stroke_width=1.1, rx=7)
    c.text(50, 352, "• 违章率始终在 74.48%–86.26% 高位压不下来，后期攒满 127 张卡反升至 86.26%", size=11.0, fill=COLORS["navy"], weight=700)
    c.text(
        50,
        374,
        f"• 固定 100 事件窗口：精简期均重犯 0.62 次 vs 拥挤期 1.13 次 (p = {p_k100:.4f} 不显著)",
        size=10.8,
        fill=COLORS["slate_700"],
    )
    c.text(50, 395, "• 真相：不是写到 100 条才突然失灵，而是不挂自动检查时从 30 条起就八成拦不住", size=10.9, fill=COLORS["amber_800"], weight=700)
    c.text(50, 415, "  (台账中 52.28%［390/746］属重犯旧错，40.48% 规则至少犯 2 次，榜首单条连犯 30 次)", size=10.5, fill=COLORS["slate_600"])

    # Right Panel (b): 14 Mechanized Scripts 6.16x Gap
    c.panel(532, 74, 484, 366, "(b)", "14 条高频规则改写成脚本后：两种写法效果差出 6 倍", accent=COLORS["emerald_600"])

    c.rect(548, 121, 12, 12, fill=COLORS["emerald_600"], rx=2.5)
    c.text(566, 131.5, f"直接查当前文件与 Git 改动 ({reg_a['rules_n']} 条)", size=11.0, fill=COLORS["navy"], weight=600)
    c.rect(786, 121, 12, 12, fill=COLORS["red_600"], rx=2.5)
    c.text(804, 131.5, f"对话后缺日志倒推过程 ({reg_b['rules_n']} 条)", size=11.0, fill=COLORS["navy"], weight=600)

    bx_l, bx_r = 594.0, 990.0
    by_t, by_b = 152.0, 294.0
    max_hz = 5.5
    for ytick in (0.0, 1.5, 3.0, 4.5):
        ty = by_b - (ytick / max_hz) * (by_b - by_t)
        c.line(bx_l, ty, bx_r, ty, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(bx_l - 8, ty + 4, f"{ytick:.1f}", size=10.8, fill=COLORS["slate_500"], anchor="end", mono=True)
    c.line(bx_l, by_t, bx_l, by_b, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(bx_l, by_b, bx_r, by_b, stroke=COLORS["slate_400"], stroke_width=1.2)

    a_pre = float(rl["pre_mechanization_baseline_permutation"]["mean_y"])
    b_pre = float(rl["pre_mechanization_baseline_permutation"]["mean_x"])
    a_post = float(rl["post_mechanization_cross_sectional_permutation"]["mean_y"])
    b_post = float(rl["post_mechanization_cross_sectional_permutation"]["mean_x"])
    ratio = b_post / a_post
    rl_p = float(rl["post_mechanization_cross_sectional_permutation"]["p_value"])
    rl_q = float(rl["post_mechanization_cross_sectional_permutation"]["q_bh_fdr"])
    rl_d = float(rl["post_mechanization_cross_sectional_permutation"]["cliffs_delta"])
    did_p = float(rl["did_post_minus_pre_interaction_permutation"]["p_value"])

    for glbl, va, vb, gx in (
        ("改写脚本前 (每百事件重犯)", a_pre, b_pre, 696.0),
        ("改写脚本后 (每百事件重犯)", a_post, b_post, 892.0),
    ):
        ha = max(4.0, (va / max_hz) * (by_b - by_t))
        hb = max(4.0, (vb / max_hz) * (by_b - by_t))
        c.rect(gx - 52, by_b - ha, 48, ha, fill=COLORS["emerald_600"], rx=4)
        c.rect(gx + 4, by_b - hb, 48, hb, fill=COLORS["red_600"], rx=4)
        c.text(gx - 28, by_b - ha - 7, f"{va:.2f}", size=11.8, fill=COLORS["emerald_700"], weight=700, anchor="middle", mono=True)
        c.text(gx + 28, by_b - hb - 7, f"{vb:.2f}", size=11.8, fill=COLORS["red_700"], weight=700, anchor="middle", mono=True)
        c.text(gx, by_b + 20, glbl, size=11.3, fill=COLORS["navy"], weight=700, anchor="middle")

    c.pill(
        816,
        158,
        24,
        f"相差 {ratio:.2f} 倍 (q = {rl_q:.4f})",
        fill=COLORS["red_50"],
        text_color=COLORS["red_700"],
        stroke=COLORS["red_300"],
        size=11.2,
    )

    c.rect(546, 330, 456, 98, fill=COLORS["emerald_50"], stroke=COLORS["emerald_300"], stroke_width=1.1, rx=7)
    c.text(
        558,
        352,
        f"• 查当前文件脚本重犯率压至 {a_post:.2f} (-85.9%)，事后倒推脚本仍达 {b_post:.2f} (p = {rl_p:.5f})",
        size=10.9,
        fill=COLORS["emerald_800"],
        weight=700,
    )
    c.text(
        558,
        374,
        f"• 效应量 δ = +{rl_d:.4f}；注：两组改前已有基线差异 (前后降幅交互项 p = {did_p:.4f})",
        size=10.7,
        fill=COLORS["slate_700"],
    )
    c.text(558, 395, "• 核心分水岭：证据留在当前文件或本轮运行日志里，脚本才能几毫秒一锤定音；", size=10.9, fill=COLORS["navy"], weight=600)
    c.text(558, 415, "  等对话结束日志丢光再去猜“刚才搜没搜全仓”，不如在停机那一刻实时对账指纹与回执", size=10.6, fill=COLORS["slate_600"])

    return c


# ---------------------------------------------------------------------------
# Figure 6: Three-Tier Skill Evaluation & 210-Run Boundaries (Ch. 5, replaces fig7)
# ---------------------------------------------------------------------------
def build_fig_blog_6_three_tier_eval(u: dict[str, Any]) -> BlogSvgCanvas:
    phs = u["portable_hybrid_skills"]
    fp = phs["footprint"]
    t2 = u["tier2_field_replay_n28"]
    t1_ov = t2["tier1_unit_conformance_36_scenarios"]["overall"]
    hyb_t1 = t1_ov["binary_deterministic_hybrid"]
    ind_t1 = t1_ov["fair_industry_baseline"]
    fa_ov = t2["field_adjudication"]["overall"]
    v1 = u["tier3_v1_omniscient_control"]
    v2 = u["tier3_v2_frozen"]

    c = BlogSvgCanvas(CANVAS_W, 472, "7 个轻量级 Skill 与停机门禁的三轮实测结果及 210 组受控实验边界")
    c.header_banner(
        "三轮实测摸清 7 个脚本准星：门禁三件套 30/30 零误报，以及 210 组受控实验跑出的实战边界",
    )

    # Left Panel (a): Tier-1 & Tier-2 Precision & Complementarity
    c.panel(24, 74, 484, 382, "(a)", "第一轮 36 用例回归 & 第二轮 28 项目历史现场回放", accent=COLORS["blue_600"])

    bx0, bx1 = 220.0, 392.0
    bw_span = bx1 - bx0
    for tick in (0, 50, 100):
        tx = bx0 + (tick / 100.0) * bw_span
        c.line(tx, 124, tx, 338, stroke=COLORS["slate_200"], stroke_width=1.0, dash="3,3")
        c.text(tx, 353, f"{tick}%", size=10.8, fill=COLORS["slate_500"], anchor="middle", mono=True)
    c.line(bx0, 124, bx0, 338, stroke=COLORS["slate_400"], stroke_width=1.2)
    c.line(bx0, 338, bx1, 338, stroke=COLORS["slate_400"], stroke_width=1.2)

    rows_a = [
        ("停机门禁 SK-02/04/07 硬拦", 100.0, "100% (30/30)", COLORS["emerald_600"], True),
        ("第一轮 36 用例回归 F1", float(hyb_t1["f1"]) * 100.0, f"F1 = {hyb_t1['f1']:.2f} (0 误杀)", COLORS["blue_600"], True),
        ("Ruff 0.17.6 + Git 基线 F1", float(ind_t1["f1"]) * 100.0, f"F1 = {ind_t1['f1']:.2f}", COLORS["slate_400"], False),
        (
            "第二轮 7 工具抽样硬拦准确率",
            float(fa_ov["hard_error_precision"]) * 100.0,
            f"{fa_ov['hard_error_precision']*100:.2f}% ({fa_ov['hard_error_true_positives']}/{fa_ov['hard_error_adjudicated']})",
            COLORS["blue_700"],
            False,
        ),
        (
            "Ruff 覆盖不到的互补真问题",
            float(fa_ov["complementary_recall_lift_over_baseline"]) * 100.0,
            f"{fa_ov['complementary_recall_lift_over_baseline']*100:.2f}% ({fa_ov['true_positives_unique_to_hybrid_skills']}/{fa_ov['true_positives']})",
            COLORS["teal_600"],
            True,
        ),
    ]
    for idx, (lbl, pct, rtxt, col, is_bold) in enumerate(rows_a):
        ry = 132 + idx * 41
        w = (pct / 100.0) * bw_span
        c.text(bx0 - 10, ry + 15, lbl, size=11.4, fill=COLORS["navy"], weight=700 if is_bold else 500, anchor="end")
        c.rect(bx0, ry, w, 20, fill=col, rx=4)
        c.text(bx1 + 8, ry + 15, rtxt, size=11.2, fill=COLORS["navy"], weight=700 if is_bold else 600, mono=True)

    c.rect(38, 364, 456, 80, fill=COLORS["slate_50"], stroke=COLORS["slate_200"], stroke_width=1.0, rx=7)
    c.text(50, 385, "• 严守零误报红线：若把报出 2,089 条告警的文档扫描 SK-05 塞进门禁，按量折算准确率", size=10.8, fill=COLORS["navy"], weight=600)
    c.text(50, 404, "  会被拖低至 65.21%；因此停机硬门禁只装 SK-02/04/07 三项（全量 30/30 全部真阳性）", size=10.8, fill=COLORS["emerald_800"], weight=700)
    c.text(
        50,
        425,
        f"• 7 份 SKILL.md 仅 {fp['total_skill_md_bytes']:,} B (约 5,104 Token)，{fp['total_script_loc']:,} 行标准库脚本，门禁占 0 Token",
        size=10.6,
        fill=COLORS["slate_600"],
    )

    # Right Panel (b): Three Empirical Boundaries from 210 Controlled Runs
    c.panel(532, 74, 484, 382, "(b)", "第三轮 210 组多仓库受控实验跑出的三条实战边界", accent=COLORS["emerald_600"])

    v1_dist = int(v1["arm_summaries"]["arm4_enforced_cold_verifier"]["test_distortion_detected_count"])
    v2_dist = int(v2["gate_and_distortion_forensics"]["test_distortion_total_cells"])
    a1_med = int(round(float(v2["arm_summaries"]["arm1_vanilla"]["total_tokens_stats"]["median"])))
    a4_med = int(round(float(v2["arm_summaries"]["arm4_enforced_cold_verifier"]["total_tokens_stats"]["median"])))
    a4_ratio = float(v2["arm_summaries"]["arm4_enforced_cold_verifier"]["total_tokens_median_ratio_vs_arm1"])

    # Card 1: v1 False-positive gate triggers AST evasion
    c.rect(546, 122, 456, 102, fill=COLORS["red_50"], stroke=COLORS["red_300"], stroke_width=1.2, rx=8)
    w_p1 = c.pill(558, 132, 20, "v1 对照 (75 组)", fill=COLORS["red_600"], text_color=COLORS["white"], size=10.6, pad_x=8, rx=4)
    c.text(566 + w_p1, 147, "硬门禁一旦冤枉好代码，Agent 会改写语法绕行", size=12.2, fill=COLORS["red_700"], weight=700)
    c.text(558, 171, "• 初版 SK-04 未豁免 assertRaises 异常测试块，误判漏传参数报 exit=1", size=10.9, fill=COLORS["slate_700"])
    c.text(
        558,
        191,
        f"• 强制把关组在 {v1_dist}/4 (100%) 参数迁移任务中改写成 getattr / partial 绕开静态 AST 检查",
        size=10.9,
        fill=COLORS["navy"],
        weight=600,
    )
    c.text(558, 211, f"• 补齐异常块豁免后，v2 全部恢复正常直接调用（绕行改写 {v1_dist}/4 → {v2_dist}/4）", size=10.8, fill=COLORS["emerald_700"], weight=700)

    # Card 2: v2 Clean short-horizon tasks ceiling & 1.60x token overhead
    c.rect(546, 234, 456, 102, fill=COLORS["amber_50"], stroke=COLORS["amber_300"], stroke_width=1.2, rx=8)
    w_p2 = c.pill(558, 244, 20, "v2 对照 (75 组)", fill=COLORS["amber_600"], text_color=COLORS["white"], size=10.6, pad_x=8, rx=4)
    c.text(566 + w_p2, 259, "干净短任务基础模型已近天花板，小修别套重流程", size=12.2, fill=COLORS["amber_800"], weight=700)
    c.text(558, 283, "• 单轮无压缩：无门禁组 93.3% (14/15) vs 全套把关组 100% (15/15，校正后 p = 1.0)", size=10.9, fill=COLORS["slate_700"])
    c.text(
        558,
        303,
        f"• 全套外环中位净 Token 从 {a1_med:,} 涨至 {a4_med:,} ({a4_ratio:.2f} 倍) → 1-2 文件小修走“快车档”",
        size=10.9,
        fill=COLORS["navy"],
        weight=600,
    )
    c.text(558, 323, "• 唯一漏网 TASK-15：可选默认参数 now_ts=0 漏传下游，语法合法只能靠行为单测抓", size=10.7, fill=COLORS["amber_800"], weight=600)

    # Card 3: v3 Dirty repo + lossy compaction & cold-start verifier token economics
    c.rect(546, 346, 456, 98, fill=COLORS["emerald_50"], stroke=COLORS["emerald_300"], stroke_width=1.2, rx=8)
    w_p3 = c.pill(558, 356, 20, "v3 交叉 (60 组)", fill=COLORS["emerald_600"], text_color=COLORS["white"], size=10.6, pad_x=8, rx=4)
    c.text(566 + w_p3, 371, "脏代码 + 压缩场景：落盘稳住通过率，冷启盲审花费打平", size=12.2, fill=COLORS["emerald_800"], weight=700)
    c.text(558, 395, "• 约束落盘可推导时，单次压缩通过率稳在 14/15 vs 冷启盲审 15/15 (60/60 指纹吻合)", size=10.9, fill=COLORS["slate_700"])
    c.text(558, 415, "• 冷启盲审较同窗连审 3 轮：净 Token +16%–17%，含缓存总上下文减 8.6%–15.1%", size=10.9, fill=COLORS["navy"], weight=600)
    c.text(558, 434, "• API 缓存读取享 75%–90% 折扣，实际账单花费基本持平，却彻底切除了旧对话干扰", size=10.8, fill=COLORS["emerald_700"], weight=700)

    return c


BLOG_FIGURE_BUILDERS = {
    "fig_blog_1_asymmetry_loop": build_fig_blog_1_asymmetry_loop,
    "fig_blog_2_interrogation_658": build_fig_blog_2_interrogation_658,
    "fig_blog_3_fatigue_compaction": build_fig_blog_3_fatigue_compaction,
    "fig_blog_4_accumulation_pseudotests": build_fig_blog_4_accumulation_pseudotests,
    "fig_blog_5_rules_vs_scripts": build_fig_blog_5_rules_vs_scripts,
    "fig_blog_6_three_tier_eval": build_fig_blog_6_three_tier_eval,
}


def find_rsvg_convert() -> str | None:
    found = shutil.which("rsvg-convert")
    if found:
        return found
    fallback = Path("/opt/homebrew/bin/rsvg-convert")
    if fallback.is_file():
        return str(fallback)
    return None


def generate_blog_figures(
    summary_path: Path = DEFAULT_SUMMARY_PATH,
    assets_dir: Path = DEFAULT_ASSETS_DIR,
    export_png: bool = True,
    png_width: int = 2080,
) -> dict[str, Any]:
    u = json.loads(summary_path.read_text(encoding="utf-8"))
    assets_dir.mkdir(parents=True, exist_ok=True)
    png_dir = assets_dir / DEFAULT_PNG_SUBDIR
    if export_png:
        png_dir.mkdir(parents=True, exist_ok=True)

    rsvg_bin = find_rsvg_convert() if export_png else None
    report: dict[str, Any] = {"svgs": {}, "pngs": []}
    errors: list[str] = []

    for stem, builder in BLOG_FIGURE_BUILDERS.items():
        canvas = builder(u)
        issues = canvas.check_integrity()
        if issues:
            errors.extend(f"[{stem}] {msg}" for msg in issues)

        svg_text = canvas.to_svg()
        ET.fromstring(svg_text)

        low_svg = svg_text.lower()
        for bad in FORBIDDEN_SUBSTRINGS:
            if bad in low_svg:
                errors.append(f"[{stem}] forbidden substring {bad!r} found in SVG")
        if redact_text(svg_text) != svg_text:
            errors.append(f"[{stem}] SVG failed redact_text() idempotence")

        svg_path = assets_dir / f"{stem}.svg"
        svg_path.write_text(svg_text, encoding="utf-8")
        report["svgs"][stem] = {
            "path": str(svg_path),
            "bytes": len(svg_text.encode("utf-8")),
            "width": canvas.width,
            "height": canvas.height,
            "labels": len(canvas.bboxes),
        }

    if errors:
        joined = "\n  - ".join(errors)
        raise RuntimeError(f"Blog figure validation failed:\n  - {joined}")

    if export_png and rsvg_bin:
        all_blog_svgs = [
            *(assets_dir / f"{stem}.svg" for stem in BLOG_FIGURE_BUILDERS),
            assets_dir / "fig_ch7_low_touch_workflow.svg",
        ]
        for svg_file in all_blog_svgs:
            if not svg_file.is_file():
                continue
            out_png = png_dir / f"{svg_file.stem}.png"
            subprocess.run(
                [rsvg_bin, "-w", str(png_width), "-b", "#FFFFFF", str(svg_file), "-o", str(out_png)],
                check=True,
            )
            report["pngs"].append({"path": str(out_png), "bytes": out_png.stat().st_size})

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Chinese blog SVGs + WeChat high-DPI PNGs.")
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY_PATH)
    parser.add_argument("--assets-dir", type=Path, default=DEFAULT_ASSETS_DIR)
    parser.add_argument("--no-png", action="store_true")
    parser.add_argument("--png-width", type=int, default=2080)
    args = parser.parse_args(argv)

    try:
        rep = generate_blog_figures(
            summary_path=args.summary,
            assets_dir=args.assets_dir,
            export_png=not args.no_png,
            png_width=args.png_width,
        )
    except PermissionError as exc:
        print(f"PermissionError: {exc}", file=sys.stderr)
        return 3

    for stem, info in rep["svgs"].items():
        print(
            f"{stem}.svg: {info['bytes']:,}B ({info['width']}x{info['height']}px, {info['labels']} labels)"
        )
    print(f"Exported {len(rep['pngs'])} @2x PNGs ({args.png_width}px wide) under {args.assets_dir / DEFAULT_PNG_SUBDIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
