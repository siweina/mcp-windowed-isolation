#!/usr/bin/env python3
"""
Publication-grade Academic Preprint PDF Builder for EpochGate.

Converts `paper/preprint_en_v1.md` + 300-DPI figures (`paper/figures/fig*.png`)
into a self-contained, print-CSS-typeset HTML5 document and compiles it via
headless Google Chrome (`--print-to-pdf`) to `paper/EpochGate_Preprint_v1.1.pdf`.

100% offline (zero CDN dependencies), strict math verification (zero raw `$` or
TeX commands remaining), responsive academic booktabs tables, and clean IEEE
hanging-indent references.
"""

from __future__ import annotations

import base64
import html
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(r"F:\antigravity\mcp_sparse_activation")
PAPER_DIR = ROOT / "paper"
MD_PATH = PAPER_DIR / "preprint_en_v1.md"
HTML_PATH = PAPER_DIR / "EpochGate_Preprint_v1.1.html"
PDF_PATH = PAPER_DIR / "EpochGate_Preprint_v1.1.pdf"

CHROME_CANDIDATES = [
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
]


def find_browser() -> Path:
    for p in CHROME_CANDIDATES:
        if p.exists():
            return p
    for cmd in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(cmd)
        if found:
            return Path(found)
    raise FileNotFoundError("Could not find Chrome/Edge/Chromium for headless PDF rendering.")


def render_display_math(tex: str) -> str:
    """Renders our display epoch state-machine equation into crisp vector HTML typography."""
    t = tex.strip()
    if "IDLE\\_CLOSED" in t and "\\xrightarrow" in t:
        return (
            '<div class="math-display"><div class="fsm-eq">'
            '<span class="fsm-state"><span class="m-rm">IDLE_CLOSED</span></span>'
            '<span class="fsm-arr"><span class="fsm-lbl"><span class="m-rm">atomic_open</span>(<i>e</i>, <i>&pi;</i>)</span>'
            '<span class="fsm-line"></span></span>'
            '<span class="fsm-state"><span class="m-rm">OPENING</span></span>'
            '<span class="m-op">&rarr;</span>'
            '<span class="fsm-state"><span class="m-rm">OPEN</span>(<i>e</i>)</span>'
            '<span class="fsm-arr"><span class="fsm-lbl"><span class="m-rm">atomic_close</span>(<i>e</i>)</span>'
            '<span class="fsm-line"></span></span>'
            '<span class="fsm-state"><span class="m-rm">CLOSING</span></span>'
            '<span class="m-op">&rarr;</span>'
            '<span class="fsm-state"><span class="m-rm">IDLE_CLOSED</span></span>'
            '<span class="m-quad"></span>'
            '<span class="fsm-note">(or <span class="m-rm">FAULT_LOCKED</span>).</span>'
            '</div></div>'
        )
    return f'<div class="math-display">{render_inline_math(t)}</div>'


def render_inline_math(tex: str) -> str:
    """Deterministic LaTeX-to-HTML academic math converter for all inline expressions."""
    s = tex.strip()
    # Replace \text{...} with safe placeholder tokens first so inner underscores/letters stay upright
    text_tokens: List[str] = []

    def stash_text(m: re.Match[str]) -> str:
        inner = m.group(1).replace(r"\_", "_")
        idx = len(text_tokens)
        text_tokens.append(f'<span class="m-rm">{html.escape(inner)}</span>')
        return f"\x00T{idx}\x00"

    s = re.sub(r"\\text\{([^{}]*)\}", stash_text, s)
    s = s.replace(r"\{", "{").replace(r"\}", "}")
    s = s.replace(r"\_", "_")

    # Named operators & Greek / math symbols
    replacements = [
        (r"\xrightarrow", "→"),
        (r"\to", "→"),
        (r"\quad", "  "),
        (r"\subseteq", "⊆"),
        (r"\in", "∈"),
        (r"\cap", "∩"),
        (r"\cup", "∪"),
        (r"\times", "×"),
        (r"\cdot", "·"),
        (r"\le", "≤"),
        (r"\ge", "≥"),
        (r"\mid", "|"),
        (r"\sum", "∑"),
        (r"\Delta", "Δ"),
        (r"\pi", "π"),
        (r"\tau", "τ"),
        (r"\max", "\x00OPmax\x00"),
    ]
    for src, dst in replacements:
        s = s.replace(src, dst)

    # Clean spacing around binary relations BEFORE html.escape & HTML tag insertion!
    s = re.sub(r"\s*([=<>≤≥∈⊆∩∪×·→+])\s*", r" \1 ", s)

    # Escape HTML special chars before introducing tags
    s = html.escape(s)

    # Handle subscripts: _{...} and _x
    s = re.sub(r"_\{([^{}]+)\}", lambda m: f"<sub>{m.group(1)}</sub>", s)
    s = re.sub(r"_([A-Za-z0-9])", lambda m: f"<sub>{m.group(1)}</sub>", s)
    # Handle superscripts: ^{...} and ^x
    s = re.sub(r"\^\{([^{}]+)\}", lambda m: f"<sup>{m.group(1)}</sup>", s)
    s = re.sub(r"\^([A-Za-z0-9])", lambda m: f"<sup>{m.group(1)}</sup>", s)

    # Italicize standalone Latin variables outside tags and tokens
    def italicize_vars(chunk: str) -> str:
        # Don't touch tokens or HTML entities
        parts = re.split(r"(\x00[A-Z0-9]+\x00|&[a-z]+;|<[^>]+>)", chunk)
        out = []
        for pt in parts:
            if not pt or pt.startswith(("\x00", "&", "<")):
                out.append(pt)
            else:
                out.append(re.sub(r"\b([A-Za-z])\b", r"<i>\1</i>", pt))
        return "".join(out)

    s = italicize_vars(s)
    s = s.replace("\x00OPmax\x00", '<span class="m-rm">max</span>')
    for idx, tok in enumerate(text_tokens):
        s = s.replace(f"\x00T{idx}\x00", tok)

    s = re.sub(r"\s{2,}", " ", s).strip()
    cls = "math math-nowrap" if len(tex.strip()) <= 22 else "math"
    return f'<span class="{cls}">{s}</span>'


def render_inline(md_text: str) -> str:
    """Converts inline Markdown (code, math, bold, italic, links, URLs) to HTML."""
    stashed: List[str] = []

    def stash(html_str: str) -> str:
        idx = len(stashed)
        stashed.append(html_str)
        return f"\x01S{idx}\x01"

    # 1. Inline code `...` (add clean <wbr> wrap points after '/' for long slash chains)
    def repl_code(m: re.Match[str]) -> str:
        raw_c = m.group(1)
        esc_c = html.escape(raw_c)
        if len(raw_c) > 20 and "/" in raw_c:
            esc_c = esc_c.replace("/", "/<wbr>")
        return stash(f"<code>{esc_c}</code>")

    s = re.sub(r"`([^`]+)`", repl_code, md_text)

    # 2. Inline math $...$
    def repl_math(m: re.Match[str]) -> str:
        return stash(render_inline_math(m.group(1)))

    s = re.sub(r"\$([^$\n]+)\$", repl_math, s)

    # 3. Markdown links [label](url)
    def repl_link(m: re.Match[str]) -> str:
        lbl = render_inline(m.group(1))
        url = html.escape(m.group(2), quote=True)
        return stash(f'<a href="{url}">{lbl}</a>')

    s = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", repl_link, s)

    # 4. Escape remaining HTML
    s = html.escape(s)

    # 5. Bare URLs
    def repl_url(m: re.Match[str]) -> str:
        u = m.group(0)
        trail = ""
        while u and u[-1] in ".,;:)":
            trail = u[-1] + trail
            u = u[:-1]
        return stash(f'<a href="{u}" class="url">{u}</a>') + trail

    s = re.sub(r"https?://[^\s<]+", repl_url, s)

    # 6. Bold **...** and Italic *...*
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", s)

    # Clean footnote-marker kerning when trailing words/tags (e.g., Partial¶, Pass†, Pass (4/4)♯)
    s = re.sub(r"(?<=[\w)>])([†‡¶♯§])", r'<sup class="fn-mark">\1</sup>', s)

    # Unescape escaped pipes inside table cells
    s = s.replace(r"\|", "|")

    # Restore stashed spans (may nest)
    for _ in range(3):
        for idx, h in enumerate(stashed):
            s = s.replace(f"\x01S{idx}\x01", h)
    return s


def split_table_row(line: str) -> List[str]:
    """Splits a Markdown pipe table row while respecting escaped \\|, `code`, and $math$ spans."""
    inner = line.strip()
    if inner.startswith("|"):
        inner = inner[1:]
    if inner.endswith("|"):
        inner = inner[:-1]
    cells: List[str] = []
    cur: List[str] = []
    in_code = False
    in_math = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner) and inner[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
            cur.append(ch)
        elif ch == "$" and not in_code:
            in_math = not in_math
            cur.append(ch)
        elif ch == "|" and not in_code and not in_math:
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def embed_figure_b64(rel_path: str) -> str:
    img_path = (PAPER_DIR / rel_path).resolve()
    if not img_path.exists():
        raise FileNotFoundError(f"Figure not found: {img_path}")
    b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def parse_markdown_to_html_body(md_text: str) -> Tuple[str, str]:
    """Parses preprint_en_v1.md into (title_text, full_html_body)."""
    lines = md_text.splitlines()
    n = len(lines)
    i = 0

    # --- Parse Header Block (lines before first '---') ---
    title = ""
    meta_lines: List[str] = []
    while i < n and lines[i].strip() != "---":
        ln = lines[i].strip()
        if ln.startswith("# "):
            title = ln[2:].strip()
        elif ln:
            meta_lines.append(ln)
        i += 1
    if i < n and lines[i].strip() == "---":
        i += 1

    parts: List[str] = []
    parts.append('<header class="title-block">')
    parts.append(f"<h1>{html.escape(title)}</h1>")
    for idx, ml in enumerate(meta_lines):
        cls = "author-name" if idx == 0 else ("subtitle" if ml.startswith("*") else "author-meta")
        parts.append(f'<div class="{cls}">{render_inline(ml)}</div>')
    parts.append("</header>")

    in_abstract = False
    in_references = False
    abstract_buf: List[str] = []
    keywords_html = ""

    def flush_abstract() -> None:
        nonlocal in_abstract, abstract_buf, keywords_html
        if not in_abstract:
            return
        joined = " ".join(abstract_buf).strip()
        parts.append('<section class="abstract-box">')
        parts.append(f'<p class="abstract-text"><strong>Abstract—</strong>{render_inline(joined)}</p>')
        if keywords_html:
            parts.append(f'<p class="keywords-text">{keywords_html}</p>')
        parts.append("</section>")
        in_abstract = False
        abstract_buf = []
        keywords_html = ""

    while i < n:
        raw = lines[i]
        s = raw.strip()

        if not s:
            i += 1
            continue

        if s == "---":
            flush_abstract()
            i += 1
            continue

        # Headings
        if s.startswith("## "):
            flush_abstract()
            hd = s[3:].strip()
            if hd == "Abstract":
                in_abstract = True
                i += 1
                continue
            in_references = (hd == "References")
            extra_cls = " refs-heading" if in_references else (" appendix-heading" if hd.startswith("Appendix") else "")
            parts.append(f'<h2 class="sec-h2{extra_cls}">{render_inline(hd)}</h2>')
            i += 1
            continue

        if s.startswith("### "):
            parts.append(f'<h3 class="sec-h3">{render_inline(s[4:].strip())}</h3>')
            i += 1
            continue

        if s.startswith("#### "):
            parts.append(f'<h4 class="sec-h4">{render_inline(s[5:].strip())}</h4>')
            i += 1
            continue

        # Abstract content
        if in_abstract:
            if s.startswith("**Keywords:**"):
                kw_body = s[len("**Keywords:**"):].strip()
                keywords_html = f"<strong>Index Terms—</strong>{render_inline(kw_body)}"
            else:
                abstract_buf.append(s)
            i += 1
            continue

        # Display math $$...$$
        if s.startswith("$$") and s.endswith("$$") and len(s) > 4:
            parts.append(render_display_math(s[2:-2]))
            i += 1
            continue

        # Figure ![caption](path)
        fig_m = re.match(r"^!\[([^\]]+)\]\(([^)]+)\)$", s)
        if fig_m:
            cap, rel = fig_m.group(1), fig_m.group(2)
            data_uri = embed_figure_b64(rel)
            parts.append('<figure class="paper-fig">')
            parts.append(f'<img src="{data_uri}" alt="{html.escape(cap, quote=True)}" />')
            # Bold the "Figure N:" prefix cleanly
            cap_html = render_inline(cap)
            cap_html = re.sub(r"^(Figure\s+\d+:)", r"<strong>\1</strong>", cap_html)
            parts.append(f"<figcaption>{cap_html}</figcaption>")
            parts.append("</figure>")
            i += 1
            continue

        # Markdown Table (optionally grab immediately preceding caption & following note for keep-together!)
        if s.startswith("|") and (i + 1 < n) and re.match(r"^\|[\s:|-]+\|$", lines[i + 1].strip()):
            hdr = split_table_row(s)
            i += 2  # skip header + separator
            rows: List[List[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(split_table_row(lines[i]))
                i += 1
            ncols = len(hdr)
            is_appendix_tbl = (len(hdr) == 5 and "Linux Kernel" in hdr[-1])
            tcls = "tbl-wide" if ncols >= 8 else ("tbl-med" if ncols >= 6 else "tbl-std")
            if is_appendix_tbl:
                tcls += " tbl-a1"

            # Pull immediately preceding caption out of parts if present
            cap_html = ""
            if parts and parts[-1].startswith('<p class="table-caption">'):
                cap_html = parts.pop()

            # Peek ahead (skipping blank lines) for an immediate *Note:* / *Notes:* line
            note_html = ""
            j = i
            while j < n and not lines[j].strip():
                j += 1
            if j < n and lines[j].strip().startswith(("*Note:*", "*Notes:*")):
                note_html = f'<p class="table-note">{render_inline(lines[j].strip())}</p>'
                i = j + 1

            tbl_html = [f'<div class="table-wrap"><table class="acad-table {tcls}">']
            tbl_html.append("<thead><tr>" + "".join(f"<th>{render_inline(c)}</th>" for c in hdr) + "</tr></thead>")
            tbl_html.append("<tbody>")
            for r in rows:
                r_pad = r + [""] * max(0, ncols - len(r))
                tbl_html.append("<tr>" + "".join(f"<td>{render_inline(c)}</td>" for c in r_pad[:ncols]) + "</tr>")
            tbl_html.append("</tbody></table></div>")

            # Keep short/medium tables (<=14 rows) cleanly together so no 1-row orphan stubs occur!
            if len(rows) <= 14:
                parts.append('<div class="table-keep">' + cap_html + "".join(tbl_html) + note_html + "</div>")
            else:
                if cap_html:
                    parts.append(cap_html)
                parts.append("".join(tbl_html))
                if note_html:
                    parts.append(note_html)
            continue

        # Ordered list (1. ...)
        if re.match(r"^\d+\.\s+", s):
            parts.append('<ol class="acad-ol">')
            while i < n and re.match(r"^\d+\.\s+", lines[i].strip()):
                item_txt = re.sub(r"^\d+\.\s+", "", lines[i].strip())
                i += 1
                sub_items: List[str] = []
                while i < n and re.match(r"^\s{2,}[-*]\s+", lines[i]):
                    sub_items.append(re.sub(r"^\s+[-*]\s+", "", lines[i]).strip())
                    i += 1
                li_html = render_inline(item_txt)
                if sub_items:
                    li_html += '<ul class="acad-ul-nested">' + "".join(
                        f"<li>{render_inline(si)}</li>" for si in sub_items
                    ) + "</ul>"
                parts.append(f"<li>{li_html}</li>")
            parts.append("</ol>")
            continue

        # Unordered list (- ...)
        if re.match(r"^-\s+", s):
            parts.append('<ul class="acad-ul">')
            while i < n and re.match(r"^-\s+", lines[i].strip()):
                item_txt = re.sub(r"^-\s+", "", lines[i].strip())
                parts.append(f"<li>{render_inline(item_txt)}</li>")
                i += 1
            parts.append("</ul>")
            continue

        # References entry [N] ...
        if in_references and re.match(r"^\[\d+\]\s+", s):
            m_ref = re.match(r"^(\[\d+\])\s+(.*)$", s)
            assert m_ref
            parts.append(
                f'<p class="ref-item"><span class="ref-num">{m_ref.group(1)}</span> {render_inline(m_ref.group(2))}</p>'
            )
            i += 1
            continue

        # Table caption (**Table N: ...**)
        if re.match(r"^\*\*Table\s+[A-Z0-9]+:", s):
            parts.append(f'<p class="table-caption">{render_inline(s)}</p>')
            i += 1
            continue

        # Table notes (*Note:* / *Notes:*)
        if s.startswith(("*Note:*", "*Notes:*")):
            parts.append(f'<p class="table-note">{render_inline(s)}</p>')
            i += 1
            continue

        # Regular paragraph (join consecutive plain lines)
        para_lines = [s]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt == "---"
                or nxt.startswith(("#", "|", "![", "$$", "- ", "*Note:*", "*Notes:*"))
                or re.match(r"^\d+\.\s+", nxt)
                or re.match(r"^\*\*Table\s+[A-Z0-9]+:", nxt)
            ):
                break
            para_lines.append(nxt)
            i += 1
        parts.append(f'<p class="body-p">{render_inline(" ".join(para_lines))}</p>')

    flush_abstract()
    return title, "\n".join(parts)


CSS = r"""
@page {
  size: letter;
  margin: 0.78in 0.72in 0.78in 0.72in;
  @top-center {
    content: "EpochGate: Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers — Preprint (v1.1)";
    font-family: "Times New Roman", Georgia, serif;
    font-size: 7.8pt;
    font-style: italic;
    color: #64748B;
    border-bottom: 0.4pt solid #CBD5E1;
    padding-bottom: 3pt;
    margin-bottom: 6pt;
    width: 100%;
  }
  @bottom-center {
    content: counter(page);
    font-family: "Times New Roman", Georgia, serif;
    font-size: 8.8pt;
    color: #475569;
  }
}
@page :first {
  @top-left { content: ""; }
  @top-center { content: ""; border-bottom: none; }
  @top-right { content: ""; }
}

* { box-sizing: border-box; }
body {
  font-family: "Times New Roman", "Liberation Serif", Georgia, serif;
  font-size: 10pt;
  line-height: 1.42;
  color: #111827;
  margin: 0;
  padding: 0;
  text-rendering: optimizeLegibility;
}

/* Title Block */
.title-block {
  text-align: center;
  margin-bottom: 13pt;
  padding-bottom: 10pt;
  border-bottom: 1.2pt solid #1B365D;
}
.title-block h1 {
  font-size: 15.6pt;
  line-height: 1.24;
  font-weight: 700;
  color: #0F172A;
  margin: 0 0 8pt 0;
}
.author-name {
  font-size: 11.2pt;
  font-weight: 700;
  color: #1E293B;
  margin-bottom: 2pt;
}
.author-meta {
  font-size: 9.2pt;
  color: #334155;
  margin-bottom: 2pt;
}
.subtitle {
  font-size: 9.0pt;
  color: #475569;
  margin-top: 4pt;
}

/* Abstract */
.abstract-box {
  background: #F8FAFC;
  border-left: 3pt solid #1B365D;
  border-top: 0.5pt solid #E2E8F0;
  border-right: 0.5pt solid #E2E8F0;
  border-bottom: 0.5pt solid #E2E8F0;
  padding: 9pt 12pt;
  margin: 0 0 13pt 0;
  break-inside: avoid;
}
.abstract-text {
  font-size: 9.4pt;
  line-height: 1.38;
  text-align: justify;
  margin: 0 0 6pt 0;
}
.keywords-text {
  font-size: 8.8pt;
  line-height: 1.34;
  color: #1E293B;
  margin: 0;
}

/* Headings */
.sec-h2 {
  font-size: 12pt;
  font-weight: 700;
  color: #1B365D;
  border-bottom: 0.75pt solid #CBD5E1;
  padding-bottom: 2pt;
  margin: 15pt 0 7pt 0;
  break-after: avoid;
  page-break-after: avoid;
}
.appendix-heading {
  break-before: page;
  page-break-before: always;
}
.sec-h3 {
  font-size: 10.6pt;
  font-weight: 700;
  color: #0F172A;
  margin: 11pt 0 4.5pt 0;
  break-after: avoid;
  page-break-after: avoid;
}
.sec-h4 {
  font-size: 10pt;
  font-weight: 700;
  font-style: italic;
  color: #1E293B;
  margin: 8.5pt 0 3.5pt 0;
  break-after: avoid;
  page-break-after: avoid;
}

/* Paragraphs & Lists */
.body-p {
  margin: 0 0 6.5pt 0;
  text-align: justify;
  hyphens: auto;
  orphans: 3;
  widows: 3;
}
.acad-ol, .acad-ul {
  margin: 3pt 0 7.5pt 0;
  padding-left: 18pt;
}
.acad-ol li, .acad-ul li {
  margin-bottom: 3.5pt;
  text-align: justify;
  hyphens: auto;
}
.acad-ul-nested {
  margin: 2.5pt 0 3pt 0;
  padding-left: 15pt;
}
.acad-ul-nested li {
  margin-bottom: 2pt;
}

/* Inline Code & Links */
code {
  font-family: Consolas, "Courier New", monospace;
  font-size: 8.4pt;
  background: #F1F5F9;
  padding: 0.4pt 2.4pt;
  border-radius: 2pt;
  color: #0F172A;
  overflow-wrap: anywhere;
}
a {
  color: #1B365D;
  text-decoration: none;
}
a.url {
  font-family: Consolas, "Courier New", monospace;
  font-size: 8.0pt;
  overflow-wrap: anywhere;
}

/* Math Typography */
.math {
  font-family: "Cambria Math", "Times New Roman", Georgia, serif;
}
.math-nowrap {
  white-space: nowrap;
}
.math i, .fsm-eq i { font-family: "Times New Roman", Georgia, serif; font-style: italic; }
.math .m-rm { font-style: normal; font-family: "Times New Roman", Georgia, serif; }
.math sub, .math sup { font-size: 72%; line-height: 0; }
.fn-mark { font-size: 72%; margin-left: 0.9pt; font-weight: 600; vertical-align: super; line-height: 0; }
.math-display {
  text-align: center;
  margin: 8pt 0 9pt 0;
  padding: 7pt 10pt;
  background: #F8FAFC;
  border: 0.5pt solid #E2E8F0;
  border-radius: 3pt;
  break-inside: avoid;
}
.fsm-eq {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: center;
  gap: 3pt;
  font-family: "Cambria Math", "Times New Roman", serif;
  font-size: 9.2pt;
}
.fsm-state, .fsm-note {
  display: inline-block;
  white-space: nowrap;
}
.fsm-eq .m-rm { font-family: Consolas, "Courier New", monospace; font-size: 8.3pt; font-weight: 600; color: #0F172A; }
.fsm-arr {
  display: inline-flex;
  flex-direction: column;
  align-items: stretch;
  margin: 0 3pt;
}
.fsm-lbl {
  font-size: 7.5pt;
  color: #1B365D;
  padding: 0 4pt;
  text-align: center;
  margin-bottom: 1pt;
  white-space: nowrap;
}
.fsm-lbl .m-rm { font-size: 7.3pt; color: #1B365D; }
.fsm-line {
  display: flex;
  align-items: center;
  height: 6pt;
}
.fsm-line::before {
  content: "";
  flex: 1;
  height: 0.9pt;
  background: #1B365D;
  margin-right: -2pt;
}
.fsm-line::after {
  content: "▸";
  font-size: 8.5pt;
  line-height: 1;
  color: #1B365D;
}
.m-op { font-size: 11pt; color: #1B365D; }
.m-quad { display: inline-block; width: 6pt; }

/* Tables (Academic booktabs style) */
.table-keep {
  break-inside: avoid;
  page-break-inside: avoid;
  margin: 8pt 0 9pt 0;
}
.table-keep .table-caption { margin-top: 0; }
.table-keep .table-note { margin-bottom: 0; }
.table-caption {
  font-size: 9.0pt;
  line-height: 1.32;
  color: #0F172A;
  margin: 10pt 0 4pt 0;
  break-after: avoid;
  page-break-after: avoid;
}
.table-wrap {
  width: 100%;
  margin: 0 0 4pt 0;
}
.acad-table {
  width: 100%;
  border-collapse: collapse;
  border-top: 1.4pt solid #1B365D;
  border-bottom: 1.4pt solid #1B365D;
  table-layout: auto;
}
.acad-table thead {
  display: table-header-group;
}
.acad-table th {
  background: #EEF3F9;
  color: #0F172A;
  font-weight: 700;
  text-align: left;
  border-bottom: 0.9pt solid #1B365D;
  vertical-align: bottom;
}
.acad-table td {
  border-bottom: 0.4pt solid #E2E8F0;
  vertical-align: top;
  overflow-wrap: break-word;
}
.acad-table tbody tr:nth-child(even) {
  background: #FAFCFF;
}
.acad-table tbody tr {
  break-inside: avoid;
  page-break-inside: avoid;
}
.acad-table code { overflow-wrap: break-word; }
.tbl-a1 th:last-child, .tbl-a1 td:last-child { white-space: nowrap; }
.tbl-std { font-size: 8.2pt; line-height: 1.28; }
.tbl-std th, .tbl-std td { padding: 3.2pt 4.5pt; }
.tbl-std code { font-size: 7.4pt; padding: 0 1.5pt; }

.tbl-med { font-size: 7.6pt; line-height: 1.25; }
.tbl-med th, .tbl-med td { padding: 2.8pt 3.6pt; }
.tbl-med code { font-size: 6.9pt; padding: 0 1.2pt; }

.tbl-wide { font-size: 6.9pt; line-height: 1.22; }
.tbl-wide th, .tbl-wide td { padding: 2.3pt 2.8pt; }
.tbl-wide code { font-size: 6.3pt; padding: 0 1pt; }

.table-note {
  font-size: 8.0pt;
  line-height: 1.3;
  color: #334155;
  margin: 2pt 0 9pt 0;
  text-align: justify;
  break-before: avoid;
  page-break-before: avoid;
}
.table-note code { font-size: 7.3pt; }

/* Figures */
.paper-fig {
  margin: 10pt 0 11pt 0;
  padding: 4pt 0;
  text-align: center;
  break-inside: avoid;
  page-break-inside: avoid;
}
.paper-fig img {
  max-width: 100%;
  max-height: 7.4in;
  width: auto;
  height: auto;
  display: block;
  margin: 0 auto 5pt auto;
}
.paper-fig figcaption {
  font-size: 8.6pt;
  line-height: 1.32;
  color: #1E293B;
  text-align: justify;
  padding: 0 6pt;
}

/* References */
.ref-item {
  font-size: 8.5pt;
  line-height: 1.32;
  margin: 0 0 3.8pt 0;
  padding-left: 22pt;
  text-indent: -22pt;
  text-align: left;
  break-inside: avoid;
}
.ref-num {
  display: inline-block;
  width: 22pt;
  text-indent: 0;
  font-weight: 600;
  color: #1B365D;
}
"""


def main() -> None:
    md_text = MD_PATH.read_text(encoding="utf-8")
    title, body_html = parse_markdown_to_html_body(md_text)

    # Strict audit: verify zero unrendered TeX math delimiters or commands remain outside <code>!
    no_code = re.sub(r"<code>.*?</code>", "", body_html, flags=re.S)
    no_img = re.sub(r'src="data:image/[^"]+"', 'src="IMG"', no_code)
    stray_dollar = re.findall(r"\$[^<\s]{1,20}", no_img)
    stray_tex = re.findall(r"\\(?:text|xrightarrow|subseteq|times|cdot|Delta|tau|pi|sum|max)\b", no_img)
    if stray_dollar or stray_tex:
        raise RuntimeError(f"Unrendered LaTeX detected! dollar={stray_dollar[:5]}, tex={stray_tex[:5]}")

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(title)}</title>
<style>
{CSS}
</style>
</head>
<body>
{body_html}
</body>
</html>
"""
    HTML_PATH.write_text(full_html, encoding="utf-8")

    browser = find_browser()
    cmd = [
        str(browser),
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        f"--print-to-pdf={PDF_PATH}",
        HTML_PATH.as_uri(),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if res.returncode != 0 or not PDF_PATH.exists():
        raise RuntimeError(f"Chrome PDF build failed rc={res.returncode}: {res.stderr}")

    import pymupdf

    doc = pymupdf.open(str(PDF_PATH))
    n_pages = len(doc)
    full_txt = "\n".join(page.get_text("text") for page in doc)
    # Strict post-PDF regression guards
    leaked = re.findall(r"\\(?:text|xrightarrow|subseteq|Delta|tau)\b", full_txt)
    if leaked:
        raise RuntimeError(f"Raw LaTeX leaked into PDF text: {leaked[:5]}")
    leaked_tags = re.findall(r"<\s*/?\s*(?:i|sub|sup|span|code|strong|em)\b", full_txt)
    if leaked_tags:
        raise RuntimeError(f"Broken HTML tags leaked into PDF text: {leaked_tags[:5]}")
    if r"\|" in full_txt:
        raise RuntimeError("Escaped pipe '\\|' leaked into PDF text!")
    doc.close()

    # Clean up intermediate HTML so paper/ stays tidy
    HTML_PATH.unlink(missing_ok=True)
    print(f"SUCCESS: Built {PDF_PATH} ({n_pages} pages, {PDF_PATH.stat().st_size:,d} bytes, 0 TeX leaks)")


if __name__ == "__main__":
    main()
