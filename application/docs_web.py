"""Podgląd dokumentacji MPAGR pod /guide.

Montowanie w application/api.py, w create_app():
    from .docs_web import create_docs_router
    api.include_router(create_docs_router(app_ctx))

Pliki są szukane kolejno w /var/lib/mpagr/docs, data/docs i docs.
"""

from __future__ import annotations

import re
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse

DOC_DIRS = ("/var/lib/mpagr/docs", "data/docs", "docs")

_TOC_LINE = re.compile(r"^(##+)\s+(.+)$")


def _docs_dir() -> Path:
    """Zwraca pierwszy istniejący katalog dokumentacji."""
    for candidate in DOC_DIRS:
        path = Path(candidate)
        if path.is_dir():
            return path
    return Path(DOC_DIRS[0])


def _escape(text: str) -> str:
    """Zabezpiecza znaki specjalne HTML."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _inline(text: str) -> str:
    """Zamienia formatowanie w wierszu (kod, pogrubienie, linki) na HTML."""
    text = _escape(text)
    text = re.sub(r"`([^`]+)`",
                  r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*",
                  r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)",
                  r'<a href="\2">\1</a>', text)
    return text


def _markdown_to_html(md: str) -> tuple[str, str]:
    """Zamienia Markdown na parę (html, spis_treści).

    Obsługuje nagłówki, tabele, listy i bloki kodu.
    """
    lines = md.splitlines()
    out: list[str] = []
    toc: list[tuple[int, str, str]] = []

    in_code = False
    code_lines: list[str] = []
    in_table = False
    list_stack: list[str] = []

    heading_slug = {}

    def close_list():
        """Zamyka otwarte listy."""
        while list_stack:
            out.append("</%s>" % list_stack.pop())

    def close_table():
        """Zamyka otwartą tabelę."""
        nonlocal in_table
        if in_table:
            out.append("</tbody></table>")
            in_table = False

    index = 0
    while index < len(lines):
        line = lines[index]

        # Blok kodu
        if line.strip().startswith("```"):
            if in_code:
                body = "\n".join(code_lines)
                out.append(
                    '<pre class="code"><code>%s</code></pre>' % _escape(body)
                )
                code_lines = []
                in_code = False
            else:
                close_list()
                close_table()
                in_code = True
            index += 1
            continue

        if in_code:
            code_lines.append(line)
            index += 1
            continue

        # Tabela: wiersz nagłówka i wiersz separatora
        if "|" in line and index + 1 < len(lines) and \
                re.match(r"^\s*\|?[\s:|-]+\|?\s*$", lines[index + 1]) and \
                set(lines[index + 1].replace("|", "").strip()) <= set("-: "):
            close_list()
            close_table()
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            out.append('<table><thead><tr>%s</tr></thead><tbody>' % "".join(
                "<th>%s</th>" % _inline(h) for h in header))
            in_table = True
            index += 2
            while index < len(lines) and "|" in lines[index]:
                row = [c.strip() for c in lines[index].strip().strip("|").split("|")]
                out.append("<tr>%s</tr>" % "".join(
                    "<td>%s</td>" % _inline(c) for c in row))
                index += 1
            continue

        # Nagłówki
        match = _TOC_LINE.match(line)
        if match:
            close_list()
            close_table()
            level = len(match.group(1))
            text = match.group(2).strip()
            slug = re.sub(r"[^a-z0-9-]+", "-", text.lower()).strip("-")
            while slug in heading_slug:
                slug += "-x"
            heading_slug[slug] = True
            toc.append((level, text, slug))
            out.append('<h%d id="%s">%s</h%d>'
                       % (level, slug, _inline(text), level))
            index += 1
            continue

        # Linia pozioma
        if re.match(r"^\s*---+\s*$", line):
            close_list()
            close_table()
            out.append("<hr/>")
            index += 1
            continue

        # Listy
        list_match = re.match(r"^(\s*)([-*+])\s+(.*)$", line)
        if list_match:
            close_table()
            indent, marker, item = list_match.groups()
            tag = "ul" if marker in "-*" else "ol"
            want = int(len(indent) / 2)
            while list_stack and len(list_stack) > want:
                out.append("</%s>" % list_stack.pop())
            if not list_stack or list_stack[-1] != tag:
                out.append("<%s>" % tag)
                list_stack.append(tag)
            out.append("<li>%s</li>" % _inline(item))
            index += 1
            continue

        # Akapit
        if line.strip():
            close_list()
            close_table()
            out.append("<p>%s</p>" % _inline(line))

        index += 1

    close_list()
    close_table()

    toc_html = []
    for level, text, slug in toc:
        pad = "  " * (level - 2)
        toc_html.append('%s<li><a href="#%s">%s</a></li>'
                        % (pad, slug, _escape(text)))

    return "\n".join(out), "\n".join(toc_html)


_CSS = """
body{margin:0;background:#0f1115;color:#d7dbe0;
  font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}
header{padding:10px 16px;border-bottom:1px solid #30363d;display:flex;
  gap:16px;align-items:center;position:sticky;top:0;background:#0f1115;z-index:2}
header b{color:#58a6ff;letter-spacing:.08em}
header a{color:#8b949e;text-decoration:none}header a:hover{color:#58a6ff}
main{padding:16px;max-width:1180px}
h1,h2,h3,h4{color:#58a6ff;margin:18px 0 8px}
h1{font-size:17px}h2{font-size:14px}h3{font-size:13px}
h2{border-bottom:1px solid #30363d;padding-bottom:4px}
p{margin:6px 0}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:12px}
th,td{border-bottom:1px solid #30363d;padding:4px 8px;text-align:left;
  vertical-align:top}
th{color:#8b949e;background:#161b22}
tr:hover td{background:#161b22}
pre.code{background:#0d1117;border:1px solid #30363d;border-radius:4px;
  padding:10px;overflow:auto;max-height:520px}
pre.code code{white-space:pre-wrap;overflow-wrap:anywhere}
code{background:#161b22;padding:1px 5px;border-radius:3px;font-size:12px}
pre.code code{background:none;padding:0}
a{color:#58a6ff}
hr{border:0;border-top:1px solid #30363d;margin:14px 0}
.toc{background:#0d1117;border:1px solid #30363d;border-radius:6px;
  padding:10px 16px;margin:12px 0}
.toc ul{margin:4px 0;padding-left:18px;list-style:disc}
.toc a{color:#d7dbe0;text-decoration:none}
.toc a:hover{color:#58a6ff}
nav.doclist{display:flex;flex-wrap:wrap;gap:8px}
nav.doclist a{background:#161b22;border:1px solid #30363d;border-radius:4px;
  padding:6px 12px;color:#d7dbe0;text-decoration:none}
nav.doclist a:hover{border-color:#58a6ff;color:#58a6ff}
"""


def _shell(body: str, active: str = "") -> str:
    """Osadza treść w szablonie strony dokumentacji."""
    nav = "<a href='/guide'>index</a>"
    for path in sorted(_docs_dir().glob("*.md")):
        cls = "style='color:#58a6ff'" if path.name == active else ""
        nav += "<a href='/guide/%s' %s>%s</a>" % (path.name, cls, path.name)
    return (
        "<!doctype html><html lang='pl'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>MPAGR - dokumentacja</title>"
        "<style>%s</style></head><body>"
        "<header><b>MPAGR</b><nav class='doclist'>%s</nav>"
        "<span style='margin-left:auto'>"
        "<a href='/ui'>konsola</a>"
        "<a href='/docs'>API (Swagger)</a></span></header>"
        "<main>%s</main></body></html>"
    ) % (_CSS, nav, body)


def create_docs_router(ctx=None) -> APIRouter:
    """Buduje router z podglądem dokumentacji."""
    router = APIRouter()

    @router.get("/guide", response_class=HTMLResponse,
                include_in_schema=False)
    def guide_index():
        """Wyświetla listę dokumentów."""
        base = _docs_dir()
        files = sorted(base.glob("*.md")) if base.is_dir() else []
        if not files:
            raise HTTPException(
                status_code=404,
                detail="brak plików .md w %s" % base,
            )
        body = ("<h2>Dokumentacja MPAGR</h2>"
                "<p>Dostępne dokumenty (Markdown, do pobrania i do XWiki):</p>"
                "<ul>%s</ul>" % "".join(
                    "<li><a href='/guide/%s'>%s</a> (%s B) "
                    "<a href='/guide/%s/download'>[pobierz .md]</a></li>"
                    % (p.name, p.name, f"{p.stat().st_size:,}", p.name)
                    for p in files))
        return HTMLResponse(_shell(body))

    @router.get("/guide/{name}", response_class=HTMLResponse,
                include_in_schema=False)
    def guide_page(name: str):
        """Wyświetla wybrany dokument."""
        if "/" in name or name not in {p.name for p in _docs_dir().glob("*.md")}:
            raise HTTPException(status_code=404, detail="brak dokumentu")
        path = _docs_dir() / name
        md = path.read_text(encoding="utf-8", errors="replace")
        html, toc = _markdown_to_html(md)
        toc_block = ('<div class="toc"><b>Spis treści</b><ul>%s</ul></div>'
                     % toc if toc else "")
        return HTMLResponse(_shell(toc_block + html, active=name))

    @router.get("/guide/{name}/download", response_class=PlainTextResponse,
                include_in_schema=False)
    def guide_download(name: str):
        """Zwraca plik .md do pobrania."""
        path = _docs_dir() / name
        if not path.is_file() or path.suffix != ".md":
            raise HTTPException(status_code=404, detail="brak dokumentu")
        return PlainTextResponse(
            path.read_text(encoding="utf-8", errors="replace"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition":
                     'attachment; filename="%s"' % name},
        )

    return router