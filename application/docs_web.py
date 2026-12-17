"""Podgląd dokumentacji MPAGR pod /guide.

Montowanie w application/api.py, w create_app():
    from .docs_web import create_docs_router
    api.include_router(create_docs_router(app_ctx))

Pliki są szukane kolejno w docs/ i data/docs katalogu aplikacji, a potem
w /var/lib/mpagr/docs. Dzięki temu po aktualizacji kodu widać dokumentację
z tej samej wersji, a nie starszą kopię z katalogu danych.
"""

from __future__ import annotations

import re
import time
import unicodedata
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse

from .paths import DATA, ROOT

DOC_DIRS = (ROOT / "docs", DATA / "docs", Path("/var/lib/mpagr/docs"))

_HEADING = re.compile(r"^(#{1,6})\s+(.+)$")
_LIST = re.compile(r"^(\s*)([-*+]|\d+\.)\s+(.*)$")
_CELL_SPLIT = re.compile(r"(?<!\\)\|")


def _docs_dir() -> Path:
    """Zwraca pierwszy katalog z plikami .md."""
    for path in DOC_DIRS:
        if path.is_dir() and any(path.glob("*.md")):
            return path
    return DOC_DIRS[0]


def _escape(text: str) -> str:
    """Zabezpiecza znaki specjalne HTML."""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _slug(text: str) -> str:
    """Zamienia tytuł nagłówka na identyfikator kotwicy (bez polskich znaków)."""
    plain = unicodedata.normalize("NFKD", text.lower().replace("ł", "l"))
    plain = plain.encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-") or "sekcja"


def _inline(text: str) -> str:
    """Zamienia formatowanie w wierszu (kod, pogrubienie, linki) na HTML."""
    codes: list[str] = []

    def keep(match):
        codes.append("<code>%s</code>" % _escape(match.group(1).replace("\\|", "|")))
        return "\x00%d\x00" % (len(codes) - 1)

    text = _escape(re.sub(r"`([^`]+)`", keep, text))
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return re.sub("\x00(\\d+)\x00", lambda m: codes[int(m.group(1))], text)


def _cells(line: str) -> list[str]:
    """Dzieli wiersz tabeli na komórki; \\| to zwykła kreska."""
    # Kreska wewnątrz `kodu` też nie rozdziela komórek.
    line = re.sub(r"`[^`]*`", lambda m: re.sub(r"(?<!\\)\|", r"\\|", m.group(0)), line.strip())
    line = line[1:] if line.startswith("|") else line
    line = line[:-1] if line.endswith("|") and not line.endswith("\\|") else line
    return [cell.strip().replace("\\|", "|") for cell in _CELL_SPLIT.split(line)]


def _markdown_to_html(md: str) -> tuple[str, str]:
    """Zamienia Markdown na parę (html, spis_treści).

    Obsługuje nagłówki, akapity, tabele, listy punktowane i numerowane,
    cytaty oraz bloki kodu.
    """
    lines = md.splitlines()
    out: list[str] = []
    toc: list[str] = []
    slugs: set[str] = set()
    paragraph: list[str] = []
    lists: list[tuple[int, str]] = []

    def flush():
        """Zamyka otwarty akapit i listy."""
        if paragraph:
            out.append("<p>%s</p>" % "".join(paragraph).strip())
            paragraph.clear()
        while lists:
            out.append("</li></%s>" % lists.pop()[1])

    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        if stripped.startswith("```"):
            flush()
            body = []
            index += 1
            while index < len(lines) and not lines[index].strip().startswith("```"):
                body.append(lines[index])
                index += 1
            out.append('<pre class="code"><code>%s</code></pre>' % _escape("\n".join(body)))
            index += 1
            continue

        follower = lines[index + 1].strip() if index + 1 < len(lines) else ""
        if "|" in line and "-" in follower and set(follower) <= set("|-: "):
            flush()
            out.append('<div class="tw"><table><thead><tr>%s</tr></thead><tbody>' % "".join(
                "<th>%s</th>" % _inline(cell) for cell in _cells(line)))
            index += 2
            while index < len(lines) and "|" in lines[index]:
                out.append("<tr>%s</tr>" % "".join(
                    "<td>%s</td>" % _inline(cell) for cell in _cells(lines[index])))
                index += 1
            out.append("</tbody></table></div>")
            continue

        heading = _HEADING.match(line)
        item = _LIST.match(line)
        if heading:
            flush()
            level, text = len(heading.group(1)), heading.group(2).strip()
            slug = _slug(text)
            while slug in slugs:
                slug += "-x"
            slugs.add(slug)
            if level in (2, 3):
                toc.append('<li class="l%d"><a href="#%s">%s</a></li>'
                           % (level, slug, _escape(text.replace("`", ""))))
            out.append('<h%d id="%s">%s</h%d>' % (level, slug, _inline(text), level))
        elif re.match(r"^\s*---+\s*$", line):
            flush()
            out.append("<hr>")
        elif item:
            if paragraph:
                flush()
            indent = len(item.group(1))
            tag = "ul" if item.group(2) in "-*+" else "ol"
            while lists and indent < lists[-1][0]:
                out.append("</li></%s>" % lists.pop()[1])
            if lists and indent == lists[-1][0]:
                out.append("</li><li>%s" % _inline(item.group(3)))
            else:
                start = item.group(2).rstrip(".")
                attr = ' start="%s"' % start if tag == "ol" and start != "1" else ""
                out.append("<%s%s><li>%s" % (tag, attr, _inline(item.group(3))))
                lists.append((indent, tag))
        elif not stripped:
            flush()
        elif stripped.startswith(">"):
            flush()
            out.append("<blockquote>%s</blockquote>" % _inline(stripped.lstrip("> ")))
        elif lists and line.startswith(" "):
            out.append(" " + _inline(stripped))
        else:
            if lists:
                flush()
            tail = "<br>" if line.endswith("  ") else " "
            paragraph.append(_inline(stripped) + tail)
        index += 1

    flush()
    return "\n".join(out), "\n".join(toc)


_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#0f1115;color:#d7dbe0;
  font:14.5px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{padding:9px 18px;border-bottom:1px solid #30363d;display:flex;flex-wrap:wrap;
  gap:8px 16px;align-items:center;position:sticky;top:0;background:#0f1115;z-index:2}
header b{color:#58a6ff;letter-spacing:.08em;font-family:ui-monospace,Menlo,monospace}
header a{color:#8b949e;text-decoration:none;border:1px solid transparent;
  border-radius:999px;padding:2px 12px}
header a:hover{color:#d7dbe0;border-color:#58a6ff}
header a.on{background:#1f6feb;color:#fff}
header .right{margin-left:auto;display:flex;gap:6px}
.page{display:grid;grid-template-columns:290px minmax(0,1fr);gap:28px;
  max-width:1420px;margin:0 auto;padding:0 18px}
aside{position:sticky;top:52px;align-self:start;max-height:calc(100vh - 52px);
  overflow:auto;padding:14px 0;font-size:13px}
aside input{width:100%;background:#0d1117;border:1px solid #30363d;border-radius:6px;
  color:#d7dbe0;padding:6px 10px;font:inherit;margin-bottom:8px}
aside ul{list-style:none;margin:0;padding:0}
aside li a{display:block;color:#8b949e;text-decoration:none;padding:3px 8px;
  border-left:2px solid #21262d;line-height:1.4}
aside li.l2 a{color:#d7dbe0;margin-top:4px}
aside li.l3 a{padding-left:20px}
aside li a:hover,aside li a.on{color:#58a6ff;border-left-color:#58a6ff;background:#161b22}
main{padding:14px 0 60vh;min-width:0;max-width:960px}
h1,h2,h3,h4{line-height:1.3;scroll-margin-top:62px}
h1{font-size:25px;margin:8px 0 12px}
h2{font-size:19px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #30363d;color:#58a6ff}
h3{font-size:15.5px;margin:24px 0 6px}
p{margin:8px 0}li{margin:3px 0}
.tw{overflow-x:auto;margin:10px 0;border:1px solid #30363d;border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #21262d;padding:6px 10px;text-align:left;vertical-align:top}
tr:last-child td{border-bottom:0}
th{color:#8b949e;background:#161b22;font-weight:600}
tbody tr:hover td{background:#141920}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
code{background:#1b2028;padding:1px 5px;border-radius:4px;font-size:12.5px;overflow-wrap:anywhere}
pre.code{background:#0b0e13;border:1px solid #30363d;border-radius:8px;
  padding:12px 14px;overflow:auto;font-size:12.5px;line-height:1.5}
pre.code code{background:none;padding:0;white-space:pre;overflow-wrap:normal}
blockquote{margin:10px 0;padding:6px 14px;border-left:3px solid #58a6ff;background:#161b22}
a{color:#58a6ff}
hr{border:0;border-top:1px solid #21262d;margin:22px 0}
.meta{color:#8b949e;font-size:12px}
.docs{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;
  max-width:960px;margin:0 auto;padding:18px}
.doc{border:1px solid #30363d;border-radius:10px;background:#0b0e13;padding:16px 18px}
.doc h2{border:0;margin:0 0 6px;padding:0}
.doc h2 a{text-decoration:none}
@media(max-width:860px){.page{grid-template-columns:1fr}
  aside{position:static;max-height:260px;border-bottom:1px solid #30363d}}
@media print{header,aside{display:none}.page{display:block}main{padding:0}}
"""

_JS = """
var q=document.getElementById('tocq'),items=[].slice.call(document.querySelectorAll('aside li'));
if(q)q.oninput=function(){var v=q.value.toLowerCase();items.forEach(function(li){
  li.style.display=li.textContent.toLowerCase().indexOf(v)<0?'none':'';});};
var heads=[].slice.call(document.querySelectorAll('main h2,main h3'));
function mark(){var cur=null;heads.forEach(function(h){if(h.getBoundingClientRect().top<90)cur=h.id;});
  items.forEach(function(li){var a=li.firstElementChild;
    a.classList.toggle('on',a.getAttribute('href')==='#'+cur);});}
addEventListener('scroll',mark,{passive:true});mark();
"""


def _title(path: Path) -> str:
    """Zwraca tytuł dokumentu z pierwszego nagłówka."""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("# "):
            return line[2:].replace("`", "").strip()
    return path.stem


def _updated(path: Path) -> str:
    """Zwraca datę zmiany pliku."""
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(path.stat().st_mtime))


def _shell(body: str, active: str = "") -> str:
    """Osadza treść w szablonie strony dokumentacji."""
    nav = "".join(
        "<a href='/guide/%s'%s>%s</a>" % (
            path.name, " class='on'" if path.name == active else "",
            _escape(_title(path).split(" - ")[-1].capitalize()
                    if path.name.startswith("MPAGR-") else _title(path)))
        for path in sorted(_docs_dir().glob("*.md"), key=lambda p: not p.name.startswith("MPAGR")))
    return (
        "<!doctype html><html lang='pl'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>MPAGR - dokumentacja</title>"
        "<style>%s</style></head><body>"
        "<header><a href='/guide'><b>MPAGR</b></a>%s"
        "<span class='right'><a href='/ui'>Konsola</a>"
        "<a href='/docs'>API (Swagger)</a></span></header>"
        "%s<script>%s</script></body></html>"
    ) % (_CSS, nav, body, _JS)


def create_docs_router(ctx=None) -> APIRouter:
    """Buduje router z podglądem dokumentacji."""
    router = APIRouter()

    @router.get("/guide", response_class=HTMLResponse,
                include_in_schema=False)
    def guide_index():
        """Wyświetla listę dokumentów."""
        base = _docs_dir()
        files = sorted(base.glob("*.md"), key=lambda p: not p.name.startswith("MPAGR"))
        if not files:
            raise HTTPException(
                status_code=404,
                detail="brak plików .md w %s" % base,
            )
        cards = []
        for path in files:
            wiki = path.with_suffix(".xwiki")
            extra = (" · <a href='/guide/%s/download'>XWiki</a>" % wiki.name
                     if wiki.is_file() else "")
            cards.append(
                "<div class='doc'><h2><a href='/guide/%s'>%s</a></h2>"
                "<div class='meta'>zaktualizowano %s</div>"
                "<p class='meta'>pobierz: <a href='/guide/%s/download'>Markdown</a>%s</p></div>"
                % (path.name, _escape(_title(path)), _updated(path), path.name, extra))
        return HTMLResponse(_shell("<div class='docs'>%s</div>" % "".join(cards)))

    @router.get("/guide/{name}", response_class=HTMLResponse,
                include_in_schema=False)
    def guide_page(name: str):
        """Wyświetla wybrany dokument."""
        if "/" in name or name not in {p.name for p in _docs_dir().glob("*.md")}:
            raise HTTPException(status_code=404, detail="brak dokumentu")
        path = _docs_dir() / name
        md = path.read_text(encoding="utf-8", errors="replace")
        html, toc = _markdown_to_html(md)
        body = (
            "<div class='page'><aside>"
            "<input id='tocq' type='search' placeholder='Szukaj w spisie treści'>"
            "<ul>%s</ul></aside><main>"
            "<div class='meta'>zaktualizowano %s · <a href='/guide/%s/download'>pobierz .md</a></div>"
            "%s</main></div>"
        ) % (toc, _updated(path), name, html)
        return HTMLResponse(_shell(body, active=name))

    @router.get("/guide/{name}/download", response_class=PlainTextResponse,
                include_in_schema=False)
    def guide_download(name: str):
        """Zwraca plik .md do pobrania."""
        path = _docs_dir() / name
        if not path.is_file() or path.suffix not in (".md", ".xwiki"):
            raise HTTPException(status_code=404, detail="brak dokumentu")
        return PlainTextResponse(
            path.read_text(encoding="utf-8", errors="replace"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition":
                     'attachment; filename="%s"' % name},
        )

    return router