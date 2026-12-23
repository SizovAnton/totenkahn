"""Render public guides without touching the application documentation."""
from html import escape
from pathlib import Path
import re
import shutil
import sys

import markdown

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "site"
BASE = "https://sizovanton.github.io/totenkahn/"
REPO = "https://github.com/SizovAnton/totenkahn"
PAGES = OUT / "pages"
PAGES.mkdir(parents=True, exist_ok=True)
home = (DOCS / "index.html").read_text(encoding="utf-8")
if OUT != DOCS:
    (OUT / "index.html").write_text(home, encoding="utf-8")
    (OUT / ".nojekyll").touch()
    if (DOCS / "assets").exists():
        shutil.copytree(DOCS / "assets", OUT / "assets", dirs_exist_ok=True)
styles = home.split("<style>", 1)[1].split("</style>", 1)[0]
styles += """
main {max-width: 930px; margin: auto; padding: 38px 5%; overflow-wrap: anywhere}
main h1 {font-size:clamp(32px,5vw,48px);letter-spacing:-1px}
main h2 {font-size:26px;margin-top:42px}
main h3 {margin-top:30px}
main p, main li {color:#c3d0e0}
pre {background:#060c16;border:1px solid var(--border);border-radius:8px}
code {font-size:0.94em;color:var(--accent)}
table {display:block;max-width:100%;overflow:auto;border-collapse:collapse}
th,td {padding:10px;border:1px solid var(--border);text-align:left;min-width:120px}
th {background:var(--surface)}
li {margin:6px 0}
"""
sources = {p.name: p for p in sorted(DOCS.glob("*.md")) if p.name != "index.md"}
sources.update({n: ROOT / n for n in ("CHANGELOG.md", "LICENSE", "NOTICE")})
files = {name: name.removesuffix(".md").lower().replace("_", "-")+".html" for name in sources}
files["README.md"] = "../index.html"
urls = [BASE]


def link(match):
    url = match[1]
    if url.startswith(("https://", "http://")):
        return f'href="{url}" target="_blank" rel="noopener noreferrer"'
    name, sep, fragment = url.partition("#")
    return f'href="{files.get(Path(name).name, name)}{sep}{fragment}"'


def write(filename, title, body):
    url = BASE + "pages/" + filename
    urls.append(url)
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} | Totenkahn</title>
<link rel="canonical" href="{url}">

<link rel="icon"
      href="../assets/favicon.ico">

<link rel="icon"
      type="image/png"
      sizes="32x32"
      href="../assets/favicon-32x32.png">

<link rel="icon"
      type="image/png"
      sizes="96x96"
      href="../assets/favicon-96x96.png">

<link rel="icon"
      type="image/svg+xml"
      sizes="any"
      href="../assets/favicon.svg">

<link rel="apple-touch-icon"
      sizes="180x180"
      href="../assets/apple-touch-icon.png">
<style>{styles}</style></head>
<body id="top"><header><nav class="container">
<a class="brand" href="../index.html">
    <img src="../assets/favicon.svg"
         alt=""
         width="38"
         height="38">
    <span>TOTENKAHN</span>
</a>
<div class="navigation">
<a href="library.html">Documentation</a><a href="download.html">Download</a>
<a href="support.html">Support</a>
<a href="{REPO}" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
</div></nav></header>
<main>{body}</main>
<footer><div class="container"><a href="../index.html">Home</a> ·
<a href="license.html">License</a> · <a href="notice.html">Attribution</a> ·
<a href="#top">Back to top ↑</a></div></footer></body></html>"""
    (PAGES / filename).write_text(page, encoding="utf-8")


def render(filename, text):
    title = text.splitlines()[0].removeprefix("# ")
    body = markdown.markdown(text, extensions=["fenced_code", "tables", "toc", "sane_lists"])
    write(filename, title, re.sub(r'href="([^"]+)"', link, body))
    return title


items = []
for name, path in sources.items():
    text = path.read_text(encoding="utf-8")
    if name in ("NOTICE", "LICENSE"):
        title = "Third-party notices" if name == "NOTICE" else "Apache License 2.0"
        write(files[name], title, f"<h1>{title}</h1><pre style='white-space:pre-wrap'>{escape(text)}</pre>")
    else:
        text = text.replace("1.0.0 — Unreleased", "1.0.0 — Released")
        text = text.replace("**Release candidate.**", "**Released version.**").replace("Publication is pending.", "Version 1.0.0 is available for download.")
        title = render(files[name], text)
    items.append(f"- [{title}]({files[name]})")

render("library.html", "# Documentation and releases\n\n" + "\n".join(items))
render("download.html", f"""# Download Totenkahn

## Windows x64 · v1.0.0

[Download the Windows ZIP from GitHub ↗]({REPO}/releases/download/v1.0.0/Totenkahn-1.0.0-Windows-x64.zip)

[Checksums on GitHub ↗]({REPO}/releases/download/v1.0.0/SHA256SUMS)

Verify the downloaded archive in PowerShell before extracting it.

```powershell
Get-FileHash .\\Totenkahn-1.0.0-Windows-x64.zip -Algorithm SHA256
```

Expected SHA-256

`26646d00045140b5c6e97ce572031d281a773aac21ea2b9cb8f3ba846f1c01dd`

[Installation](INSTALLATION.md) · [Release notes](RELEASE_NOTES_v1.0.0.md) · [All releases on GitHub ↗]({REPO}/releases)
""")
render("support.html", f"""# Report an issue

Start with [troubleshooting](GUIDE.md#error-reports-and-troubleshooting).
Include the version, operating system, expected result and a minimal example using synthetic data.

Remove usernames, private paths, raw logs, credentials and keys before sharing.
Keep sensitive security reports out of public issues.

[Open GitHub Issues ↗]({REPO}/issues)
""")
(OUT / "sitemap.xml").write_text(
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    + "".join(f"<url><loc>{escape(url)}</loc></url>\n" for url in urls)
    + "</urlset>\n", encoding="utf-8")
