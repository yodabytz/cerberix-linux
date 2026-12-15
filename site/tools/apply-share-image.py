#!/usr/bin/env python3
"""Apply the shared social card to a staged copy of the site's HTML."""

import argparse
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote


SITE = "https://cerberix.org"
IMAGE = f"{SITE}/opengraph-image.png"
ALT = "Cerberix Linux: Hardened Arch. Ready to boot."


class Head(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.page = page
        self.lines = [0]
        for line in page.splitlines(keepends=True):
            self.lines.append(self.lines[-1] + len(line))
        self.in_head = self.in_title = False
        self.end = None
        self.title = ""
        self.meta = {}
        self.remove = []
        self.feed(page)

    def char_index(self):
        line, col = self.getpos()
        return self.lines[line - 1] + col

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self.in_head = True
        if not self.in_head:
            return
        if tag == "title":
            self.in_title = True
        if tag != "meta":
            return
        attrs = dict(attrs)
        key = (attrs.get("property") or attrs.get("name") or "").lower()
        if key in {"og:image", "twitter:image", "twitter:card"} or key.startswith(
            ("og:image:", "twitter:image:")
        ):
            start = self.char_index()
            end = start + len(self.get_starttag_text())
            line_start = self.lines[self.getpos()[0] - 1]
            if not self.page[line_start:start].strip() and self.page[end:end + 1] == "\n":
                start, end = line_start, end + 1
            self.remove.append((start, end))
        elif key:
            self.meta[key] = attrs.get("content") or ""

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "head" and self.in_head:
            self.in_head = False
            self.end = self.char_index()

    def handle_data(self, data):
        if self.in_title:
            self.title += data


def render(page, url):
    head = Head(page)
    if head.end is None:
        raise ValueError(f"No HTML head in {url}")
    defaults = {
        "og:title": head.title.strip(),
        "og:description": head.meta.get("description"),
        "og:type": "website",
        "og:url": url,
    }
    tags = {key: value for key, value in defaults.items() if value and key not in head.meta}
    tags.update({
        "og:image": IMAGE,
        "og:image:type": "image/png",
        "og:image:width": "1200",
        "og:image:height": "630",
        "og:image:alt": ALT,
        "twitter:card": "summary_large_image",
        "twitter:image": IMAGE,
        "twitter:image:alt": ALT,
    })
    parts = []
    pos = 0
    for start, end in head.remove:
        parts.append(page[pos:start])
        pos = end
    parts.append(page[pos:head.end])
    for key, value in tags.items():
        attr = "property" if key.startswith("og:") else "name"
        parts.append(f'  <meta {attr}="{key}" content="{escape(value, quote=True)}" />\n')
    parts.append(page[head.end:])
    return "".join(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--page-url", help="Update just the specified HTML file at this URL")
    args = parser.parse_args()
    if args.page_url:
        update(args.root, args.page_url)
        return
    if not args.root.is_dir():
        parser.error("pass a directory, or pass a file with --page-url")
    for path in sorted(args.root.rglob("*.html")):
        relative = path.relative_to(args.root)
        route = relative.as_posix()
        if relative.name == "index.html":
            route = route.removesuffix("index.html")
        update(path, f"{SITE}/{quote(route)}")


def update(path, url):
    page = path.read_text(encoding="utf-8")
    updated = render(page, url)
    if updated != page:
        path.write_text(updated, encoding="utf-8")


if __name__ == "__main__":
    main()
