"""HTML (page + crawl profond), bundles JS même-domaine, source maps, service
workers et manifest PWA. Les objets de config inline (window.__ENV__…), les
variables à préfixe public et les secrets en commentaire font partie de ce
texte : les détecteurs les trouvent sans extraction dédiée.
"""
from __future__ import annotations

import json
import re

from ..http import FetchError, SCRIPT_CAP, host_of, join, same_host
from . import Blob, Ctx

_SCRIPT_SRC = re.compile(rb"""<script[^>]+src\s*=\s*["']?([^"'\s>]+)""", re.I)
_HREF = re.compile(rb"""href\s*=\s*["']?([^"'\s>#]+)""", re.I)
_MAP = re.compile(rb"sourceMappingURL=([^\s'\"]+)")
_ASSET = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|pdf|zip|woff2?)$", re.I)
MAX_SCRIPTS = 12
# Service workers et manifests : chemins conventionnels.
WORKERS = ["/sw.js", "/service-worker.js", "/serviceworker.js", "/firebase-messaging-sw.js"]
MANIFESTS = ["/manifest.json", "/manifest.webmanifest", "/site.webmanifest"]


def _crawl(ctx: Ctx):
    """(pages HTML, scripts même-domaine, erreurs)."""
    home = ctx.home
    host = host_of(home.url)
    pages = [(home.url, home.body)]
    scripts, seen, errors = [], {home.url}, []
    queue = []

    def harvest(page_url, body, depth):
        for src in _SCRIPT_SRC.findall(body):
            u = join(page_url, src.decode("utf-8", "replace"))
            if same_host(u, host) and u not in scripts:
                scripts.append(u)
        if ctx.deep and depth < 2:
            for href in _HREF.findall(body):
                u = join(page_url, href.decode("utf-8", "replace")).split("#")[0]
                if same_host(u, host) and u not in seen and not _ASSET.search(u):
                    queue.append((u, depth + 1))

    harvest(home.url, home.body, 0)
    while queue and len(seen) < ctx.max_pages:
        url, depth = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            r = ctx.client.fetch(url, follow=True)
        except FetchError as e:
            errors.append(f"{url} : {e}")
            continue
        if "html" in r.ctype.lower():
            pages.append((url, r.body))
            harvest(r.url, r.body, depth)
    return pages, scripts[:MAX_SCRIPTS], errors


def collect(ctx: Ctx):
    if ctx.home is None:
        return [], [], []
    blobs, errors = [], []
    pages, scripts, errors = _crawl(ctx)
    for url, body in pages:
        blobs.append(Blob(url, body.decode("utf-8", "replace"), False))

    for js in scripts:
        try:
            body = ctx.client.fetch(js, follow=True).body[:SCRIPT_CAP]
        except FetchError as e:
            errors.append(f"{js} : {e}")
            continue
        blobs.append(Blob(js, body.decode("utf-8", "replace"), False))
        m = _MAP.search(body)
        if m:
            mapurl = join(js, m.group(1).decode("utf-8", "replace"))
            if not same_host(mapurl, host_of(ctx.home.url)):
                continue
            try:
                raw = ctx.client.fetch(mapurl, follow=True).body
            except FetchError:
                continue
            try:
                for src in json.loads(raw).get("sourcesContent") or []:
                    if src:
                        # code d'origine = du CODE, pas de la config : bare=False,
                        # sinon « token = x » (nom de variable) devient un faux positif.
                        blobs.append(Blob(mapurl, src, False))
            except (ValueError, AttributeError):
                blobs.append(Blob(mapurl, raw.decode("utf-8", "replace"), False))

    # Service workers et manifests (chemins conventionnels).
    for path in WORKERS + MANIFESTS:
        try:
            r = ctx.client.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status == 200 and r.body.strip() and "html" not in r.ctype.lower():
            blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), False))
    return blobs, [], errors
