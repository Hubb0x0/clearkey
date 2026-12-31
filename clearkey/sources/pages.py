"""HTML (page + crawl profond), bundles JS même-domaine, source maps, service
workers et manifest PWA. Les objets de config inline (window.__ENV__…), les
variables à préfixe public et les secrets en commentaire font partie de ce
texte : les détecteurs les trouvent sans extraction dédiée.
"""
from __future__ import annotations

import hashlib
import json
import re

from ..http import FetchError, SCRIPT_CAP, host_of, join, same_host
from . import Blob, Ctx

_SCRIPT_SRC = re.compile(rb"""<script[^>]+src\s*=\s*["']?([^"'\s>]+)""", re.I)
_HREF = re.compile(rb"""href\s*=\s*["']?([^"'\s>#]+)""", re.I)
_MAP = re.compile(rb"sourceMappingURL=([^\s'\"]+)")
_ASSET = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|pdf|zip|woff2?)$", re.I)
# Routes/API et chunks JS cités DANS le JS/HTML → découverte récursive.
_ROUTE = re.compile(rb"""["'`](/(?:api|v\d+|graphql|gql|rest|internal|auth|oauth|
                        config|env|settings|account|user|me)[\w/.\-]*)["'`]""", re.X)
_EXTRA_JS = re.compile(rb"""["'`]((?:/[\w/.\-]*)?(?:_next/static|static/js|assets|
                           build|dist|chunks)[\w/.\-]*\.js)["'`]""", re.X)
_CONFIGEXT = re.compile(r"\.(env|ya?ml|ini|cfg|conf|properties|toml|json|txt)(\?|$)", re.I)
MAX_SCRIPTS = 12
MAX_ROUTES = 25            # endpoints supplémentaires suivis (bornés)
# Service workers et manifests : chemins conventionnels.
WORKERS = ["/sw.js", "/service-worker.js", "/serviceworker.js", "/firebase-messaging-sw.js"]
MANIFESTS = ["/manifest.json", "/manifest.webmanifest", "/site.webmanifest"]


def _crawl(ctx: Ctx):
    """(pages HTML, scripts même-domaine, erreurs)."""
    home = ctx.home
    host = host_of(home.url)
    pages = [(home.url, home.body)]
    scripts, seen, errors = [], {home.url}, []
    body_seen = {hashlib.sha1(home.body).digest()}   # corps déjà retenus (anti-répétition)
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
            # Page passe-partout (soft-404) : même contenu que pour tout chemin,
            # pas un vrai contenu distinct — on ne la scanne pas.
            if ctx.soft404 is not None and ctx.soft404.matches(r.body):
                continue
            h = hashlib.sha1(r.body).digest()
            if h in body_seen:                  # corps identique déjà retenu (page répétée)
                continue
            body_seen.add(h)
            pages.append((url, r.body))
            harvest(r.url, r.body, depth)
    return pages, scripts[:MAX_SCRIPTS], errors


def _grab_map(ctx, mapurl, host, blobs):
    """Récupère et décode un source map (sourcesContent = code d'origine)."""
    if not same_host(mapurl, host):
        return
    try:
        raw = ctx.client.fetch(mapurl, follow=True)
    except FetchError:
        return
    if raw.status != 200 or not raw.body:
        return
    try:
        for src in json.loads(raw.body).get("sourcesContent") or []:
            if src:
                # code d'origine = du CODE, pas de la config : bare=False, sinon
                # « token = x » (nom de variable) devient un faux positif.
                blobs.append(Blob(mapurl, src, False))
    except (ValueError, AttributeError):
        blobs.append(Blob(mapurl, raw.body.decode("utf-8", "replace"), False))


def collect(ctx: Ctx):
    if ctx.home is None:
        return [], [], []
    blobs, errors = [], []
    host = host_of(ctx.home.url)
    pages, scripts, errors = _crawl(ctx)
    for url, body in pages:
        blobs.append(Blob(url, body.decode("utf-8", "replace"), False))

    seen = {u for u, _ in pages} | set(scripts)
    routes: list = []

    def harvest(body: bytes, origin: str):
        """Ajoute les routes d'API et chunks JS cités dans ce contenu (bornés)."""
        if len(routes) >= MAX_ROUTES:
            return
        for rx in (_ROUTE, _EXTRA_JS):
            for m in rx.findall(body):
                u = join(origin, m.decode("utf-8", "replace")).split("#")[0]
                if same_host(u, host) and u not in seen and u not in routes:
                    routes.append(u)
                    if len(routes) >= MAX_ROUTES:
                        return

    for url, body in pages:
        harvest(body, url)

    for js in scripts:
        try:
            body = ctx.client.fetch(js, follow=True).body[:SCRIPT_CAP]
        except FetchError as e:
            errors.append(f"{js} : {e}")
            continue
        blobs.append(Blob(js, body.decode("utf-8", "replace"), False))
        harvest(body, js)                                 # routes citées dans le JS
        m = _MAP.search(body)
        # (a) source map déclarée, sinon (b) deviner <bundle>.js.map
        _grab_map(ctx, join(js, m.group(1).decode("utf-8", "replace")) if m
                  else js + ".map", host, blobs)

    # Endpoints supplémentaires découverts (routes /api/…, chunks) — bornés.
    for u in routes[:MAX_ROUTES]:
        try:
            r = ctx.client.fetch(u, follow=True)
        except FetchError:
            continue
        if r.status != 200 or not r.body or "html" in r.ctype.lower():
            continue
        bare = bool(_CONFIGEXT.search(u)) or "json" in r.ctype.lower()
        blobs.append(Blob(u, r.body[:SCRIPT_CAP].decode("utf-8", "replace"), bare))
        if u.endswith(".js"):
            _grab_map(ctx, u + ".map", host, blobs)

    # Service workers et manifests (chemins conventionnels).
    for path in WORKERS + MANIFESTS:
        try:
            r = ctx.client.fetch(ctx.root + path, follow=False)
        except FetchError:
            continue
        if r.status == 200 and r.body.strip() and "html" not in r.ctype.lower():
            blobs.append(Blob(ctx.root + path, r.body.decode("utf-8", "replace"), False))
    return blobs, [], errors
