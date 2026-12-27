"""Versions archivées (Wayback Machine) des pages et bundles de l'URL.

On interroge l'API CDX d'archive.org, puis on récupère le contenu BRUT de chaque
capture via le suffixe `id_` et on l'analyse. collapse=digest garde chaque
version distincte dans le temps : une clé a pu apparaître puis être retirée.
"""
from __future__ import annotations

import json
import re

from ..http import FetchError, host_of
from . import Blob, Ctx

CDX = "http://web.archive.org/cdx/search/cdx"
_INTERESTING = re.compile(r"\.(js|json|env|ya?ml|txt|cfg|conf|properties|map)$|config", re.I)
# Extensions où une valeur sans guillemets est réelle (config), par opposition au code.
_CONFIG_EXT = re.compile(r"\.(env|ya?ml|properties|ini|cfg|conf|toml)$|(?:^|/)\.env", re.I)


def parse_cdx(text: str) -> list[tuple[str, str]]:
    """(timestamp, url d'origine) depuis la réponse JSON de l'API CDX."""
    try:
        rows = json.loads(text)
    except ValueError:
        return []
    if not isinstance(rows, list) or len(rows) < 2:
        return []
    return [(r[1], r[2]) for r in rows[1:] if isinstance(r, list) and len(r) >= 3]


def _cdx(ctx: Ctx, domain: str, prefix: bool, cap: int) -> list[tuple[str, str]]:
    url = (f"{CDX}?url={domain}{'*' if prefix else ''}&output=json"
           f"&collapse=digest&filter=statuscode:200&limit={cap}")
    try:
        r = ctx.client.fetch(url, follow=True)
    except FetchError:
        return []
    return parse_cdx(r.body.decode("utf-8", "replace"))


def collect(ctx: Ctx):
    if not ctx.do_wayback:
        return [], [], []
    domain = host_of(ctx.base_url) or host_of(ctx.root)
    cap = max(1, ctx.max_snapshots) * 4
    snaps = _cdx(ctx, domain, prefix=True, cap=cap) or _cdx(ctx, domain, prefix=False, cap=cap)
    if not snaps:
        return [], [], [f"Wayback : aucune capture exploitable pour {domain}"]
    snaps = [s for s in snaps if _INTERESTING.search(s[1])] or snaps
    blobs, errors = [], []
    for ts, original in snaps[:ctx.max_snapshots]:
        snap = f"https://web.archive.org/web/{ts}id_/{original}"
        try:
            body = ctx.client.fetch(snap, follow=True).body
        except FetchError:
            continue
        # bare=True seulement pour les vrais fichiers de config (.env/.yml…),
        # jamais pour le HTML ni le code JS (sinon faux positifs sur les noms de variables).
        bare = bool(_CONFIG_EXT.search(original))
        blobs.append(Blob(f"{original}@{ts}", body.decode("utf-8", "replace"), bare))
    return blobs, [], errors
