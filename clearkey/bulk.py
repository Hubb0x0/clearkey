"""Scan de GRANDES listes d'URL (dizaines de milliers), groupées par hôte.

Deux usages, pensés pour une liste comme « 63 000 URL sur 83 hôtes » :

- `hosts(urls)` : réduit la liste aux hôtes distincts (pour un scan exhaustif
  par SITE, une seule fois par hôte — via scan.scan) ;
- mode LISTE DE PAGES : on récupère EXACTEMENT chaque URL une fois (pas de
  re-crawl), on détecte, et on reste poli — séquentiel par hôte (avec --delay),
  les hôtes en parallèle. Deux moteurs au choix :
    * `scan_pages`       — threads (ThreadPoolExecutor), un pool d'hôtes ;
    * `scan_pages_async` — asyncio : une boucle d'événements ordonnance tous les
      fetches avec un plafond de concurrence précis et l'ordre par hôte garanti.

NB async : urllib étant synchrone, chaque fetch bloquant est délégué à un thread
via `asyncio.to_thread` (le projet reste 100 % stdlib). L'async apporte
l'ordonnancement fin et le plafond global, pas un socket non bloquant.

Comme partout : lecture seule, aucune valeur de secret ne sort (seul `reveal`
reçoit les lignes en clair, pour --show-secrets / --check-live).
"""
from __future__ import annotations

import asyncio
import threading
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

# Flush du rapport partiel tous les N pages À L'INTÉRIEUR d'un hôte (en plus du
# flush à chaque hôte terminé) : indispensable quand un seul hôte compte des
# dizaines de milliers de pages, pour voir des résultats sans attendre sa fin.
_FLUSH_EVERY = 300

from . import detect, validate
from .http import FetchError, Http, host_of, normalize
from .model import dedupe
from .sources import Blob

_CONFIG_EXT = (".env", ".yml", ".yaml", ".properties", ".ini", ".cfg", ".conf",
               ".toml", ".json", ".txt", ".bak", ".old", ".log", ".sh", ".bash")


def hosts(urls: list[str]) -> list[str]:
    """Liste dédupliquée des racines http(s)://hôte (préserve l'ordre)."""
    seen, out = set(), []
    for u in urls:
        try:
            nu = normalize(u)
            h = host_of(nu)
        except Exception:
            continue
        scheme = nu.split("://", 1)[0] if "://" in nu else "https"
        root = f"{scheme}://{h}"
        if root not in seen:
            seen.add(root)
            out.append(root)
    return out


def group_by_host(urls: list[str]) -> "OrderedDict[str, list[str]]":
    """{hôte: [urls normalisées]} en préservant l'ordre d'apparition des hôtes."""
    groups: "OrderedDict[str, list[str]]" = OrderedDict()
    for u in urls:
        try:
            nu = normalize(u)
            h = host_of(nu)
        except Exception:
            continue
        groups.setdefault(h, []).append(nu)
    return groups


def _bare_for(url: str, ctype: str) -> bool:
    """Autoriser les valeurs sans guillemets (config) plutôt que HTML/JS."""
    low = url.lower().split("?", 1)[0]
    c = (ctype or "").lower()
    if "html" in c:
        return False
    if "text/plain" in c or any(low.endswith(e) for e in _CONFIG_EXT):
        return True
    return False


def _scan_page(client: Http, url: str, reveal):
    """Récupère UNE page et la détecte (aucun crawl). (findings, errors)."""
    try:
        r = client.fetch(url, follow=True)
    except FetchError as e:
        return [], [f"{url} : {e}"]
    if not r.body:
        return [], []
    blob = Blob(url, r.body.decode("utf-8", "replace"), _bare_for(url, r.ctype))
    return detect.scan_blob(blob, reveal), []


def _emit(progress, kind, **kw):
    if progress:
        try:
            progress({"kind": kind, **kw})
        except Exception:
            pass


# --- moteur threads ---------------------------------------------------------
def scan_pages(urls, opts, reveal=None, progress=None, client_factory=None, checkpoint=None):
    """Mode liste de pages (threads). Un hôte = un thread, ses URL en séquentiel
    (poli, --delay), les hôtes en parallèle (--workers). Renvoie (findings,
    errors, reveal) ; valide les clés vivantes si opts.check_live.

    `checkpoint`, s'il est fourni, est appelé après CHAQUE hôte terminé avec la
    liste des findings accumulés — pour écrire un rapport partiel au fil de l'eau
    (appelé depuis le thread principal : pas de course)."""
    if reveal is None and opts.check_live:
        reveal = []
    make = client_factory or (lambda: Http(timeout=opts.timeout, delay=opts.delay))
    groups = group_by_host(urls)
    findings, errors = [], []
    lock = threading.Lock()   # findings partagé entre threads d'hôtes

    def _flush():
        if not checkpoint:
            return
        with lock:
            snap = list(findings)
        try:
            checkpoint(snap)   # l'écriture est sérialisée côté appelant
        except Exception:
            pass

    def do_host(host, pages):
        cli = make()
        e_all, found = [], 0
        _emit(progress, "host_start", host=host, pages=len(pages))
        for k, url in enumerate(pages, 1):
            f, e = _scan_page(cli, url, reveal)
            if f:
                with lock:
                    findings.extend(f)
            e_all += e
            found += len(f)
            if k % 25 == 0 or k == len(pages):
                _emit(progress, "page", host=host, done=k, total=len(pages), found=found)
            if k % _FLUSH_EVERY == 0:
                _flush()                      # rapport partiel EN COURS d'hôte
        _emit(progress, "host_done", host=host, pages=len(pages), found=found)
        _flush()                              # et à l'hôte terminé
        return e_all

    with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
        jobs = [pool.submit(do_host, h, p) for h, p in groups.items()]
        for fut in jobs:
            try:
                errors += fut.result()
            except Exception as ex:
                errors.append(f"hôte : erreur inattendue {type(ex).__name__} : {ex}")

    if opts.check_live and reveal:
        _emit(progress, "validate", count=len(reveal))
        vf, ve = validate.check_reveals(reveal)
        findings += vf
        errors += ve
    return dedupe(findings), errors, reveal


# --- moteur asyncio ---------------------------------------------------------
def scan_pages_async(urls, opts, reveal=None, progress=None, client_factory=None, checkpoint=None):
    """Mode liste de pages (asyncio). Même politique (séquentiel par hôte, hôtes
    concurrents) mais ordonnancée par une boucle d'événements avec un plafond de
    concurrence = --workers. Les fetches bloquants passent par un thread
    (asyncio.to_thread) car urllib est synchrone. Renvoie (findings, errors,
    reveal)."""
    if reveal is None and opts.check_live:
        reveal = []
    make = client_factory or (lambda: Http(timeout=opts.timeout, delay=opts.delay))
    groups = group_by_host(urls)
    findings, errors = [], []

    async def do_host(host, pages, sem):
        async with sem:                       # plafond global d'hôtes concurrents
            cli = make()
            found = 0
            _emit(progress, "host_start", host=host, pages=len(pages))
            for k, url in enumerate(pages, 1):
                f, e = await asyncio.to_thread(_scan_page, cli, url, reveal)
                findings.extend(f)
                errors.extend(e)
                found += len(f)
                if k % 25 == 0 or k == len(pages):
                    _emit(progress, "page", host=host, done=k, total=len(pages), found=found)
                # Dans la boucle d'événements (mono-thread) : un seul checkpoint à
                # la fois, pas de course. Flush EN COURS d'hôte (hôtes géants) + fin.
                if checkpoint and k % _FLUSH_EVERY == 0:
                    try:
                        checkpoint(list(findings))
                    except Exception:
                        pass
            _emit(progress, "host_done", host=host, pages=len(pages), found=found)
            if checkpoint:
                try:
                    checkpoint(list(findings))
                except Exception:
                    pass

    async def main():
        sem = asyncio.Semaphore(max(1, opts.workers))
        await asyncio.gather(*(do_host(h, p, sem) for h, p in groups.items()),
                             return_exceptions=True)

    asyncio.run(main())

    if opts.check_live and reveal:
        _emit(progress, "validate", count=len(reveal))
        vf, ve = validate.check_reveals(reveal)
        findings += vf
        errors += ve
    return dedupe(findings), errors, reveal
