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
import hashlib
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

# Flush du rapport partiel tous les N pages À L'INTÉRIEUR d'un hôte (en plus du
# flush à chaque hôte terminé) : indispensable quand un seul hôte compte des
# dizaines de milliers de pages, pour voir des résultats sans attendre sa fin.
_FLUSH_EVERY = 300

from . import detect, validate
from .calibrate import calibrate
from .http import FetchError, Http, host_of, normalize, root_of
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


def _scan_page(client: Http, url: str, reveal, soft=None, seen=None):
    """Récupère UNE page et la détecte (aucun crawl). (findings, errors).

    `soft` : signature soft-404 de l'hôte (voir calibrate). Si la page n'est que
    la page passe-partout renvoyée pour tout chemin, on ne la scanne pas —
    sinon le même contenu générique produit un faux positif sur chaque URL.

    `seen` : set de hash de corps déjà scannés sur CET hôte. Si le corps exact a
    déjà été vu, on ne le re-scanne pas — une page répétée à l'identique sur N URL
    (logo, page d'erreur, template) ne compte que pour 1, même quand la sonde
    soft-404 ne la couvre pas. Gain de justesse (pas de gonflage) et de perf."""
    try:
        r = client.fetch(url, follow=True)
    except FetchError as e:
        return [], [f"{url} : {e}"]
    if not r.body:
        return [], []
    if soft is not None and soft.matches(r.body):
        return [], []                       # page passe-partout (catch-all) : rien de réel
    if seen is not None:
        h = hashlib.sha1(r.body).digest()
        if h in seen:
            return [], []                   # corps identique déjà scanné sur cet hôte
        seen.add(h)
    blob = Blob(url, r.body.decode("utf-8", "replace"), _bare_for(url, r.ctype))
    found = detect.scan_blob(blob, reveal)
    found += detect.scan_headers(r, url, reveal)   # secrets en en-tête (Set-Cookie, X-Api-Key…)
    return found, []


def _emit(progress, kind, **kw):
    if progress:
        try:
            progress({"kind": kind, **kw})
        except Exception:
            pass


# --- Backoff adaptatif par hôte ---------------------------------------------
# Un hôte protégé (WAF / anti-flood) coupe la connexion (reset, WinError 10054)
# quand une rafale de requêtes arrive trop vite. On le détecte, on patiente, on
# retente la même URL, et on RALENTIT cet hôte pour la suite — sans jamais
# ralentir les hôtes qui, eux, répondent bien.
_RESET_MARKERS = (
    "10054", "10053", "forcibly closed", "reset by peer", "connection reset",
    "connection aborted", "econnreset", "remote host", "connexion existante",
    "hôte distant", "hote distant", "broken pipe",
)
_RESET_BACKOFF = (3.0, 8.0, 20.0)   # pauses de reprise (s) avant de réessayer l'URL


def _looks_reset(errs: list) -> bool:
    return any(any(m in e.lower() for m in _RESET_MARKERS) for e in errs)


class _Throttle:
    """Délai adaptatif propre à UN hôte : 0 tant qu'il répond, grandit s'il coupe."""
    __slots__ = ("delay",)

    def __init__(self):
        self.delay = 0.0


def _scan_page_resilient(client, url, reveal, thr, progress=None, host="", soft=None, seen=None):
    """_scan_page + backoff adaptatif par hôte : si l'hôte COUPE la connexion
    (WAF/anti-flood), on attend puis on retente la même URL, et on ralentit cet
    hôte pour la suite. Les hôtes qui répondent bien ne sont jamais ralentis."""
    if thr.delay:
        time.sleep(thr.delay)
    f, e = _scan_page(client, url, reveal, soft, seen)
    if not _looks_reset(e):
        return f, e
    _emit(progress, "throttle", host=host, url=url)
    for pause in _RESET_BACKOFF:
        time.sleep(pause)
        f, e = _scan_page(client, url, reveal, soft, seen)
        if not _looks_reset(e):
            thr.delay = max(thr.delay, 0.8)        # reste prudent sur la suite de l'hôte
            return f, e
    thr.delay = min(10.0, max(2.0, thr.delay * 2))  # hôte très strict : on ralentit fort
    return f, e


def _host_enrich(cli, first_url, opts, reveal, soft=None):
    """En mode --pages, rapatrie la puissance du scan profond UNE fois par hôte,
    en réutilisant les collecteurs existants (tout en lecture seule) :

    - follow_assets : bundles JS même-domaine + source maps + service workers /
      manifests (collecteur `pages`, sans crawl de page en page) ;
    - probe_host    : chemins sensibles (`files`, `exposure`) et endpoints de dump
      d'environnement (`endpoints` : /actuator/env, phpinfo, _profiler…), plus
      archive/buckets si activés. C'est là que se trouvent le plus souvent les
      identifiants SMTP (MAIL_PASSWORD, SMTP_PASS dans .env / dumps d'env).

    Renvoie (findings, errors). Ne lève jamais : un collecteur en échec est ignoré.
    """
    from .http import FetchError, root_of, normalize, host_of
    from .sources import (Ctx, pages as _pages, files as _files,
                          endpoints as _endpoints, exposure as _exposure,
                          gitdump as _gitdump, fingerprint as _fingerprint)
    url = normalize(first_url)
    root = root_of(url)
    try:
        home = cli.fetch(url, follow=True)
    except FetchError:
        home = None
    # Fail-fast : racine injoignable → hôte probablement mort, on saute toute
    # l'enrichissement (sinon des centaines de probes --thorough timeoutent une à
    # une sur un hôte qui ne répond pas). Un hôte qui répond, même en erreur HTTP,
    # n'est pas None → il reste sondé normalement.
    if home is None:
        return [], [f"{host_of(url)} : racine injoignable — enrichissement ignoré (hôte probablement mort)"]
    ctx = Ctx(root=root, base_url=url, home=home, client=cli, soft404=soft,
              deep=False, max_pages=opts.max_pages, max_snapshots=opts.max_snapshots,
              mutations=opts.mutations, do_wayback=opts.do_wayback, do_buckets=opts.do_buckets,
              bucket_aggressive=opts.bucket_aggressive,
              bucket_max_requests=opts.bucket_max_requests,
              bucket_max_objects=opts.bucket_max_objects,
              aggressive_discovery=getattr(opts, "aggressive_discovery", False),
              wordlist_paths=getattr(opts, "wordlist_paths", ()))
    mods = []
    if getattr(opts, "follow_assets", False):
        mods.append(_pages)                       # scripts (home) + source maps + SW/manifest
    if getattr(opts, "probe_host", False):
        # Borné et à fort rendement : chemins sensibles + endpoints de dump d'env
        # + reconstruction d'un .git exposé (code + historique).
        # (Wayback et buckets restent au scan profond : trop lents pour les listes.)
        mods += [_files, _endpoints, _exposure, _gitdump, _fingerprint]
    fo, eo = [], []
    for src in mods:
        try:
            blobs, f, e = src.collect(ctx)
        except Exception as ex:                   # un collecteur ne tue jamais le scan
            eo.append(f"{src.__name__} sur {host_of(url)} : {type(ex).__name__} : {ex}")
            continue
        fo += list(f)
        for b in blobs:
            fo += detect.scan_blob(b, reveal)
        eo += e
    return fo, eo


def _enrich_enabled(opts) -> bool:
    return bool(getattr(opts, "follow_assets", False) or getattr(opts, "probe_host", False))


# --- moteur threads ---------------------------------------------------------
def scan_pages(urls, opts, reveal=None, progress=None, client_factory=None,
               checkpoint=None, recon=None):
    """Mode liste de pages (threads). Un hôte = un thread, ses URL en séquentiel
    (poli, --delay), les hôtes en parallèle (--workers). Renvoie (findings,
    errors, reveal) ; valide les clés vivantes si opts.check_live.

    `checkpoint`, s'il est fourni, est appelé après CHAQUE hôte terminé avec la
    liste des findings accumulés — pour écrire un rapport partiel au fil de l'eau
    (appelé depuis le thread principal : pas de course)."""
    if reveal is None and opts.check_live:
        reveal = []
    _obs = recon.observe if recon is not None else None
    make = client_factory or (lambda: Http(timeout=opts.timeout, delay=opts.delay, observer=_obs))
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
        thr = _Throttle()
        # 1×/hôte : page passe-partout soft-404, pour écarter les URL qui ne font
        # que la répéter (sinon un faux positif par URL devinée).
        soft = calibrate(cli, root_of(pages[0])) if pages else None
        seen = set()                          # hash de corps déjà scannés sur cet hôte
        e_all, found = [], 0
        _emit(progress, "host_start", host=host, pages=len(pages))
        for k, url in enumerate(pages, 1):
            f, e = _scan_page_resilient(cli, url, reveal, thr, progress, host, soft, seen)
            if f:
                with lock:
                    findings.extend(f)
            e_all += e
            found += len(f)
            if k % 25 == 0 or k == len(pages):
                _emit(progress, "page", host=host, done=k, total=len(pages), found=found)
            if k % _FLUSH_EVERY == 0:
                _flush()                      # rapport partiel EN COURS d'hôte
        if _enrich_enabled(opts) and pages:   # 1×/hôte : assets + chemins sensibles
            _emit(progress, "host_extra", host=host)
            xf, xe = _host_enrich(cli, pages[0], opts, reveal, soft)
            if xf:
                with lock:
                    findings.extend(xf)
            e_all += xe
            found += len(xf)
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
def scan_pages_async(urls, opts, reveal=None, progress=None, client_factory=None,
                     checkpoint=None, recon=None):
    """Mode liste de pages (asyncio). Même politique (séquentiel par hôte, hôtes
    concurrents) mais ordonnancée par une boucle d'événements avec un plafond de
    concurrence = --workers. Les fetches bloquants passent par un thread
    (asyncio.to_thread) car urllib est synchrone. Renvoie (findings, errors,
    reveal)."""
    if reveal is None and opts.check_live:
        reveal = []
    _obs = recon.observe if recon is not None else None
    make = client_factory or (lambda: Http(timeout=opts.timeout, delay=opts.delay, observer=_obs))
    groups = group_by_host(urls)
    findings, errors = [], []

    async def do_host(host, pages, sem):
        async with sem:                       # plafond global d'hôtes concurrents
            cli = make()
            thr = _Throttle()
            soft = await asyncio.to_thread(
                calibrate, cli, root_of(pages[0])) if pages else None
            seen = set()                      # hash de corps déjà scannés sur cet hôte
            found = 0
            _emit(progress, "host_start", host=host, pages=len(pages))
            for k, url in enumerate(pages, 1):
                f, e = await asyncio.to_thread(
                    _scan_page_resilient, cli, url, reveal, thr, progress, host, soft, seen)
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
            if _enrich_enabled(opts) and pages:   # 1×/hôte : assets + chemins sensibles
                _emit(progress, "host_extra", host=host)
                xf, xe = await asyncio.to_thread(_host_enrich, cli, pages[0], opts, reveal, soft)
                findings.extend(xf)
                errors.extend(xe)
                found += len(xf)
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
