"""Orchestrateur : pour chaque URL, lance tous les collecteurs puis les détecteurs.

Un hôte est traité séquentiellement (requêtes l'une après l'autre) ; les URL de
domaines différents en parallèle. EXHAUSTIF par défaut (deep + tous les chemins +
mutations + archive + buckets) ; voir Options pour alléger (--fast).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import detect, validate
from .http import FetchError, Http, host_of, normalize, root_of
from .model import Finding, dedupe
from .sources import Ctx, archive, buckets, endpoints, exposure, files, pages

# Ordre : contenu livré d'abord, puis chemins devinés, endpoints, exposition,
# archive, buckets.
SOURCES = [pages, files, endpoints, exposure, archive, buckets]


@dataclass
class Options:
    deep: bool = True
    max_pages: int = 25
    max_snapshots: int = 25
    mutations: bool = True
    do_wayback: bool = True
    do_buckets: bool = True
    timeout: int = 15
    delay: float = 0.0
    workers: int = 4
    check_live: bool = False

    @classmethod
    def fast(cls, **kw):
        base = dict(deep=False, max_pages=5, max_snapshots=0, mutations=False,
                    do_wayback=False, do_buckets=False)
        base.update(kw)
        return cls(**base)


def scan_url(base_url: str, client: Http, opts: Options,
             reveal: list | None = None) -> tuple[list[Finding], list[str]]:
    url = normalize(base_url)
    root = root_of(url)
    findings, errors = [], []
    try:
        home = client.fetch(url, follow=True)
    except FetchError as e:
        home = None
        errors.append(f"{url} : page d'accueil injoignable ({e})")
    ctx = Ctx(root=root, base_url=url, home=home, client=client,
              deep=opts.deep, max_pages=opts.max_pages, max_snapshots=opts.max_snapshots,
              mutations=opts.mutations, do_wayback=opts.do_wayback, do_buckets=opts.do_buckets)
    for src in SOURCES:
        try:
            blobs, f, e = src.collect(ctx)
        except Exception as ex:  # un collecteur ne doit jamais tuer le scan
            errors.append(f"{src.__name__} sur {host_of(url)} : {type(ex).__name__} : {ex}")
            continue
        findings += f
        errors += e
        for blob in blobs:
            findings += detect.scan_blob(blob, reveal)
    return findings, errors


def scan(urls: list[str], opts: Options,
         reveal: list | None = None) -> tuple[list[Finding], list[str], list | None]:
    """Analyse chaque URL (domaines différents en parallèle) et dédoublonne.

    Si `reveal` est fourni (liste), les lignes en clair y sont collectées (pour
    --show-secrets) ; la validation --check-live n'a lieu que si opts.check_live.
    Renvoie (findings, erreurs, reveal)."""
    client = Http(timeout=opts.timeout, delay=opts.delay)
    if reveal is None and opts.check_live:
        reveal = []
    findings, errors = [], []
    with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
        jobs = [(u, pool.submit(scan_url, u, client, opts, reveal)) for u in urls]
        for u, fut in jobs:
            try:
                f, e = fut.result()
                findings += f
                errors += e
            except Exception as ex:
                errors.append(f"{u} : erreur inattendue {type(ex).__name__} : {ex}")
    if opts.check_live and reveal:
        vf, ve = validate.check_reveals(reveal)
        findings += vf
        errors += ve
    return dedupe(findings), errors, reveal
