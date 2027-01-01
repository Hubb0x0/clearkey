"""Orchestrateur : pour chaque URL, lance tous les collecteurs puis les détecteurs.

Un hôte est traité séquentiellement (requêtes l'une après l'autre) ; les URL de
domaines différents en parallèle. EXHAUSTIF par défaut (deep + tous les chemins +
mutations + archive + buckets) ; voir Options pour alléger (--fast).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import detect, validate
from .calibrate import calibrate
from .http import FetchError, Http, host_of, normalize, root_of
from .model import Finding, dedupe
from .sources import (Ctx, archive, buckets, endpoints, exposure, files,
                      fingerprint, gitdump, pages)

# Ordre : contenu livré d'abord, puis chemins devinés, endpoints, exposition,
# reconstruction .git, archive, buckets, empreinte techno/version.
SOURCES = [pages, files, endpoints, exposure, gitdump, archive, buckets, fingerprint]


@dataclass
class Options:
    deep: bool = True
    max_pages: int = 25
    max_snapshots: int = 25
    mutations: bool = True
    do_wayback: bool = True
    do_buckets: bool = True
    bucket_aggressive: bool = False
    bucket_max_requests: int = 60
    bucket_max_objects: int = 15
    timeout: int = 15
    delay: float = 0.0
    workers: int = 4
    check_live: bool = False
    # Mode --pages uniquement : rapatrier la puissance du scan profond, 1×/hôte.
    follow_assets: bool = False   # JS même-domaine + source maps + SW/manifest
    probe_host: bool = False      # chemins sensibles + endpoints (actuator/phpinfo…) + exposition
    aggressive_discovery: bool = False  # max zone grise : surface de découverte GET étendue (lecture seule)
    wordlist_paths: tuple = ()          # chemins supplémentaires d'une wordlist externe (--wordlist)

    @classmethod
    def fast(cls, **kw):
        base = dict(deep=False, max_pages=5, max_snapshots=0, mutations=False,
                    do_wayback=False, do_buckets=False)
        base.update(kw)
        return cls(**base)


def scan_url(base_url: str, client, opts: Options,
             reveal: list | None = None, progress=None) -> tuple[list[Finding], list[str]]:
    """Analyse une URL. `client` est soit un objet Http, soit une FACTORY
    (callable sans argument) qui en fabrique un : chaque hôte reçoit alors son
    propre client, donc le --delay est appliqué PAR HÔTE et aucun état mutable
    n'est partagé entre threads.

    `progress`, s'il est fourni, est un callable appelé en direct avec un dict
    décrivant l'avancement (kind: start/source/done). Il ne contient JAMAIS de
    valeur de secret — seulement l'hôte, l'étape et un décompte d'indices."""
    cli = client() if callable(client) else client
    url = normalize(base_url)
    root = root_of(url)
    host = host_of(url)
    findings, errors = [], []

    def emit(kind, **kw):
        if progress:
            try:
                progress({"kind": kind, "host": host, "url": url, **kw})
            except Exception:
                pass  # l'affichage ne doit jamais casser le scan

    emit("start")
    try:
        home = cli.fetch(url, follow=True)
    except FetchError as e:
        home = None
        errors.append(f"{url} : page d'accueil injoignable ({e})")
    # Calibration soft-404 : si l'hôte répond 200 à un chemin bidon, on retient sa
    # page passe-partout pour écarter ensuite les pages qui ne font que la répéter.
    soft = calibrate(cli, root) if home is not None else None
    ctx = Ctx(root=root, base_url=url, home=home, client=cli, soft404=soft,
              deep=opts.deep, max_pages=opts.max_pages, max_snapshots=opts.max_snapshots,
              mutations=opts.mutations, do_wayback=opts.do_wayback, do_buckets=opts.do_buckets,
              bucket_aggressive=opts.bucket_aggressive,
              bucket_max_requests=opts.bucket_max_requests,
              bucket_max_objects=opts.bucket_max_objects,
              aggressive_discovery=opts.aggressive_discovery,
              wordlist_paths=getattr(opts, "wordlist_paths", ()))
    total = 0
    # Fail-fast : si la racine est injoignable (connexion impossible → home None),
    # l'hôte est probablement mort. Inutile de lancer des centaines de probes qui
    # vont toutes timeouter une à une : on saute tout le probing. On NE coupe PAS
    # sur un code 4xx/5xx (le fetch a réussi, home != None) : un site qui répond,
    # même en 403, reste sondé à fond.
    run_sources = SOURCES
    if home is None:
        run_sources = []
        errors.append(f"{host} : racine injoignable — enrichissement ignoré (hôte probablement mort)")
    else:
        # Secrets transitant par les en-têtes de la page d'accueil (hors corps).
        hf = detect.scan_headers(home, url, reveal)
        findings += hf
        total += len(hf)
    for src in run_sources:
        name = src.__name__.rsplit(".", 1)[-1]
        try:
            blobs, f, e = src.collect(ctx)
        except Exception as ex:  # un collecteur ne doit jamais tuer le scan
            errors.append(f"{src.__name__} sur {host} : {type(ex).__name__} : {ex}")
            emit("source", name=name, found=0, error=True)
            continue
        got = list(f)
        for blob in blobs:
            # Garde-fou CENTRAL : sur un hôte catch-all (soft-404 à 200), une page
            # passe-partout qui aurait échappé à un collecteur ne doit jamais être
            # scannée pour des secrets — sinon le nonce/contenu répété de l'accueil
            # produit le même « secret » sur chaque chemin deviné (faux positifs en
            # série). Inactif quand l'hôte fait de vrais 404 (soft is None).
            if soft is not None and soft.matches(blob.text.encode("utf-8", "replace")):
                continue
            got += detect.scan_blob(blob, reveal)
        findings += got
        errors += e
        total += len(got)
        emit("source", name=name, found=len(got))
    emit("done", found=total)
    return findings, errors


def scan(urls: list[str], opts: Options,
         reveal: list | None = None, progress=None,
         checkpoint=None, recon=None) -> tuple[list[Finding], list[str], list | None]:
    """Analyse chaque URL (domaines différents en parallèle) et dédoublonne.

    Si `reveal` est fourni (liste), les lignes en clair y sont collectées (pour
    --show-secrets) ; la validation --check-live n'a lieu que si opts.check_live.
    `progress`, s'il est fourni, reçoit en direct l'avancement de chaque URL
    (voir scan_url) — sans aucune valeur de secret. Renvoie (findings, erreurs,
    reveal)."""
    # Factory : un client HTTP neuf par hôte (pas d'objet partagé entre threads ;
    # le --delay cadence chaque hôte indépendamment).
    def make_client():
        return Http(timeout=opts.timeout, delay=opts.delay,
                    observer=recon.observe if recon is not None else None)
    if reveal is None and opts.check_live:
        reveal = []
    findings, errors = [], []
    with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
        jobs = [(u, pool.submit(scan_url, u, make_client, opts, reveal, progress)) for u in urls]
        for u, fut in jobs:
            try:
                f, e = fut.result()
                findings += f
                errors += e
            except Exception as ex:
                errors.append(f"{u} : erreur inattendue {type(ex).__name__} : {ex}")
            if checkpoint:
                try:
                    checkpoint(list(findings))   # rapport partiel au fil de l'eau
                except Exception:
                    pass
    if opts.check_live and reveal:
        if progress:
            try:
                progress({"kind": "validate", "count": len(reveal)})
            except Exception:
                pass
        vf, ve = validate.check_reveals(reveal)
        findings += vf
        errors += ve
    return dedupe(findings), errors, reveal
