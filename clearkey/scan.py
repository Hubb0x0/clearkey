"""Orchestrateur : pour chaque URL, lance tous les collecteurs puis les détecteurs.

Un hôte est traité séquentiellement (requêtes l'une après l'autre) ; les URL de
domaines différents en parallèle. EXHAUSTIF par défaut (deep + tous les chemins +
mutations + archive + buckets) ; voir Options pour alléger (--fast).
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import detect, validate
from .http import FetchError, Http, host_of, normalize, root_of
from .model import Finding, dedupe
from .sources import Ctx, archive, buckets, endpoints, exposure, files, gitdump, pages

# Ordre : contenu livré d'abord, puis chemins devinés, endpoints, exposition,
# reconstruction .git, archive, buckets.
SOURCES = [pages, files, endpoints, exposure, gitdump, archive, buckets]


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
    # Intégrations externes (Nuclei / WPScan) — auto-activées si binaire présent.
    nuclei: bool = True           # False = --no-nuclei
    wpscan: bool = True           # False = --no-wpscan
    nuclei_bin: str | None = None   # chemin résolu (ou override --nuclei-bin)
    wpscan_bin: str | None = None
    nuclei_args: str = ""         # pass-through d'arguments natifs (--nuclei-args)
    wpscan_args: str = ""
    nuclei_timeout: int = 300     # temps mur max du processus (s)
    wpscan_timeout: int = 600
    integration_workers: int = 4  # processus Nuclei/WPScan simultanés max
    wpscan_api_token: str = ""    # jeton WPVulnDB (ou $WPSCAN_API_TOKEN)
    # TruffleHog : scanne le contenu récupéré (ContentSink), pas une URL.
    trufflehog: bool = True       # False = --no-trufflehog
    trufflehog_bin: str | None = None
    trufflehog_args: str = ""
    trufflehog_timeout: int = 600
    trufflehog_only_verified: bool = False   # --trufflehog-only-verified
    # Préréglage offensif (opt-in --aggressive) : pousse Nuclei (DAST/intrusive)
    # et WPScan (énumération agressive + brute force si wordlist). Vos actifs only.
    aggressive: bool = False
    wpscan_passwords: str = ""    # wordlist de mots de passe → active le brute force
    wpscan_usernames: str = "admin"  # comptes à forcer (avec wpscan_passwords)
    # Couche HTTP/furtivité globale (cœur + Nuclei + WPScan). Tous opt-in ;
    # sans eux, en-têtes et argv identiques à aujourd'hui.
    user_agent: str = ""          # UA fixe partout
    random_user_agent: bool = False  # un UA navigateur aléatoire par run
    headers: tuple = ()           # en-têtes "K: V" ajoutés (répétable)
    cookie: str = ""              # cookie envoyé partout
    proxy: str = ""               # proxy explicite (sinon $HTTP(S)_PROXY)
    insecure: bool = False        # désactive la vérif TLS (défaut OFF)
    stealth: bool = False         # préréglage furtif (anti-WAF)
    throttle: int = 0             # délai mini entre requêtes (ms)

    @classmethod
    def fast(cls, **kw):
        base = dict(deep=False, max_pages=5, max_snapshots=0, mutations=False,
                    do_wayback=False, do_buckets=False)
        base.update(kw)
        return cls(**base)


def scan_url(base_url: str, client, opts: Options,
             reveal: list | None = None, progress=None,
             sink=None) -> tuple[list[Finding], list[str]]:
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
    ctx = Ctx(root=root, base_url=url, home=home, client=cli,
              deep=opts.deep, max_pages=opts.max_pages, max_snapshots=opts.max_snapshots,
              mutations=opts.mutations, do_wayback=opts.do_wayback, do_buckets=opts.do_buckets,
              bucket_aggressive=opts.bucket_aggressive,
              bucket_max_requests=opts.bucket_max_requests,
              bucket_max_objects=opts.bucket_max_objects)
    total = 0
    for src in SOURCES:
        name = src.__name__.rsplit(".", 1)[-1]
        try:
            blobs, f, e = src.collect(ctx)
        except Exception as ex:  # un collecteur ne doit jamais tuer le scan
            errors.append(f"{src.__name__} sur {host} : {type(ex).__name__} : {ex}")
            emit("source", name=name, found=0, error=True)
            continue
        got = list(f)
        for blob in blobs:
            got += detect.scan_blob(blob, reveal)
            if sink is not None:          # alimente TruffleHog avec le contenu récupéré
                sink.add(blob.source, blob.text)
        findings += got
        errors += e
        total += len(got)
        emit("source", name=name, found=len(got))
    emit("done", found=total)
    return findings, errors


def _integration_tools(opts):
    """Liste [(nom, run)] des intégrations activées dont le binaire est résolu."""
    tools = []
    if getattr(opts, "nuclei_bin", None):
        from .integrations import nuclei
        tools.append(("nuclei", nuclei.run))
    if getattr(opts, "wpscan_bin", None):
        from .integrations import wpscan
        tools.append(("wpscan", wpscan.run))
    return tools


def _trufflehog_enabled(opts) -> bool:
    """TruffleHog actif ssi son binaire a été résolu (passe post-collecte)."""
    return bool(getattr(opts, "trufflehog_bin", None))


def run_integrations(roots, opts, progress=None) -> tuple[list[Finding], list[str]]:
    """Lance chaque (racine × outil activé) en parallèle, borné par
    integration_workers. Renvoie (findings, errors) ; ne lève jamais."""
    tools = _integration_tools(opts)
    if not tools or not roots:
        return [], []
    findings: list[Finding] = []
    errors: list[str] = []
    cap = max(1, getattr(opts, "integration_workers", 4))
    with ThreadPoolExecutor(max_workers=cap) as pool:
        jobs = [(name, pool.submit(fn, root, opts))
                for root in roots for name, fn in tools]
        for name, fut in jobs:
            try:
                f, e = fut.result()
                findings += f
                errors += e
            except Exception as ex:
                errors.append(f"{name} : {type(ex).__name__} : {ex}")
    return findings, errors


def scan(urls: list[str], opts: Options,
         reveal: list | None = None, progress=None,
         checkpoint=None) -> tuple[list[Finding], list[str], list | None]:
    """Analyse chaque URL (domaines différents en parallèle) et dédoublonne.

    Si `reveal` est fourni (liste), les lignes en clair y sont collectées (pour
    --show-secrets) ; la validation --check-live n'a lieu que si opts.check_live.
    `progress`, s'il est fourni, reçoit en direct l'avancement de chaque URL
    (voir scan_url) — sans aucune valeur de secret. Renvoie (findings, erreurs,
    reveal)."""
    # Factory : un client HTTP neuf par hôte (pas d'objet partagé entre threads ;
    # le --delay cadence chaque hôte indépendamment).
    def make_client():
        return Http.from_opts(opts)
    if reveal is None and opts.check_live:
        reveal = []
    findings, errors = [], []
    # Intégrations (Nuclei/WPScan) : lancées EN PARALLÈLE du scan natif, dans un
    # thread de fond, bornées par integration_workers ; jointes avant le dédoublon.
    integ: dict = {}
    integ_thread = None
    if _integration_tools(opts):
        from .bulk import hosts as _host_roots
        roots = _host_roots(urls)

        def _bg():
            integ["r"] = run_integrations(roots, opts, progress)
        integ_thread = threading.Thread(target=_bg, daemon=True)
        integ_thread.start()
    # TruffleHog : un seul ContentSink partagé pour tout le run, alimenté pendant
    # le scan (scan_url), puis scanné APRÈS la collecte ; nettoyé en finally.
    # Créé juste avant le try/finally pour qu'aucun dossier temp ne fuie si la
    # mise en place ci-dessus échoue.
    sink = None
    if _trufflehog_enabled(opts):
        from .integrations import trufflehog
        sink = trufflehog.ContentSink()
    try:
        with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
            jobs = [(u, pool.submit(scan_url, u, make_client, opts, reveal, progress, sink)) for u in urls]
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
        # Passe TruffleHog sur le contenu récupéré (le sink est désormais rempli).
        if sink is not None:
            from .integrations import trufflehog
            tf, te = trufflehog.run(sink, opts)
            findings += tf
            errors += te
            if checkpoint:
                try:
                    checkpoint(list(findings))
                except Exception:
                    pass
    finally:
        # Toujours joindre le thread d'intégration (même sur sortie anormale type
        # Ctrl-C) : sinon les processus nuclei/wpscan enfants resteraient orphelins.
        if integ_thread is not None:
            integ_thread.join()
            f, e = integ.get("r", ([], []))
            findings += f
            errors += e
            if checkpoint:
                try:
                    checkpoint(list(findings))
                except Exception:
                    pass
        # Toujours supprimer le dossier temporaire du sink (contenu transitoire).
        if sink is not None:
            sink.cleanup()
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
