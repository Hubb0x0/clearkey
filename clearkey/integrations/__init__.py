"""Intégrations d'outils externes (Nuclei, WPScan, TruffleHog).

Clôture explicite hors du cœur 100 % stdlib : ces modules lancent des binaires
externes en sous-processus (lecture du résultat JSON), et ne tournent que si les
binaires sont présents. Nuclei/WPScan exposent `run(root, opts) -> (findings,
errors)` ; TruffleHog scanne le contenu récupéré via un ContentSink et expose
`run(sink, opts) -> (findings, errors)`. Aucun ne lève jamais.
"""
from __future__ import annotations

from . import runner

__all__ = ["runner", "resolve_binaries"]


def resolve_binaries(opts, emit=print) -> None:
    """Résout les binaires Nuclei/WPScan une seule fois, avant le scan.

    Pour chaque outil activé (`opts.nuclei`/`opts.wpscan`), remplace
    `opts.nuclei_bin`/`opts.wpscan_bin` par le chemin résolu (override explicite
    sinon PATH) ou `None` s'il est absent. Émet au plus une ligne par outil :
    un avertissement si activé-mais-absent, et une mise en garde « tests actifs »
    quand Nuclei est bien résolu. `emit` reçoit chaque ligne (stderr en prod)."""
    if getattr(opts, "nuclei", True):
        opts.nuclei_bin = runner.resolve("nuclei", getattr(opts, "nuclei_bin", None))
        if opts.nuclei_bin:
            emit("clearkey : Nuclei activé — effectue des tests ACTIFS sur la cible "
                 "(au-delà du GET/HEAD lecture seule). Vos actifs uniquement.")
        else:
            emit("clearkey : Nuclei introuvable sur le PATH — installez-le ou passez "
                 "--nuclei-bin ; passe Nuclei ignorée.")
    else:
        opts.nuclei_bin = None
    if getattr(opts, "wpscan", True):
        opts.wpscan_bin = runner.resolve("wpscan", getattr(opts, "wpscan_bin", None))
        if not opts.wpscan_bin:
            emit("clearkey : WPScan introuvable sur le PATH — installez-le ou passez "
                 "--wpscan-bin ; passe WPScan ignorée.")
    else:
        opts.wpscan_bin = None
    if getattr(opts, "trufflehog", True):
        opts.trufflehog_bin = runner.resolve("trufflehog", getattr(opts, "trufflehog_bin", None))
        if opts.trufflehog_bin:
            emit("clearkey : TruffleHog activé — vérifie les secrets trouvés "
                 "(appels sortants en lecture seule). Vos actifs uniquement.")
        else:
            emit("clearkey : TruffleHog introuvable sur le PATH — installez-le ou passez "
                 "--trufflehog-bin ; passe TruffleHog ignorée.")
    else:
        opts.trufflehog_bin = None
