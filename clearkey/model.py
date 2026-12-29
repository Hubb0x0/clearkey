"""Modèle commun : tout résultat devient un Finding, sans jamais la valeur du secret."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
CONFIDENCES = ["high", "medium", "low"]


class ClearkeyError(Exception):
    """Erreur attendue, affichée sans traceback (code de sortie 2)."""


@dataclass
class Finding:
    rule: str
    severity: str           # CRITICAL | HIGH | MEDIUM | LOW | INFO
    confidence: str         # high (format reconnu) | medium (nom+contexte) | low (entropie)
    category: str           # secret | exposure
    title: str              # toujours générique — jamais la valeur du secret
    source: str             # où : URL, chemin, bundle, source map, wayback, bucket, en-tête…
    provider: str = ""      # service identifié (SendGrid, Twilio…) si connu
    status: str = ""        # --check-live : active | inactive | unknown
    scope: str = ""         # --check-live : droits/mode de la clé (ex. « full access », « mode live »)
    also: list[str] = field(default_factory=list)  # autres endroits où le même secret apparaît
    locations: list[str] = field(default_factory=list)  # tous les emplacements du même secret
    occurrences: int = 1    # nombre d'emplacements distincts
    change: str = ""        # --baseline : "new" | "same" | "" (pas de comparaison)

    @property
    def key(self) -> tuple:
        return (self.rule, self.title, self.source)

    @property
    def places(self) -> list[str]:
        """Emplacements à afficher (jamais vide)."""
        return self.locations or [self.source]


# Fournisseurs dont la clé est PUBLIQUE par conception (côté client, verrouillée
# par domaine/referrer/clé publiable) : exposée, mais faible gravité réelle.
PUBLIC_PROVIDERS = {"TinyMCE", "reCAPTCHA", "Mapbox", "Firebase", "Segment",
                    "Sentry", "Pusher", "Intercom", "Algolia", "Google Maps"}


def calibrate(f: Finding) -> None:
    """Ajuste la gravité selon le contexte (idempotent) : clé publique par
    conception → LOW ; secret confirmé VIVANT (--check-live) → CRITICAL, ce qui
    prime sur tout le reste. Ne touche jamais à la valeur du secret."""
    if f.provider in PUBLIC_PROVIDERS:
        f.severity = "LOW"
    if f.status == "active":
        f.severity = "CRITICAL"


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def crank(confidence: str) -> int:
    return CONFIDENCES.index(confidence)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Regroupe les findings d'un MÊME secret — même (règle, fournisseur, titre) —
    en UN seul finding qui liste TOUS ses emplacements, puis recalibre la gravité.

    Une clé vue sur N pages devient donc une entrée unique avec N emplacements
    (jamais la valeur). La plus haute sévérité/confiance du groupe est conservée,
    et `status=active` se propage si l'un des membres a été validé vivant."""
    kept: dict[tuple, Finding] = {}
    for f in findings:
        gk = (f.rule, f.provider, f.title)
        cur = kept.get(gk)
        if cur is None:
            f.locations = [f.source]
            f.occurrences = 1
            kept[gk] = f
            continue
        if f.source not in cur.locations:
            cur.locations.append(f.source)
            cur.occurrences = len(cur.locations)
        if rank(f.severity) < rank(cur.severity):
            cur.severity = f.severity
        if crank(f.confidence) < crank(cur.confidence):
            cur.confidence = f.confidence
        if f.status == "active":
            cur.status = "active"
            cur.scope = cur.scope or f.scope
    out = list(kept.values())
    for f in out:
        calibrate(f)
    return sorted(out, key=lambda f: (rank(f.severity), crank(f.confidence),
                                      -f.occurrences, f.source, f.rule))
