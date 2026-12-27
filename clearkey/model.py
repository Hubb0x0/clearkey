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

    @property
    def key(self) -> tuple:
        return (self.rule, self.title, self.source)


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def crank(confidence: str) -> int:
    return CONFIDENCES.index(confidence)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Regroupe les findings identiques (même règle/titre/source) en gardant la
    plus haute sévérité et la plus haute confiance ; mémorise les sources en doublon."""
    kept: dict[tuple, Finding] = {}
    for f in findings:
        k = f.key
        cur = kept.get(k)
        if cur is None:
            kept[k] = f
            continue
        if rank(f.severity) < rank(cur.severity):
            cur.severity = f.severity
        if crank(f.confidence) < crank(cur.confidence):
            cur.confidence = f.confidence
        if f.status == "active":
            cur.status = "active"
    return sorted(kept.values(),
                  key=lambda f: (rank(f.severity), crank(f.confidence), f.source, f.rule))
