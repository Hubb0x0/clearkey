"""Applique les deux détecteurs à un blob de texte et en fait des Findings.

- credentials : SMTP/SMS/API par nom+contexte, format, entropie (porte la confiance).
- secretscan  : clés à haute valeur reconnues à leur format (confiance « high »).
Aucune valeur n'entre dans un Finding ; la ligne en clair part seulement dans
`reveal` (canal --show-secrets / --check-live).
"""
from __future__ import annotations

from . import credentials, secretscan
from .model import Finding
from .sources import Blob

# Règles « publiques par conception » : exposées mais faible gravité.
_LOW_RULES = {"PUBLIC_ENV_KEY"}


def scan_blob(blob: Blob, reveal: list | None = None) -> list[Finding]:
    findings, seen = [], set()

    def add(f: Finding, line: str, ctx: list):
        if f.key in seen:
            return
        seen.add(f.key)
        findings.append(f)
        if reveal is not None and line:
            reveal.append((blob.source, line, ctx))

    for rule, title, conf, prov, line, ctx in credentials.scan_text_lines(blob.text, bare=blob.bare):
        sev = "LOW" if rule in _LOW_RULES else "HIGH"
        add(Finding(rule, sev, conf, "secret", f"{title} — {blob.source}",
                    blob.source, provider=prov), line, ctx)
    for rule, sev, title, line, ctx in secretscan.scan_lines(blob.text):
        add(Finding(rule, sev, "high", "secret", f"{title} — {blob.source}", blob.source),
            line, ctx)
    return findings
