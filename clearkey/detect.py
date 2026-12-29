"""Applique les détecteurs à un blob de texte et en fait des Findings.

- credentials : SMTP/SMS/API par nom+contexte, format, DSN, entropie (porte la confiance).
- secretscan  : clés à haute valeur reconnues à leur format (confiance « high »).
- deobfuscate : avant tout, on re-scanne les clés base64 / concaténées / fromCharCode.
Aucune valeur n'entre dans un Finding ; la ligne en clair part seulement dans
`reveal` (canal --show-secrets / --check-live).
"""
from __future__ import annotations

from . import credentials, deobfuscate, secretscan
from .model import Finding, calibrate
from .sources import Blob

# Règles « publiques par conception » : exposées mais faible gravité.
_LOW_RULES = {"PUBLIC_ENV_KEY", "PUBLIC_CLIENT_TOKEN"}


def _scan_text(source: str, text: str, bare: bool, add):
    # Le titre décrit l'identifiant ; l'emplacement (source) est un champ séparé,
    # affiché par tous les formats — on ne le duplique donc PAS dans le titre.
    for rule, title, conf, prov, line, ctx in credentials.scan_text_lines(text, bare=bare):
        sev = "LOW" if rule in _LOW_RULES else "HIGH"
        f = Finding(rule, sev, conf, "secret", title, source, provider=prov)
        calibrate(f)  # clé publique par conception → LOW dès la détection
        add(f, line, ctx)
    for rule, sev, title, line, ctx in secretscan.scan_lines(text):
        f = Finding(rule, sev, "high", "secret", title, source)
        calibrate(f)
        add(f, line, ctx)


def scan_blob(blob: Blob, reveal: list | None = None) -> list[Finding]:
    findings, seen = [], set()

    def add(f: Finding, line: str, ctx: list):
        if f.key in seen:
            return
        seen.add(f.key)
        findings.append(f)
        if reveal is not None and line:
            # On attache la gravité/le fournisseur/le titre à la ligne révélée pour
            # que l'affichage --show-secrets puisse TRIER (vrais secrets d'abord,
            # jetons publics à part). validate.check_reveals n'utilise que [0] et [1].
            reveal.append((blob.source, line, ctx, f.severity, f.provider, f.title))

    _scan_text(blob.source, blob.text, blob.bare, add)

    # RECALL : clés obfusquées (base64 / concaténées / fromCharCode) re-scannées.
    fragments = deobfuscate.expand(blob.text)
    if fragments:
        _scan_text(f"{blob.source} (décodé)", "\n".join(fragments), blob.bare, add)

    return findings
