"""Chantier #4 — comparaison à une référence (rapport JSON antérieur).

Sans base de données ni état : la référence est un `rapport.json` produit par un
scan précédent. On marque chaque finding courant « new » ou « same », et on liste
les findings « corrigés » (présents dans la référence, absents maintenant).

Clé de comparaison : (règle, fournisseur, titre) — la même que le regroupement,
et jamais la valeur du secret.
"""
from __future__ import annotations

import json

from .model import ClearkeyError, Finding


def _key(rule: str, provider: str, title: str) -> tuple:
    return (rule or "", provider or "", title or "")


def load(path: str) -> set:
    """Clés des findings d'un rapport JSON de référence."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise ClearkeyError(f"référence introuvable : {path}")
    except (ValueError, OSError) as e:
        raise ClearkeyError(f"référence illisible ({path}) : {e}")
    findings = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(findings, list):
        raise ClearkeyError(f"référence invalide ({path}) : clé « findings » attendue")
    return {_key(f.get("rule"), f.get("provider"), f.get("title"))
            for f in findings if isinstance(f, dict)}


def annotate(findings: list[Finding], path: str) -> list[tuple]:
    """Marque chaque finding (`change` = new/same) par rapport à la référence et
    renvoie la liste triée des findings corrigés (clés présentes avant, plus là)."""
    prev = load(path)
    now = set()
    for f in findings:
        k = _key(f.rule, f.provider, f.title)
        now.add(k)
        f.change = "same" if k in prev else "new"
    return sorted(prev - now)
