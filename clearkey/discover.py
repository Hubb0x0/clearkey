"""Découverte passive de sous-domaines via Certificate Transparency (crt.sh).

Les journaux CT publics listent tous les certificats émis pour un domaine → donc
ses sous-domaines (dev., staging., api., admin.…), là où fuient le plus souvent
les secrets. Une simple requête HTTP en lecture seule, 100 % stdlib. À n'utiliser
que sur VOS domaines (clearkey exige déjà la confirmation de propriété).
"""
from __future__ import annotations

import json
import re

from .http import FetchError

CRT_SH = "https://crt.sh/?q=%25.{domain}&output=json"
MAX_SUBDOMAINS = 300
MAX_DOMAINS = 25          # nb de domaines racines interrogés (anti-abus crt.sh)
# Suffixes publics à deux niveaux les plus courants (PSL minimal) : évite de
# confondre « co.uk » avec un domaine racine.
_MULTI = {"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au",
          "org.au", "co.nz", "co.jp", "co.kr", "co.za", "com.br", "com.mx",
          "co.in", "com.sg", "com.tr", "com.cn", "co.il"}
_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$")


def registrable(host: str) -> str:
    """Domaine enregistrable approximatif (ex. a.b.example.co.uk → example.co.uk)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def subdomains(domain: str, client, limit: int = MAX_SUBDOMAINS) -> list[str]:
    """Interroge crt.sh pour `domain` → liste de sous-domaines (dédupliquée).
    Renvoie [] en cas d'échec (crt.sh injoignable, JSON invalide…)."""
    try:
        r = client.fetch(CRT_SH.format(domain=domain), follow=True)
    except FetchError:
        return []
    if getattr(r, "status", 0) != 200 or not r.body:
        return []
    try:
        data = json.loads(r.body)
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    out, seen, suffix = [], set(), "." + domain
    for row in data:
        if not isinstance(row, dict):
            continue
        for field in ("name_value", "common_name"):
            val = row.get(field)
            if not val:
                continue
            for name in str(val).split("\n"):
                name = name.strip().lstrip("*.").lower().rstrip(".")
                if not name or not _HOST.match(name):
                    continue
                if (name == domain or name.endswith(suffix)) and name not in seen:
                    seen.add(name)
                    out.append(name)
                    if len(out) >= limit:
                        return out
    return out


def expand(targets: list[str], client, host_of, normalize) -> list[str]:
    """À partir des cibles, renvoie les URL de sous-domaines NOUVEAUX à ajouter.
    Interroge crt.sh une fois par domaine racine (borné)."""
    have, domains = set(), []
    for t in targets:
        try:
            h = host_of(normalize(t))
        except Exception:
            continue
        have.add(h)
        d = registrable(h)
        if d not in domains:
            domains.append(d)
    extra, seen_extra = [], set()
    for d in domains[:MAX_DOMAINS]:
        for sub in subdomains(d, client):
            if sub not in have and sub not in seen_extra:
                seen_extra.add(sub)
                extra.append(f"https://{sub}/")
    return extra
