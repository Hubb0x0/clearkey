"""--check-live : la clé trouvée est-elle ENCORE active ? (repris de InfraGuard)

Appel LECTURE SEULE au fournisseur. Cela envoie la clé au fournisseur concerné,
donc réservé à VOS actifs. La valeur n'est jamais stockée : seuls un statut et
les 4 derniers caractères ressortent.
"""
from __future__ import annotations

import base64
import re
import urllib.error
import urllib.request

from .model import Finding


def _get(url: str, headers: dict) -> int:
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _status_from_code(code: int) -> str:
    if code == 200:
        return "active"
    if code in (401, 403):
        return "inactive"
    return "unknown"


def _v_sendgrid(token, get):
    return _status_from_code(get("https://api.sendgrid.com/v3/scopes",
                                 {"Authorization": f"Bearer {token}"}))


def _v_stripe(token, get):
    return _status_from_code(get("https://api.stripe.com/v1/charges?limit=1",
                                 {"Authorization": f"Bearer {token}"}))


def _v_mailgun(token, get):
    b = base64.b64encode(f"api:{token}".encode()).decode()
    return _status_from_code(get("https://api.mailgun.net/v3/domains",
                                 {"Authorization": f"Basic {b}"}))


def _v_github(token, get):
    return _status_from_code(get("https://api.github.com/user",
                                 {"Authorization": f"Bearer {token}", "User-Agent": "clearkey"}))


_TWILIO_PAIR = re.compile(r"(AC[0-9a-f]{32})[\"']\s*,\s*[\"']([0-9a-f]{32})")


def _v_twilio(match, get):
    m = _TWILIO_PAIR.search(match)
    if not m:
        return "unknown"
    sid, tok = m.group(1), m.group(2)
    b = base64.b64encode(f"{sid}:{tok}".encode()).decode()
    return _status_from_code(get(f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json",
                                 {"Authorization": f"Basic {b}"}))


VALIDATORS = [
    ("SendGrid", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), _v_sendgrid),
    ("Stripe", re.compile(r"sk_live_[A-Za-z0-9]{16,}"), _v_stripe),
    ("Mailgun", re.compile(r"key-[0-9a-f]{32}"), _v_mailgun),
    ("GitHub", re.compile(r"gh[pous]_[A-Za-z0-9]{36,}"), _v_github),
    ("Twilio", re.compile(r"AC[0-9a-f]{32}[\"']\s*,\s*[\"'][0-9a-f]{32}"), _v_twilio),
]


def _mask(token: str) -> str:
    return f"…{token[-4:]}" if len(token) >= 4 else "…"


def check_line(line: str, get=None) -> list[tuple[str, str, str]]:
    """[(fournisseur, token masqué, statut)] pour les clés de la ligne."""
    get = get or _get
    out = []
    for name, rx, validator in VALIDATORS:
        for m in rx.findall(line):
            try:
                status = validator(m, get)
            except Exception:
                status = "unknown"
            out.append((name, _mask(m), status))
    return out


def check_reveals(reveals, get=None) -> tuple[list[Finding], list[str]]:
    """À partir des lignes révélées [(source, ligne, ctx)], teste les clés."""
    found, errors, seen = [], [], set()
    for entry in reveals:
        where, line = entry[0], entry[1]
        for name, masked, status in check_line(line, get):
            key = (where, name, masked)
            if key in seen:
                continue
            seen.add(key)
            if status == "active":
                found.append(Finding("KEY_LIVE", "CRITICAL", "high", "secret",
                                     f"Clé {name} ({masked}) ACTIVE confirmée — exploitable immédiatement",
                                     where, provider=name, status="active"))
            elif status == "inactive":
                found.append(Finding("KEY_REVOKED", "INFO", "high", "secret",
                                     f"Clé {name} ({masked}) rejetée (révoquée/invalide)",
                                     where, provider=name, status="inactive"))
            else:
                errors.append(f"{name} ({masked}) : statut indéterminé (réseau ?)")
    return found, errors
