"""--check-live : la clé trouvée est-elle ENCORE active, et que peut-elle faire ?

Appel LECTURE SEULE au fournisseur (jamais de login SMTP — voir la frontière du
projet). Cela envoie la clé au fournisseur concerné, donc réservé à VOS actifs.
La valeur n'est jamais stockée : seuls un statut, un périmètre (scope/mode) et
les 4 derniers caractères ressortent.

Un validateur renvoie (statut, scope) : statut ∈ {active, inactive, unknown},
scope = texte libre court ou "". Il reçoit `get`, qui peut être soit l'ancien
getter renvoyant un simple code HTTP (rétro-compatibilité, tests), soit le getter
riche `_getx` renvoyant (code, en-têtes, corps) pour lire les scopes.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.request
from collections import namedtuple

from .model import Finding

_R = namedtuple("_R", "status headers body")


def _get(url: str, headers: dict) -> int:
    """Getter simple (code HTTP) — conservé pour compatibilité."""
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _getx(url: str, headers: dict, method: str = "GET") -> _R:
    """Getter riche : code, en-têtes (dict insensible à la casse), début du corps."""
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read(20000).decode("utf-8", "replace")
            return _R(r.status, {k.lower(): v for k, v in r.headers.items()}, body)
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
        return _R(e.code, hdrs, "")
    except Exception:
        return _R(0, {}, "")


def _call(get, url, headers):
    """Normalise un getter (int OU _R) en (code, en-têtes, corps)."""
    r = get(url, headers)
    if isinstance(r, int):
        return r, {}, ""
    return r.status, (getattr(r, "headers", {}) or {}), (getattr(r, "body", "") or "")


def _status_from_code(code: int) -> str:
    if code == 200:
        return "active"
    if code in (401, 403):
        return "inactive"
    return "unknown"


# --- Validateurs : renvoient (statut, scope) ---------------------------------
def _v_sendgrid(token, get):
    code, _h, body = _call(get, "https://api.sendgrid.com/v3/scopes",
                           {"Authorization": f"Bearer {token}"})
    status = _status_from_code(code)
    scope = ""
    if status == "active" and body:
        try:
            scopes = json.loads(body).get("scopes", [])
        except Exception:
            scopes = []
        broad = any(s.split(".")[0] in ("user", "api_keys", "billing", "teammates",
                                        "subusers", "access_settings") for s in scopes)
        if scopes:
            scope = "full access" if broad else "envoi seul"
    return status, scope


def _v_stripe(token, get):
    code, _h, _b = _call(get, "https://api.stripe.com/v1/charges?limit=1",
                         {"Authorization": f"Bearer {token}"})
    status = _status_from_code(code)
    scope = ("mode live" if token.startswith(("sk_live", "rk_live"))
             else "mode test" if token.startswith(("sk_test", "rk_test")) else "")
    return status, scope


def _v_mailgun(token, get):
    b = base64.b64encode(f"api:{token}".encode()).decode()
    code, _h, _b = _call(get, "https://api.mailgun.net/v3/domains", {"Authorization": f"Basic {b}"})
    return _status_from_code(code), ""


def _v_github(token, get):
    code, headers, _b = _call(get, "https://api.github.com/user",
                              {"Authorization": f"Bearer {token}", "User-Agent": "clearkey"})
    status = _status_from_code(code)
    scope = ""
    if status == "active":
        scopes = headers.get("x-oauth-scopes", "")
        scope = f"scopes: {scopes}" if scopes else "fine-grained / sans scope classique"
    return status, scope


_TWILIO_PAIR = re.compile(r"(AC[0-9a-f]{32})[\"']\s*,\s*[\"']([0-9a-f]{32})")


def _v_twilio(match, get):
    m = _TWILIO_PAIR.search(match)
    if not m:
        return "unknown", ""
    sid, tok = m.group(1), m.group(2)
    b = base64.b64encode(f"{sid}:{tok}".encode()).decode()
    code, _h, _b = _call(get, f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json",
                         {"Authorization": f"Basic {b}"})
    return _status_from_code(code), ""


def _v_postmark(token, get):
    code, _h, _b = _call(get, "https://api.postmarkapp.com/server",
                         {"X-Postmark-Server-Token": token, "Accept": "application/json"})
    return _status_from_code(code), ""


def _v_brevo(token, get):
    code, _h, _b = _call(get, "https://api.brevo.com/v3/account", {"api-key": token})
    return _status_from_code(code), ""


def _v_sparkpost(token, get):
    code, _h, _b = _call(get, "https://api.sparkpost.com/api/v1/account",
                         {"Authorization": token})
    return _status_from_code(code), ""


_MAILCHIMP = re.compile(r"\b([0-9a-f]{32})-(us\d{1,2})\b")


def _v_mailchimp(match, get):
    m = _MAILCHIMP.search(match) or _MAILCHIMP.search(str(match))
    if not m:
        return "unknown", ""
    key, dc = m.group(0), m.group(2)
    b = base64.b64encode(f"anystring:{key}".encode()).decode()
    code, _h, _b = _call(get, f"https://{dc}.api.mailchimp.com/3.0/",
                         {"Authorization": f"Basic {b}"})
    return _status_from_code(code), ""


_MAILJET_PAIR = re.compile(
    r"(?i)mailjet[^\n]{0,80}?\b([0-9a-f]{32})\b[^\n]{1,60}?\b([0-9a-f]{32})\b")


def _v_mailjet(match, get):
    m = _MAILJET_PAIR.search(match)
    if not m:
        return "unknown", ""
    b = base64.b64encode(f"{m.group(1)}:{m.group(2)}".encode()).decode()
    code, _h, _b = _call(get, "https://api.mailjet.com/v3/REST/apikey",
                         {"Authorization": f"Basic {b}"})
    return _status_from_code(code), ""


# AWS SES : validation LECTURE SEULE via STS GetCallerIdentity (SigV4), jamais de
# login SMTP. Nécessite la paire clé IAM + secret présente en clair.
_AWS_PAIR = re.compile(r"(AKIA[0-9A-Z]{16})[^A-Za-z0-9/+]{1,80}?([A-Za-z0-9/+]{40})")


def _v_aws_ses(match, get):
    import datetime
    import hashlib
    import hmac
    m = _AWS_PAIR.search(match)
    if not m:
        return "unknown", ""
    akid, secret = m.group(1), m.group(2)
    region, service, host = "us-east-1", "sts", "sts.amazonaws.com"
    now = datetime.datetime.utcnow()
    amz, stamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = "Action=GetCallerIdentity&Version=2011-06-15"
    ph = hashlib.sha256(payload.encode()).hexdigest()
    canon = (f"POST\n/\n\ncontent-type:application/x-www-form-urlencoded\n"
             f"host:{host}\nx-amz-date:{amz}\n\n"
             f"content-type;host;x-amz-date\n{ph}")
    scope = f"{stamp}/{region}/{service}/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"

    def _sign(k, msg):
        return hmac.new(k, msg.encode(), hashlib.sha256).digest()
    kd = _sign(("AWS4" + secret).encode(), stamp)
    sig = hmac.new(_sign(_sign(_sign(kd, region), service), "aws4_request"),
                   sts.encode(), hashlib.sha256).hexdigest()
    auth = (f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, "
            f"SignedHeaders=content-type;host;x-amz-date, Signature={sig}")
    code, _h, _b = _call(get, f"https://{host}/?{payload}",
                         {"Authorization": auth, "X-Amz-Date": amz,
                          "Content-Type": "application/x-www-form-urlencoded"})
    return _status_from_code(code), "clé IAM valide" if code == 200 else ""


VALIDATORS = [
    ("SendGrid", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), _v_sendgrid),
    ("Stripe", re.compile(r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"), _v_stripe),
    ("Mailgun", re.compile(r"key-[0-9a-f]{32}"), _v_mailgun),
    ("GitHub", re.compile(r"gh[pous]_[A-Za-z0-9]{36,}"), _v_github),
    ("Twilio", re.compile(r"AC[0-9a-f]{32}[\"']\s*,\s*[\"'][0-9a-f]{32}"), _v_twilio),
    ("Postmark", re.compile(r"\bPC-[0-9A-Fa-f]{40}\b"), _v_postmark),
    ("Brevo", re.compile(r"xkeysib-[0-9a-f]{64}-\w{16}"), _v_brevo),
    ("SparkPost", re.compile(r"(?i)sparkpost[^\n]{0,40}?\b([0-9a-f]{40})\b"), _v_sparkpost),
    ("Mailchimp", re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b"), _v_mailchimp),
    ("Mailjet", _MAILJET_PAIR, _v_mailjet),
    ("Amazon SES", _AWS_PAIR, _v_aws_ses),
]


def _mask(token: str) -> str:
    t = token if isinstance(token, str) else str(token)
    return f"…{t[-4:]}" if len(t) >= 4 else "…"


def _detailed(line: str, get) -> list[tuple]:
    """[(fournisseur, token masqué, statut, scope)] pour les clés de la ligne."""
    out = []
    for name, rx, validator in VALIDATORS:
        for m in rx.findall(line):
            token = m if isinstance(m, str) else (m[0] if m else "")
            raw = m if isinstance(m, str) else line  # certains validateurs relisent la ligne
            try:
                res = validator(raw if validator in (_v_twilio, _v_mailjet, _v_aws_ses,
                                                      _v_mailchimp) else token, get)
            except Exception:
                res = ("unknown", "")
            status, scope = res if isinstance(res, tuple) else (res, "")
            out.append((name, _mask(token), status, scope))
    return out


def check_line(line: str, get=None):
    """[(fournisseur, token masqué, statut)] — rétro-compatible (3-uplets)."""
    get = get or _getx
    return [(n, mask, status) for n, mask, status, _sc in _detailed(line, get)]


def check_reveals(reveals, get=None) -> tuple[list[Finding], list[str]]:
    """À partir des lignes révélées [(source, ligne, ctx)], teste les clés."""
    get = get or _getx
    found, errors, seen = [], [], set()
    seen_lines = set()
    for entry in reveals:
        where, line = entry[0], entry[1]
        # Une même clé peut apparaître sur des milliers de pages : on ne la VALIDE
        # (appel réseau au fournisseur) qu'UNE fois. Le regroupement liste ensuite
        # tous ses emplacements. Gain décisif avec --check-live sur grandes listes.
        if line in seen_lines:
            continue
        seen_lines.add(line)
        for name, masked, status, scope in _detailed(line, get):
            key = (where, name, masked)
            if key in seen:
                continue
            seen.add(key)
            tail = f" — {scope}" if scope else ""
            if status == "active":
                found.append(Finding("KEY_LIVE", "CRITICAL", "high", "secret",
                                     f"Clé {name} ({masked}) ACTIVE confirmée — exploitable immédiatement{tail}",
                                     where, provider=name, status="active", scope=scope))
            elif status == "inactive":
                found.append(Finding("KEY_REVOKED", "INFO", "high", "secret",
                                     f"Clé {name} ({masked}) rejetée (révoquée/invalide)",
                                     where, provider=name, status="inactive"))
            else:
                errors.append(f"{name} ({masked}) : statut indéterminé (réseau ?)")
    return found, errors
