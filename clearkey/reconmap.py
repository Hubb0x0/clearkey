"""Carte de reconnaissance : inventaire STRUCTURÉ de tout ce que le scan a vu,
agrégé en un seul objet exportable (JSON).

Deux sources d'alimentation :
  - en DIRECT, via un observateur branché sur le client HTTP (`observe`) : chaque
    réponse enregistre (URL → statut, type, taille) et les en-têtes notables ;
  - à la FIN, depuis la liste des findings (`finalize`) : secrets, fichiers
    exposés, panneaux d'admin, endpoints, technos… regroupés par catégorie/règle.

INVARIANT (comme tout rapport clearkey) : la carte ne contient JAMAIS la valeur
d'un secret. Pour les en-têtes qui peuvent en porter un (Set-Cookie,
WWW-Authenticate), on ne garde que le NOM / le SCHÉMA / les flags, pas la valeur.
Lecture seule : la carte n'émet aucune requête, elle ne fait qu'enregistrer.
"""
from __future__ import annotations

import json
import threading

from .http import host_of

# En-têtes dont la VALEUR est de la configuration publique (sûre à garder) :
# empreinte techno et politique CORS.
_TECH_HEADERS = {
    "server", "x-powered-by", "via", "x-aspnet-version", "x-aspnetmvc-version",
    "x-generator", "x-drupal-dynamic-cache", "x-runtime", "x-version",
}
_CORS_HEADERS = {
    "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-methods",
}
# En-têtes de sécurité : on note seulement la PRÉSENCE (la valeur est longue et
# sans intérêt d'inventaire).
_SECURITY_HEADERS = {
    "strict-transport-security", "content-security-policy",
    "x-frame-options", "x-content-type-options", "referrer-policy",
}


def _cookie_summary(value: str) -> str:
    """Résume UN Set-Cookie sans sa valeur : nom + flags. Jamais le jeton."""
    parts = value.split(";")
    name = parts[0].split("=", 1)[0].strip()
    flags = []
    for part in parts[1:]:
        p = part.strip()
        pl = p.lower()
        if pl == "httponly":
            flags.append("HttpOnly")
        elif pl == "secure":
            flags.append("Secure")
        elif pl.startswith("samesite"):
            val = p.split("=", 1)[1].strip() if "=" in p else ""
            flags.append("SameSite=" + val.capitalize() if val else "SameSite")
    return f"{name} [{', '.join(flags)}]" if flags else name


def _notable_headers(resp) -> dict:
    """En-têtes d'intérêt pour l'inventaire, SANS valeur de secret."""
    msg = getattr(resp, "msg", None)
    if msg is None:
        return {}
    out: dict = {}
    cookies = []
    for name, value in msg.items():
        low = name.lower()
        if low == "set-cookie":
            cookies.append(_cookie_summary(value))     # nom + flags uniquement
        elif low == "www-authenticate":
            out["WWW-Authenticate"] = value.split(" ", 1)[0]   # schéma seul (Basic/Bearer/Digest)
        elif low in _TECH_HEADERS or low in _CORS_HEADERS:
            out[name] = value                           # config publique
        elif low in _SECURITY_HEADERS:
            out[name] = "present"                       # présence seule
    if cookies:
        out["Set-Cookie"] = cookies
    return out


class ReconMap:
    """Inventaire thread-safe. Branché via `observe` sur le client HTTP, puis
    complété par `finalize(findings)` en fin de scan."""

    def __init__(self):
        self._lock = threading.Lock()
        self.urls: dict = {}        # url -> {status, type, length}
        self.headers: dict = {}     # url -> {en-têtes notables}
        self.forms: list = []       # [{url, action, method, fields, login}] (phase 2)
        self.params: dict = {}      # host -> [noms de paramètres] (phase 2)
        self._findings: dict = {}   # category -> rule -> [résumés] (rempli par finalize)

    # --- alimentation en direct (observateur HTTP) -------------------------
    def observe(self, resp) -> None:
        """Enregistre une réponse. Ne lève jamais (appelé depuis Http.fetch)."""
        try:
            url = getattr(resp, "url", "") or ""
            ctype = (getattr(resp, "ctype", "") or "").split(";", 1)[0].strip()
            entry = {"status": getattr(resp, "status", 0), "type": ctype,
                     "length": len(getattr(resp, "body", b"") or b"")}
            notable = _notable_headers(resp)
            with self._lock:
                self.urls[url] = entry
                if notable:
                    self.headers[url] = notable
        except Exception:
            pass

    # --- alimentation par les collecteurs (phases ultérieures) -------------
    def add_form(self, url: str, action: str, method: str, fields: list, login: bool) -> None:
        with self._lock:
            self.forms.append({"url": url, "action": action, "method": method,
                               "fields": list(fields), "login": bool(login)})

    def add_params(self, host: str, names) -> None:
        with self._lock:
            cur = self.params.setdefault(host, [])
            for n in names:
                if n and n not in cur:
                    cur.append(n)

    # --- finalisation depuis les findings ----------------------------------
    def finalize(self, findings: list) -> None:
        """Range les findings par catégorie puis par règle (sans valeur de secret :
        un Finding n'en contient déjà jamais)."""
        grouped: dict = {}
        for f in findings:
            cat = grouped.setdefault(f.category or "autre", {})
            rule = cat.setdefault(f.rule, [])
            rule.append({
                "title": f.title, "source": f.source, "severity": f.severity,
                "confidence": f.confidence, "provider": f.provider,
                "occurrences": getattr(f, "occurrences", 1),
                "status": getattr(f, "status", ""),
            })
        with self._lock:
            self._findings = grouped

    # --- export ------------------------------------------------------------
    def to_dict(self) -> dict:
        with self._lock:
            hosts = sorted({host_of(u) for u in self.urls if host_of(u)})
            urls = [{"url": u, **meta} for u, meta in sorted(self.urls.items())]
            n_sec = sum(len(v) for v in self._findings.get("secret", {}).values())
            return {
                "summary": {
                    "urls_seen": len(self.urls),
                    "hosts": len(hosts),
                    "forms": len(self.forms),
                    "findings": sum(len(r) for c in self._findings.values() for r in c.values()),
                    "secrets": n_sec,
                },
                "hosts": hosts,
                "urls": urls,
                "headers": dict(sorted(self.headers.items())),
                "forms": list(self.forms),
                "parameters": {h: sorted(v) for h, v in sorted(self.params.items())},
                "findings": self._findings,
            }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, sort_keys=False)
