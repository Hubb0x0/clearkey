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
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlsplit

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


# --- Parseur de formulaires (lecture seule, stdlib) -------------------------
class _FormParser(HTMLParser):
    """Extrait les <form> : action, méthode, champs (nom + type), et détecte un
    login (présence d'un champ type=password). N'émet rien, ne suit rien."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            if self._cur is not None:
                self.forms.append(self._cur)           # <form> non fermée : on clôt
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "get").lower(),
                         "fields": [], "login": False}
        elif tag in ("input", "select", "textarea") and self._cur is not None:
            name = a.get("name") or a.get("id") or ""
            ftype = (a.get("type") or "text").lower() if tag == "input" else tag
            if name or ftype == "password":
                self._cur["fields"].append({"name": name, "type": ftype})
                if ftype == "password":
                    self._cur["login"] = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _parse_forms(body: bytes, base_url: str) -> list:
    """Liste des formulaires d'une page HTML, action résolue en URL absolue."""
    try:
        p = _FormParser()
        p.feed(body[:1_000_000].decode("utf-8", "replace"))
        if p._cur is not None:
            p.forms.append(p._cur)
        for f in p.forms:
            f["action"] = urljoin(base_url, f["action"]) if f["action"] else base_url
        return p.forms
    except Exception:
        return []


class ReconMap:
    """Inventaire thread-safe. Branché via `observe` sur le client HTTP, puis
    complété par `finalize(findings)` en fin de scan."""

    def __init__(self):
        self._lock = threading.Lock()
        self.urls: dict = {}        # url -> {status, type, length}
        self.headers: dict = {}     # url -> {en-têtes notables}
        self.forms: list = []       # [{action, method, fields, login}]
        self.params: dict = {}      # host -> [noms de paramètres]
        self._form_sigs: set = set()  # dédoublonnage des formulaires identiques
        self._findings: dict = {}   # category -> rule -> [résumés] (rempli par finalize)

    # --- alimentation en direct (observateur HTTP) -------------------------
    def observe(self, resp) -> None:
        """Enregistre une réponse. Ne lève jamais (appelé depuis Http.fetch)."""
        try:
            url = getattr(resp, "url", "") or ""
            ctype = (getattr(resp, "ctype", "") or "").split(";", 1)[0].strip()
            body = getattr(resp, "body", b"") or b""
            entry = {"status": getattr(resp, "status", 0), "type": ctype, "length": len(body)}
            notable = _notable_headers(resp)
            host = host_of(url)
            # Paramètres : noms des query strings + champs de formulaire.
            param_names = list(parse_qs(urlsplit(url).query, keep_blank_values=True)) if url else []
            forms = []
            if host and b"<form" in body[:500_000].lower():
                for fm in _parse_forms(body, url):
                    sig = (fm["action"], fm["method"],
                           tuple(sorted(f'{x["name"]}:{x["type"]}' for x in fm["fields"])), fm["login"])
                    forms.append((sig, fm))
                    param_names += [x["name"] for x in fm["fields"] if x["name"]]
            with self._lock:
                if url:
                    self.urls[url] = entry
                    if notable:
                        self.headers[url] = notable
                for sig, fm in forms:                   # dédoublonnage des formulaires identiques
                    if sig not in self._form_sigs:
                        self._form_sigs.add(sig)
                        self.forms.append(fm)
                if host and param_names:
                    cur = self.params.setdefault(host, [])
                    for n in param_names:
                        if n and n not in cur:
                            cur.append(n)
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

    def to_text(self) -> str:
        """Résumé humain lisible (compagnon du JSON). Agrège par hôte/catégorie ;
        ne montre jamais de valeur de secret (le JSON n'en contient déjà pas)."""
        from collections import Counter
        d = self.to_dict()
        s = d["summary"]
        L = ["CARTE DE RECONNAISSANCE", "=" * 23,
             f"{s['urls_seen']} URL · {s['hosts']} hôte(s) · {s['forms']} formulaire(s) · "
             f"{s['findings']} finding(s) ({s['secrets']} secret(s))"]

        L.append("")
        L.append(f"HÔTES ({len(d['hosts'])})")
        L += [f"  - {h}" for h in d["hosts"]]

        codes = Counter(u["status"] for u in d["urls"])
        if codes:
            L += ["", "STATUTS HTTP", "  " + "   ".join(f"{c}: {n}" for c, n in sorted(codes.items()))]

        # En-têtes notables agrégés par hôte.
        tech: dict = {}
        for url, h in d["headers"].items():
            bag = tech.setdefault(host_of(url), {"srv": set(), "cookies": set(), "auth": set(), "cors": set()})
            for k in ("Server", "X-Powered-By", "X-AspNet-Version", "Via", "X-Runtime"):
                if h.get(k):
                    bag["srv"].add(f"{k}={h[k]}")
            bag["cookies"].update(h.get("Set-Cookie", []))
            if h.get("WWW-Authenticate"):
                bag["auth"].add(h["WWW-Authenticate"])
            if h.get("Access-Control-Allow-Origin"):
                bag["cors"].add(h["Access-Control-Allow-Origin"])
        if tech:
            L += ["", "EN-TÊTES NOTABLES"]
            for host, bag in sorted(tech.items()):
                bits = []
                if bag["srv"]:
                    bits.append(", ".join(sorted(bag["srv"])))
                if bag["cors"]:
                    bits.append("CORS " + ",".join(sorted(bag["cors"])))
                if bag["auth"]:
                    bits.append("auth " + ",".join(sorted(bag["auth"])))
                if bag["cookies"]:
                    bits.append("cookies " + "; ".join(sorted(bag["cookies"])))
                if bits:
                    L.append(f"  {host} : " + " | ".join(bits))

        if d["forms"]:
            L += ["", f"FORMULAIRES ({len(d['forms'])})"]
            for f in d["forms"]:
                tag = "[LOGIN] " if f["login"] else ""
                names = ", ".join(x["name"] or f'({x["type"]})' for x in f["fields"]) or "(aucun champ nommé)"
                L.append(f"  {tag}{f['method'].upper()} {f['action']} — champs : {names}")

        if d["parameters"]:
            L += ["", "PARAMÈTRES (par hôte)"]
            for host, names in sorted(d["parameters"].items()):
                L.append(f"  {host} : " + ", ".join(names))

        if d["findings"]:
            L += ["", f"FINDINGS ({s['findings']})"]
            for cat, rules in sorted(d["findings"].items()):
                L.append(f"  {cat}")
                for rule, items in sorted(rules.items()):
                    sev = items[0].get("severity", "") if items else ""
                    L.append(f"    {rule} ({len(items)}) [{sev}]")

        return "\n".join(L) + "\n"
