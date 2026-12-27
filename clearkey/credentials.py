"""Détection d'identifiants SMTP/SMS/API en clair (cœur repris de InfraGuard).

Trois voies, de la plus sûre à la plus large :
- FORMAT reconnu (providers.FORMATS) → confiance « high » ;
- NOM de variable + CONTEXTE voisin (user/host/port/service) → « medium » ;
- ENTROPIE de Shannon près d'un contexte mail/SMS, dans les fichiers de config
  seulement → « low » (rattrape les clés sans format fixe).

Aucune valeur n'entre dans un résultat : seule la ligne en clair ressort, et
uniquement par le canal --show-secrets.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from . import providers

# Formats où une valeur s'écrit sans guillemets (sinon ce serait du code).
UNQUOTED_SUFFIXES = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml",
                     ".tfstate", ".log", ".sh", ".txt")

_VENDOR = "|".join(map(re.escape, sorted({*providers.MAIL, *providers.SMS}, key=len, reverse=True)))
_ASSIGN = re.compile(
    rf"""(?ix) (?P<key>[\w.-]*(?:password|passwd|pwd|passphrase|mot_?de_?passe|mdp|secret|token
              |api_?key|access_?key|secret_?key|(?<![a-z])pass|(?:smtp|mail)_?pass)
              |[\w.-]*(?<![a-z])(?:{_VENDOR}|sms|smtp)[\w.-]*(?:key|pass|signature))
        ["']? \s* (?:=>|:=|=|:) \s*
        (?: (?P<q>["'])(?P<quoted>[^\s"']{{4,}}|[a-z]{{4}}(?:\ [a-z]{{4}}){{3}})(?P=q)
          | (?P<bare>[^\s"'\#,;]{{4,}}) )""")
_VAGUE = re.compile(r"(?:.*\.)?(?:auth_?)?(?:pass|password|passwd|pwd|api_?key|api_?secret|token|secret)", re.I)
_CALL = re.compile(r"""\.login\(\s*["'][^"']+["']\s*,\s*["'](?P<pw>[^"']{4,})["']""")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@\"']+:(?P<pw>[^\s/@\"']+)@", re.I)
_LOGIN = re.compile(r"""(?ix) (?<![a-z]) (?:login|user_?name|user|identifiant|e?mail|access_key_id|account_?sid|auth_?id)
                        ["']? \s* (?:=>|:=|=|:) \s* ["']?[^\s"']""")
_PLACEHOLDER = re.compile(r"^(?:\$|<|%|\{\{|!|&|\*+$|x+$|(?:true|false|null|none)$)|\$\{|\{\{", re.I)

# Variables à préfixe public « baqué » au build : la valeur part dans le bundle livré.
_PUBLIC_PREFIX = re.compile(
    r"""(?ix)\b(?P<key>(?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*)
        ["']?\s*(?:=>|:=|=|:)\s*
        ["']?(?P<val>[A-Za-z0-9+/_.=-]{16,})""")

_RULE = {"mail": ("SMTP_CREDENTIAL", "Identifiant e-mail en clair"),
         "sms": ("SMS_CREDENTIAL", "Identifiant SMS en clair")}

_HIGH_ENTROPY = re.compile(
    r"""["']([A-Za-z0-9+/_.-]{24,120})["']|[=:]\s*([A-Za-z0-9+/_.-]{24,120})(?:\s|$)""")


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _named(service: tuple[str, str], detail: str):
    rule, label = _RULE[service[0]]
    return rule, f"{label} ({service[1]}) : {detail}", service[1]


def _match(lines: list[str], i: int, bare: bool):
    """(règle, titre, confiance, fournisseur) si la ligne i contient un identifiant.
    Le titre ne reprend jamais la valeur."""
    line = lines[i]
    for pattern, kind, name in providers.FORMATS:
        if pattern.search(line):
            r, t, p = _named((kind, name), "clé reconnue à son format")
            return r, t, "high", p

    def around():
        for d in range(6):
            for j in {i - d, i + d}:
                if 0 <= j < len(lines) and (found := providers.identify(lines[j])):
                    return found
        return None

    for m in _ASSIGN.finditer(line):
        value = m["quoted"] or (m["bare"] if bare else None)
        if value and not _PLACEHOLDER.search(value):
            service = providers.identify(m["key"])
            if not service and _VAGUE.fullmatch(m["key"]):
                service = around()
            if service:
                r, t, p = _named(service, m["key"])
                return r, t, "medium", p
            return "PLAINTEXT_CREDENTIAL", f"Identifiant en clair : {m['key']}", "medium", ""
    m = _CALL.search(line)
    if m and not _PLACEHOLDER.search(m["pw"]) and (service := around()):
        r, t, p = _named(service, "login(...)")
        return r, t, "medium", p
    m = _URL.search(line)
    if m and not _PLACEHOLDER.search(m["pw"]):
        if m[0].lower().startswith("smtp"):
            r, t, p = _named(("mail", "SMTP"), "mot de passe dans une URL")
            return r, t, "medium", p
        return "PLAINTEXT_CREDENTIAL", "Mot de passe en clair dans une URL", "medium", ""
    # Variable à préfixe public baqué au build (livrée au navigateur).
    m = _PUBLIC_PREFIX.search(line)
    if m and not _PLACEHOLDER.search(m["val"]) \
            and any(c.isdigit() for c in m["val"]) and any(c.isalpha() for c in m["val"]):
        service = providers.identify(m["key"])
        if service:
            r, t, p = _named(service, f"variable publique {m['key']}")
            return r, t, "medium", p
        return ("PUBLIC_ENV_KEY",
                f"Variable à préfixe public exposée (livrée au client) : {m['key']}",
                "low", "")
    # Dernier recours (config seulement) : valeur à forte entropie près d'un contexte mail/SMS.
    if bare and (service := around()):
        for m in _HIGH_ENTROPY.finditer(line):
            val = m.group(1) or m.group(2)
            if val and not _PLACEHOLDER.search(val) and _shannon(val) >= 4.0:
                r, t, p = _named(service, "valeur à forte entropie")
                return r, t, "low", p
    return None


# --- Contexte voisin (pour --show-secrets) -----------------------------------
CONTEXT_WINDOW = 4
_CONTEXT_RX = re.compile(
    r"(user|login|logon|host|server|serveur|smtp|imap|pop3|port|"
    r"from|sender|reply|e-?mail|mail|account|compte|domain|domaine|"
    r"identifiant|utilisateur|h[oô]te|exp[eé]diteur)", re.I)


def _context_lines(lines: list[str], i: int) -> list[str]:
    out = []
    lo, hi = max(0, i - CONTEXT_WINDOW), min(len(lines), i + CONTEXT_WINDOW + 1)
    for j in range(lo, hi):
        if j == i:
            continue
        ln = lines[j].strip()
        if ln and len(ln) <= 400 and ("=" in ln or ":" in ln) and _CONTEXT_RX.search(ln):
            out.append(ln)
    return out


def scan_text_lines(text: str, bare: bool = False) -> list[tuple]:
    """(règle, titre, confiance, fournisseur, LIGNE, contexte) par identifiant."""
    lines = text.splitlines()
    out = []
    for i in range(len(lines)):
        if hit := _match(lines, i, bare):
            rule, title, conf, prov = hit
            out.append((rule, title, conf, prov, lines[i].strip(), _context_lines(lines, i)))
    return out


def count(text: str, bare: bool = False) -> int:
    return len(scan_text_lines(text, bare=bare))
