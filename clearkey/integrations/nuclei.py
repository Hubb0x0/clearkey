"""Intégration Nuclei : lance le binaire (JSONL) et normalise en Finding.

Ne lit JAMAIS les champs de valeurs capturées (`extracted-results`, `matched`) :
seuls l'identifiant de template, le nom, la sévérité et l'emplacement ressortent.
"""
from __future__ import annotations

import json

from ..http import effective_ua
from ..model import Finding
from . import runner


def _http_args(opts) -> list:
    """Options HTTP globales traduites pour Nuclei (UA/headers/cookie/proxy)."""
    out: list = []
    if getattr(opts, "user_agent", "") or getattr(opts, "random_user_agent", False):
        out += ["-H", f"User-Agent: {effective_ua(opts)}"]
    for hdr in getattr(opts, "headers", ()) or ():
        out += ["-H", hdr]
    ck = getattr(opts, "cookie", "") or ""
    if ck:
        out += ["-H", f"Cookie: {ck}"]
    px = getattr(opts, "proxy", "") or ""
    if px:
        out += ["-proxy", px]
    return out


def _rate(opts) -> int:
    """Débit max (req/s) : throttle (ms) > stealth > --delay. 0 = illimité."""
    th = getattr(opts, "throttle", 0) or 0
    if th > 0:
        return max(1, int(1000.0 / th))
    if getattr(opts, "stealth", False):
        return 10
    d = getattr(opts, "delay", 0.0)
    return max(1, int(1.0 / d)) if d and d > 0 else 0

SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
            "low": "LOW", "info": "INFO", "unknown": "INFO"}

# Préréglage agressif (opt-in --aggressive) : fuzzing/DAST (SQLi/XSS/SSTI via les
# templates DAST), sondes intrusives et essais d'identifiants par défaut. L'OOB
# (Interactsh) est déjà actif par défaut dans Nuclei. Injecté AVANT les
# --nuclei-args de l'utilisateur, qui peuvent donc l'affiner/le surcharger.
_AGGRESSIVE = ["-dast", "-fuzzing-mode", "multiple", "-fuzzing-type", "replace",
               "-tags", "intrusive,default-login"]


def parse(stdout: str, root: str) -> list[Finding]:
    """Une ligne JSONL = une vulnérabilité. Lignes vides/illisibles ignorées."""
    out = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(o, dict):
            continue
        tid = o.get("template-id") or o.get("templateID") or "?"
        info = o.get("info")
        if not isinstance(info, dict):   # schéma variant : info peut être une liste
            info = {}
        name = info.get("name") or tid
        sev = SEVERITY.get(str(info.get("severity") or "").lower(), "INFO")
        loc = o.get("matched-at") or o.get("host") or root
        out.append(Finding(f"NUCLEI:{tid}", sev, "high", "vuln", name, loc,
                           provider="nuclei"))
    return out


def run(root: str, opts) -> tuple[list[Finding], list[str]]:
    """Lance Nuclei sur `root` et renvoie (findings, errors). Suppose
    `opts.nuclei_bin` résolu (non None)."""
    argv = [opts.nuclei_bin, "-jsonl", "-silent", "-duc",
            "-timeout", str(opts.timeout), "-u", root]
    if getattr(opts, "aggressive", False):
        argv += _AGGRESSIVE
    argv += _http_args(opts)
    rate = _rate(opts)
    if rate:
        argv += ["-rate-limit", str(rate)]
    argv += runner.split_args(opts.nuclei_args or "")
    stdout, err = runner.run_tool(argv, opts.nuclei_timeout)
    findings = parse(stdout, root)
    errors = [f"nuclei {root} : {err}"] if err else []
    return findings, errors
