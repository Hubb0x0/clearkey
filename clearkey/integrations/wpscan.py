"""Intégration WPScan : lance le binaire (JSON) et normalise en Finding.

Tolère un JSON vide/invalide/non-WordPress (→ []). Aucune valeur sensible n'est
recopiée dans un Finding.
"""
from __future__ import annotations

import json
import os

from ..http import effective_ua
from ..model import Finding
from . import runner


def _http_args(opts) -> list:
    """Options HTTP/furtivité globales traduites pour WPScan."""
    out: list = []
    if getattr(opts, "user_agent", "") or getattr(opts, "random_user_agent", False):
        out += ["--user-agent", effective_ua(opts)]
    for hdr in getattr(opts, "headers", ()) or ():
        out += ["--headers", hdr]
    ck = getattr(opts, "cookie", "") or ""
    if ck:
        out += ["--cookie-string", ck]
    px = getattr(opts, "proxy", "") or ""
    if px:
        out += ["--proxy", px]
    if getattr(opts, "insecure", False):
        out += ["--disable-tls-checks"]
    th = getattr(opts, "throttle", 0) or 0
    if th > 0:
        out += ["--throttle", str(th)]
    if getattr(opts, "stealth", False):
        out += ["--stealthy", "--detection-mode", "passive",
                "--plugins-detection", "passive"]
    return out


def _cves(v: dict) -> str:
    refs = v.get("references")
    cve = refs.get("cve") if isinstance(refs, dict) else None
    return " ".join(f"CVE-{c}" for c in cve) if isinstance(cve, list) else ""


def _severity(v: dict) -> str:
    """Sévérité depuis un CVSS éventuel, sinon HIGH (une vuln connue est sérieuse)."""
    refs = v.get("references")
    cvss = v.get("cvss") or (refs.get("cvss") if isinstance(refs, dict) else None)
    try:
        score = float(cvss.get("score") if isinstance(cvss, dict) else cvss)
    except (TypeError, ValueError, AttributeError):
        return "HIGH"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _vulns_of(container: dict, root: str, out: list) -> None:
    """`container` = dict nom_composant -> info. On itère chaque composant et on
    saute ceux qui ne sont pas des dicts (un sibling null ne fait pas perdre les
    autres)."""
    if not isinstance(container, dict):
        return
    for name, comp in container.items():
        if not isinstance(comp, dict):
            continue
        vulns = comp.get("vulnerabilities")
        if not isinstance(vulns, list):
            continue
        for v in vulns:
            if not isinstance(v, dict):
                continue
            title = v.get("title") or "Vulnérabilité"
            cves = _cves(v)
            full = f"{title} ({cves})" if cves else title
            src = f"{root} ({name})" if name else root
            out.append(Finding("WPSCAN:VULN", _severity(v), "high", "vuln",
                               full, src, provider="WPScan"))


def parse(stdout: str, root: str) -> list[Finding]:
    try:
        data = json.loads(stdout)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[Finding] = []
    _vulns_of(data.get("plugins") or {}, root, out)
    _vulns_of(data.get("themes") or {}, root, out)
    if isinstance(data.get("main_theme"), dict):
        _vulns_of({"main_theme": data["main_theme"]}, root, out)
    for e in data.get("interesting_findings") or []:
        if not isinstance(e, dict):
            continue
        title = e.get("to_s") or e.get("type") or "exposition"
        out.append(Finding("WPSCAN:EXPOSURE", "MEDIUM", "high", "vuln",
                           title, e.get("url") or root, provider="WPScan"))
    users = data.get("users") or {}
    if users:
        out.append(Finding("WPSCAN:USERS", "INFO", "high", "vuln",
                           f"{len(users)} utilisateur(s) énumérable(s)", root,
                           provider="WPScan"))
    return out


def run(root: str, opts) -> tuple[list[Finding], list[str]]:
    """Lance WPScan sur `root` et renvoie (findings, errors). Suppose
    `opts.wpscan_bin` résolu (non None)."""
    tok = getattr(opts, "wpscan_api_token", "") or os.environ.get("WPSCAN_API_TOKEN", "")
    argv = [opts.wpscan_bin, "--url", root, "--format", "json", "--no-banner"]
    if tok:
        argv += ["--api-token", tok]
    if getattr(opts, "aggressive", False):
        # Énumération agressive (plugins/thèmes vulnérables, timthumbs, config
        # backups, dump db, utilisateurs, media). Brute force UNIQUEMENT si une
        # wordlist est fournie (sinon WPScan n'a rien à essayer).
        argv += ["--enumerate", "vp,vt,tt,cb,dbe,u,m",
                 "--plugins-detection", "aggressive"]
        pwlist = getattr(opts, "wpscan_passwords", "") or ""
        if pwlist:
            users = getattr(opts, "wpscan_usernames", "") or "admin"
            argv += ["--passwords", pwlist, "--usernames", users,
                     "--password-attack", "wp-login"]
    argv += _http_args(opts)
    argv += runner.split_args(opts.wpscan_args or "")
    stdout, err = runner.run_tool(argv, opts.wpscan_timeout)
    findings = parse(stdout, root)
    # WPScan sort en CODE 5 quand il TROUVE des vulnérabilités : c'est normal, on
    # ne l'escalade pas. Toute AUTRE erreur (timeout, coupure en cours de scan,
    # binaire absent…) est remontée MÊME si des findings ont déjà été parsés —
    # sinon une erreur réelle serait masquée par un résultat partiel.
    benign = bool(err) and err.startswith("code 5")
    errors = [f"wpscan {root} : {err}"] if (err and not benign) else []
    return findings, errors
